import { URL } from 'node:url';
import { validateTargetUrl, resolveAndValidateTarget, isForbiddenMetadataHost } from './validator.js';
import { LOGOUT_URL_RE } from './queue.js';
import { verifyDomSinksInSandbox } from './dom-sandbox-verifier.js';
import { fetchWithRetry, runAssetGateCheck, dialPinnedSourceIpRequest } from './fetch.js';
import { redactSecretsInText, redactEndpointQuery } from './ai-advisor.js';

export const DEFAULT_MAX_PAGES = 25;
export const MAX_PAGES_CAP = 100;
export const DEFAULT_MAX_DEPTH = 3;
export const MAX_DEPTH_CAP = 5;
export const DEFAULT_MAX_DURATION_MS = 20000;
export const MAX_DURATION_MS_CAP = 120000;
export const DEFAULT_MAX_HAR_ENTRIES = 200;
export const MAX_HAR_ENTRIES_CAP = 1000;
export const MAX_BUNDLES = 12;
export const DEFAULT_MAX_SCRIPT_BYTES = 512 * 1024; // 512 KiB
export const DEFAULT_MAX_HTML_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_PAGE_TIMEOUT_MS = 8000;

const MAX_MATCHES_PER_PATTERN = 500;
const MAX_HAR_BODY_CHARS = 8192;
const MAX_BLOCKED_URLS = 500;
const MAX_DOM_FINDINGS = 200;

export const DESTRUCTIVE_ROUTE_RE = /(?:delete|destroy|drop|purge|logout|signout)/i;
const DESTRUCTIVE_LABEL_RE = /\b(?:delete|destroy|drop|purge|logout|log[\s_-]*out|sign[\s_-]*out|signout|log[\s_-]*off)\b/i;

const STATIC_ASSET_EXT_RE = /\.(?:js|mjs|cjs|css|less|scss|sass|woff2?|ttf|eot|otf|png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|mp4|webm|ogg|mp3|wav|flac|aac|pdf|zip|tar|gz|tgz|bz2|7z|rar|map|wasm|json|xml)(?:[?#].*)?$/i;
const VENDOR_SCRIPT_RE = /(?:^|\/)(?:jquery(?:\.min|\.slim)?|bootstrap(?:\.bundle)?|angular(?:\.min)?|lodash|moment|fontawesome|chart(?:\.min)?|d3(?:\.min)?|axios|vue|react(?:-dom)?|polyfills|vendors?|framework|runtime|webpack|manifest|core-js)(?:[.-][a-z0-9_-]+)*\.m?js(?:[?#]|$)/i;
const NON_HTTP_NAV_RE = /^(?:javascript|data|file|vbscript|blob|about|mailto|tel):/i;

const SENSITIVE_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-refresh-token|x-csrf-token|x-xsrf-token|x-session-token|api-key|apikey|.*(?:secret|token|password|passwd|credential|cookie|api[-_]?key).*)$/i;
const SENSITIVE_PARAM_KEY_RE = /^(?:.*(?:token|secret|key|password|passwd|pwd|credential|signature|auth|bearer|session(?:_?id)?|jwt|cookie|hmac|csrf|xsrf|verifier)|sig|pass|sas|sid|code|pin|otp)$/i;
const SENSITIVE_JSON_KEY_RE = /(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|access_?token|refresh_?token|id_?token|auth_?token|client_?secret|api_?key|apikey|secret|token|password|passwd|pwd|jwt|session(?:_?id)?|private_?key|credential)/i;

function clampInt(val, defaultVal, minVal, maxVal) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const n = Number(val);
  if (!Number.isFinite(n)) return defaultVal;
  const floored = Math.floor(n);
  if (floored < minVal) return minVal;
  if (floored > maxVal) return maxVal;
  return floored;
}

function safeDecodeURIComponent(raw) {
  const str = String(raw ?? '');
  if (!str.includes('%')) return str;
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

function redactParamList(paramSegment) {
  return String(paramSegment || '')
    .split('&')
    .map((pair) => {
      if (!pair) return pair;
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) return redactSecretsInText(pair);
      const rawKey = pair.slice(0, eqIdx);
      const rawVal = pair.slice(eqIdx + 1);
      const decKey = safeDecodeURIComponent(rawKey).trim();
      if (SENSITIVE_PARAM_KEY_RE.test(decKey)) {
        return rawVal === '' ? `${rawKey}=` : `${rawKey}=<REDACTED>`;
      }
      const redactedVal = redactSecretsInText(rawVal);
      if (redactedVal !== rawVal) {
        return `${rawKey}=<REDACTED>`;
      }
      return `${rawKey}=${redactedVal}`;
    })
    .join('&');
}

/**
 * Redacts credentials, access tokens, secrets, and sensitive query/hash parameters from a URL string.
 *
 * @param {string} rawUrl
 * @returns {string}
 */
export function redactUrlSecrets(rawUrl) {
  const input = String(rawUrl ?? '').trim();
  if (!input) return '';

  const hashIdx = input.indexOf('#');
  const beforeHash = hashIdx === -1 ? input : input.slice(0, hashIdx);
  const afterHash = hashIdx === -1 ? '' : input.slice(hashIdx + 1);

  const redactedBase = redactEndpointQuery(beforeHash);
  if (hashIdx === -1) return redactedBase;

  if (!afterHash.includes('=')) {
    return `${redactedBase}#${redactSecretsInText(afterHash)}`;
  }

  const hashQIdx = afterHash.indexOf('?');
  if (hashQIdx !== -1) {
    const hashPath = redactSecretsInText(afterHash.slice(0, hashQIdx));
    const hashQuery = redactParamList(afterHash.slice(hashQIdx + 1));
    return `${redactedBase}#${hashPath}?${hashQuery}`;
  }

  return `${redactedBase}#${redactParamList(afterHash)}`;
}

function redactJsonValue(value, depth = 0) {
  if (depth > 12 || value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return redactSecretsInText(value);
  }
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => redactJsonValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (SENSITIVE_JSON_KEY_RE.test(k)) {
        out[k] = v === '' ? '' : '<REDACTED>';
      } else {
        out[k] = redactJsonValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

/**
 * Redacts sensitive tokens/secrets from request/response bodies and free text.
 *
 * @param {string} rawText
 * @param {number} [maxChars=MAX_HAR_BODY_CHARS]
 * @returns {string}
 */
export function redactSensitiveBody(rawText, maxChars = MAX_HAR_BODY_CHARS) {
  if (rawText === undefined || rawText === null) return '';
  const bounded = String(rawText).slice(0, maxChars);
  const trimmed = bounded.trim();
  if (!trimmed) return '';

  if ((trimmed.startsWith('{') || trimmed.startsWith('[')) && trimmed.length <= maxChars) {
    try {
      const parsed = JSON.parse(trimmed);
      const redactedObj = redactJsonValue(parsed, 0);
      return redactSecretsInText(JSON.stringify(redactedObj)).slice(0, maxChars);
    } catch {
      // Fall through to text-level redaction
    }
  }

  if (!trimmed.includes(' ') && trimmed.includes('=') && trimmed.includes('&')) {
    return redactSecretsInText(redactParamList(trimmed)).slice(0, maxChars);
  }

  let redacted = redactSecretsInText(bounded);
  if (redacted.includes('<')) {
    redacted = redacted.replace(/<(input|meta)\b([^<>]{0,512})>/gi, (fullTag, tagName, attrStr) => {
      const attrs = parseTagAttrs(attrStr);
      const keyName = attrs.name || attrs.id || attrs.property || '';
      const isSensitive = String(attrs.type || '').toLowerCase() === 'password' || SENSITIVE_PARAM_KEY_RE.test(keyName);
      if (!isSensitive) return fullTag;
      if (tagName.toLowerCase() === 'meta' && attrs.content) {
        return `<meta${attrStr.replace(/\bcontent\s*=\s*(?:"[^"]{0,512}"|'[^']{0,512}'|[^\s"'=<>`]{1,512})/i, 'content="<REDACTED>"')}>`;
      }
      if (attrs.value) {
        return `<${tagName}${attrStr.replace(/\bvalue\s*=\s*(?:"[^"]{0,512}"|'[^']{0,512}'|[^\s"'=<>`]{1,512})/i, 'value="<REDACTED>"')}>`;
      }
      return fullTag;
    });
  }

  return redacted.slice(0, maxChars);
}

/**
 * Strips sensitive authorization/cookie/API-key headers and redacts token values in remaining headers.
 *
 * @param {Record<string, unknown>} headers
 * @returns {Record<string, string>}
 */
export function stripSensitiveHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;

  const entries = typeof headers.entries === 'function'
    ? Array.from(headers.entries())
    : Array.isArray(headers)
      ? headers.map((item) => Array.isArray(item) ? [item[0], item[1]] : [item?.name, item?.value])
      : Object.entries(headers);

  for (const [rawKey, rawVal] of entries) {
    const key = String(rawKey || '').trim().toLowerCase();
    if (!key) continue;
    if (SENSITIVE_HEADER_RE.test(key)) continue;
    const valStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal ?? '');
    out[key] = redactSecretsInText(valStr).slice(0, 1024);
  }
  return out;
}

/**
 * Validates a Chrome DevTools Protocol (CDP) endpoint URL.
 * Allows `ws://`, `wss://`, or `http://127.0.0.1` by default; non-loopback `http://` and private hosts
 * require `allowPrivate: true`, while cloud metadata, obfuscated IPs, and non-CDP schemes are always blocked.
 *
 * @param {string} rawEndpoint
 * @param {{ allowPrivate?: boolean }} [options={}]
 * @returns {{ valid: boolean, normalized?: string, protocol?: string, hostname?: string, error?: string }}
 */
export function validateCdpEndpoint(rawEndpoint, { allowPrivate = false } = {}) {
  if (typeof rawEndpoint !== 'string' || !rawEndpoint.trim()) {
    return { valid: false, error: 'CDP endpoint must be a non-empty string' };
  }

  const trimmed = rawEndpoint.trim();
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return { valid: false, error: 'Control characters in CDP endpoint are blocked' };
  }
  if (trimmed.split(/[?#]/)[0].includes('\\')) {
    return { valid: false, error: 'Backslash characters in CDP endpoint are blocked' };
  }
  if (!/^(?:ws|wss|http):\/\//i.test(trimmed)) {
    return {
      valid: false,
      error: 'CDP endpoint must start with ws://, wss://, or http://127.0.0.1'
    };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: `Invalid CDP endpoint URL: "${rawEndpoint}"` };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, error: 'CDP endpoint URLs containing credentials are blocked' };
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'ws:' && proto !== 'wss:' && proto !== 'http:') {
    return {
      valid: false,
      error: `CDP endpoint protocol "${proto}" is not supported; use ws://, wss://, or http://127.0.0.1`
    };
  }

  const cleanHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (isForbiddenMetadataHost(cleanHost)) {
    return { valid: false, error: `Forbidden metadata host in CDP endpoint: "${cleanHost}"` };
  }

  const permitPrivate = Boolean(allowPrivate);
  if (proto === 'http:' && !permitPrivate && cleanHost !== '127.0.0.1') {
    return {
      valid: false,
      error: 'HTTP CDP endpoint is restricted to http://127.0.0.1 unless allowPrivate is enabled'
    };
  }

  const httpEquivalent = proto === 'ws:'
    ? `http://${trimmed.slice(5)}`
    : proto === 'wss:'
      ? `https://${trimmed.slice(6)}`
      : trimmed;

  const isExplicitLoopback = cleanHost === '127.0.0.1';
  const urlCheck = validateTargetUrl(httpEquivalent, {
    allowPrivate: permitPrivate || isExplicitLoopback
  });
  if (!urlCheck.valid) {
    return { valid: false, error: urlCheck.error };
  }

  return {
    valid: true,
    normalized: parsed.toString().replace(/\/+$/, ''),
    protocol: proto,
    hostname: parsed.hostname
  };
}

/**
 * Detects an available headless browser backend without throwing when Playwright is not installed.
 * Precedence: (a) injected `options.driver`, (b) optional dynamic `import('playwright')` / `import('playwright-core')`,
 * (c) optional validated `options.cdpEndpoint`, or (d) `'node-spa-fallback'`.
 *
 * @param {object} [options={}]
 * @returns {Promise<{ backend: string, available: boolean, driver: object | Function | null, cdpEndpoint: string | null }>}
 */
export async function detectBrowserBackend(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const allowPrivate = Boolean(opts.allowPrivate);
  const importer = typeof opts.importer === 'function' ? opts.importer : (id) => import(id);

  let validatedCdp = null;
  if (opts.cdpEndpoint !== undefined && opts.cdpEndpoint !== null && String(opts.cdpEndpoint).trim() !== '') {
    const cdpCheck = validateCdpEndpoint(String(opts.cdpEndpoint), { allowPrivate });
    if (!cdpCheck.valid) {
      const err = new Error(`Invalid CDP endpoint blocked by SSRF policy: ${cdpCheck.error}`);
      err.code = 'SSRF_POLICY_BLOCKED';
      err.isGovernanceBlock = true;
      throw err;
    }
    validatedCdp = cdpCheck.normalized;
  }

  if (opts.forceFallback === true || opts.backend === 'node-spa-fallback') {
    return {
      backend: 'node-spa-fallback',
      available: false,
      driver: null,
      cdpEndpoint: null
    };
  }

  // (a) Injected driver
  const hasInjectedDriver =
    typeof opts.driver === 'function' ||
    (opts.driver &&
      typeof opts.driver === 'object' &&
      (Boolean(opts.driver.chromium) ||
        typeof opts.driver.launch === 'function' ||
        typeof opts.driver.connectOverCDP === 'function'));
  if (hasInjectedDriver) {
    return {
      backend: 'injected-driver',
      available: true,
      driver: opts.driver,
      cdpEndpoint: validatedCdp
    };
  }

  // (b) Optional dynamic import('playwright') / import('playwright-core')
  for (const pkgName of ['playwright', 'playwright-core']) {
    try {
      const mod = await importer(pkgName);
      const candidate = mod?.default && (mod.default.chromium || mod.default.launch || mod.default.connectOverCDP)
        ? mod.default
        : mod;
      if (
        candidate &&
        (candidate.chromium || typeof candidate.launch === 'function' || typeof candidate.connectOverCDP === 'function')
      ) {
        return {
          backend: pkgName,
          available: true,
          driver: candidate,
          cdpEndpoint: validatedCdp
        };
      }
    } catch {
      // Optional dependency absent — continue cleanly
    }
  }

  // (c) Validated CDP endpoint without Playwright installed
  if (validatedCdp) {
    return {
      backend: 'cdp',
      available: true,
      driver: null,
      cdpEndpoint: validatedCdp
    };
  }

  // (d) Pure-Node fallback
  return {
    backend: 'node-spa-fallback',
    available: false,
    driver: null,
    cdpEndpoint: null
  };
}

function normalizeAllowedOrigins(rawAllowedOrigins, { allowPrivate = false } = {}) {
  const set = new Set();
  if (!Array.isArray(rawAllowedOrigins)) return set;
  for (const item of rawAllowedOrigins) {
    if (typeof item !== 'string' || !item.trim()) continue;
    const check = validateTargetUrl(item.trim(), { allowPrivate });
    if (!check.valid) continue;
    try {
      set.add(new URL(check.normalized).origin);
    } catch {}
  }
  return set;
}

export function isDestructiveOrLogoutUrl(rawUrlOrPath) {
  const s = String(rawUrlOrPath || '');
  if (!s) return false;
  if (LOGOUT_URL_RE.test(s)) return true;
  try {
    const parsed = /^https?:\/\//i.test(s) ? new URL(s) : new URL(s, 'https://target.local');
    const combined = `${parsed.pathname || ''}${parsed.search || ''}${parsed.hash || ''}`;
    if (LOGOUT_URL_RE.test(combined)) return true;
    const tokens = combined
      .replace(/([a-z])([A-Z])/g, '$1/$2')
      .split(/[\/?&#=_-]+/)
      .filter(Boolean);
    return tokens.some((tok) => /^(?:delete|destroy|drop|purge|logout|signout)$/i.test(tok));
  } catch {
    const tokens = s
      .replace(/([a-z])([A-Z])/g, '$1/$2')
      .split(/[\/?&#=_-]+/)
      .filter(Boolean);
    return LOGOUT_URL_RE.test(s) || tokens.some((tok) => /^(?:delete|destroy|drop|purge|logout|signout)$/i.test(tok));
  }
}

function isSpaHashUrl(rawUrl) {
  const idx = String(rawUrl || '').indexOf('#');
  if (idx === -1) return false;
  const frag = String(rawUrl).slice(idx + 1);
  return frag.startsWith('/') || frag.startsWith('!/');
}

function buildCanonicalNavKey(urlStr) {
  const parsed = new URL(urlStr);
  const hashPart = isSpaHashUrl(urlStr) ? parsed.hash : '';
  const pathNorm = (parsed.pathname || '/').replace(/\/+$/, '') || '/';
  return `${parsed.origin}${pathNorm}${parsed.search || ''}${hashPart}`;
}

function evaluateCrawlUrl(rawCandidate, basePageUrl, {
  startOrigin,
  allowedOriginsSet,
  allowPrivate = false,
  checkDestructive = true,
  guard = null,
  scopeRules = null
} = {}) {
  const raw = String(rawCandidate ?? '').trim();
  if (!raw || raw === '#' || raw === '#!' || raw.length > 2048) {
    return { allowed: false, reason: 'Empty or oversized URL', category: 'invalid' };
  }

  if (NON_HTTP_NAV_RE.test(raw)) {
    const protoMatch = raw.match(/^([a-z][a-z0-9+.-]*):/i);
    return {
      allowed: false,
      url: redactUrlSecrets(raw),
      reason: `Unsafe protocol "${protoMatch ? protoMatch[1] : 'unknown'}:" blocked`,
      category: 'protocol'
    };
  }

  let resolvedObj;
  try {
    resolvedObj = new URL(raw, basePageUrl);
  } catch {
    return { allowed: false, url: redactUrlSecrets(raw), reason: 'Malformed URL', category: 'invalid' };
  }

  if (resolvedObj.protocol !== 'http:' && resolvedObj.protocol !== 'https:') {
    return {
      allowed: false,
      url: redactUrlSecrets(resolvedObj.href),
      reason: `Unsupported protocol "${resolvedObj.protocol}"`,
      category: 'protocol'
    };
  }

  const preserveHash = isSpaHashUrl(resolvedObj.href);
  if (!preserveHash) {
    resolvedObj.hash = '';
  }
  const normalizedUrl = !preserveHash && resolvedObj.pathname === '/' && !resolvedObj.search
    ? resolvedObj.href.replace(/\/+$/, '')
    : resolvedObj.href;

  const urlCheck = validateTargetUrl(normalizedUrl, { allowPrivate });
  if (!urlCheck.valid) {
    return {
      allowed: false,
      url: redactUrlSecrets(normalizedUrl),
      reason: urlCheck.error || 'SSRF validation failed',
      category: 'ssrf'
    };
  }

  if (startOrigin && resolvedObj.origin !== startOrigin && !allowedOriginsSet?.has(resolvedObj.origin)) {
    return {
      allowed: false,
      url: redactUrlSecrets(normalizedUrl),
      reason: `Cross-origin URL "${resolvedObj.origin}" blocked`,
      category: 'cross-origin'
    };
  }

  if (guard || scopeRules) {
    const gate = runAssetGateCheck(normalizedUrl, { guard, scopeRules, alwaysBuiltin: true });
    if (gate && gate.allowed === false) {
      return {
        allowed: false,
        url: redactUrlSecrets(normalizedUrl),
        reason: gate.reason || 'Blocked by scope gate',
        category: 'governance'
      };
    }
  }

  if (checkDestructive && isDestructiveOrLogoutUrl(normalizedUrl)) {
    return {
      allowed: false,
      url: redactUrlSecrets(normalizedUrl),
      reason: 'Destructive or logout route excluded',
      category: 'destructive-or-logout'
    };
  }

  return {
    allowed: true,
    url: normalizedUrl,
    redactedUrl: redactUrlSecrets(normalizedUrl),
    canonicalKey: buildCanonicalNavKey(normalizedUrl),
    isHashRoute: preserveHash
  };
}

function normalizeScriptTemplatePath(rawExpr) {
  let s = String(rawExpr || '').trim();
  if (!s) return '';
  if (s.startsWith('${')) {
    const closeIdx = s.indexOf('}');
    if (closeIdx !== -1 && closeIdx < 64 && s.slice(closeIdx + 1).startsWith('/')) {
      s = s.slice(closeIdx + 1);
    }
  }
  return s.replace(/\$\{[^}\r\n]{1,64}\}/g, '{param}');
}

function isLikelyStaticOrNoisePath(candidatePath) {
  const s = String(candidatePath || '').trim();
  if (!s) return true;
  if (s.startsWith('./') || s.startsWith('../') || s.startsWith('@/')) return true;
  if (/^(?:application|text|image|audio|video|font|multipart)\//i.test(s)) return true;
  if (/^\/_(?:app|document|error|not-found)(?:\/|$)/i.test(s)) return true;
  if (/^(?:\*|\*\*|null|undefined|true|false)$/i.test(s)) return true;
  if (/\s/.test(s)) return true;
  if (STATIC_ASSET_EXT_RE.test(s)) return true;
  return false;
}

function cleanRouteDisplayPath(urlOrPath) {
  const raw = String(urlOrPath || '').trim();
  if (!raw) return '/';
  if (raw.startsWith('#')) return redactUrlSecrets(raw);
  try {
    if (/^https?:\/\//i.test(raw)) {
      const u = new URL(raw);
      const p = safeDecodeURIComponent((u.pathname || '/') + (u.search || '') + (isSpaHashUrl(raw) ? u.hash : ''));
      return redactUrlSecrets(p.replace(/%7Bparam%7D/gi, '{param}'));
    }
  } catch {}
  return redactUrlSecrets(raw.replace(/%7Bparam%7D/gi, '{param}'));
}

function execBounded(regex, text, limit = MAX_MATCHES_PER_PATTERN) {
  const matches = [];
  regex.lastIndex = 0;
  let m;
  while (matches.length < limit && (m = regex.exec(text)) !== null) {
    matches.push(m);
    if (m[0].length === 0) regex.lastIndex++;
  }
  return matches;
}

/**
 * Extracts SPA client routes (React Router, Vue Router, Next.js, Angular, hash routes),
 * API calls (`fetch`, `axios`, `HttpClient`, `$http`), and GraphQL operations from script text
 * using bounded, linear-time, ReDoS-safe patterns.
 *
 * @param {string} scriptText
 * @param {string} [baseUrl='https://target.local/']
 * @param {{ allowPrivate?: boolean, allowedOrigins?: string[], maxScriptBytes?: number }} [options={}]
 * @returns {{
 *   routes: Array<{ path: string, url: string | null, framework: string, kind: 'route' | 'hash' }>,
 *   apiEndpoints: Array<{ url: string, path: string, method: string, source: string }>,
 *   graphqlOperations: Array<{ operationType: string, operationName: string, endpoint: string | null }>,
 *   blockedUrls: Array<{ url: string, reason: string, category: string }>
 * }}
 */
export function extractSpaRoutesFromScripts(scriptText, baseUrl = 'https://target.local/', options = {}) {
  const maxBytes = clampInt(options?.maxScriptBytes, DEFAULT_MAX_SCRIPT_BYTES, 1024, DEFAULT_MAX_SCRIPT_BYTES);
  const text = typeof scriptText === 'string' ? scriptText.slice(0, maxBytes) : '';
  if (!text.trim()) {
    return { routes: [], apiEndpoints: [], graphqlOperations: [], blockedUrls: [] };
  }

  const allowPrivate = Boolean(options?.allowPrivate);
  const allowedOriginsSet = normalizeAllowedOrigins(options?.allowedOrigins, { allowPrivate });

  let baseObj = null;
  let startOrigin = null;
  if (typeof baseUrl === 'string' && baseUrl.trim()) {
    try {
      baseObj = new URL(baseUrl.trim());
      if (baseObj.protocol === 'http:' || baseObj.protocol === 'https:') {
        startOrigin = baseObj.origin;
      } else {
        baseObj = null;
      }
    } catch {
      baseObj = null;
    }
  }
  const effectiveBase = baseObj ? baseObj.href : 'https://target.local/';

  const routeMap = new Map();
  const apiMap = new Map();
  const gqlMap = new Map();
  const blockedMap = new Map();

  const recordBlocked = (entry) => {
    if (blockedMap.size >= MAX_BLOCKED_URLS) return;
    const key = `${entry.category || 'blocked'}::${entry.url || entry.reason}`;
    if (!blockedMap.has(key)) {
      blockedMap.set(key, {
        url: String(entry.url || '').slice(0, 512),
        reason: String(entry.reason || 'Blocked').slice(0, 200),
        category: entry.category || 'blocked'
      });
    }
  };

  const addRoute = (rawCandidate, framework = 'generic') => {
    let candidate = normalizeScriptTemplatePath(rawCandidate);
    if (!candidate) return;

    if (NON_HTTP_NAV_RE.test(candidate)) {
      recordBlocked({
        url: redactUrlSecrets(candidate),
        reason: 'Unsafe protocol in script route',
        category: 'protocol'
      });
      return;
    }

    const isHash = candidate.startsWith('#/') || candidate.startsWith('#!/');
    if (!isHash && !candidate.startsWith('/') && !/^https?:\/\//i.test(candidate)) {
      if (isLikelyStaticOrNoisePath(candidate)) return;
      if (!/^[A-Za-z0-9_/:*.-]{1,160}$/.test(candidate)) return;
      candidate = `/${candidate}`;
    }

    if (!isHash && isLikelyStaticOrNoisePath(candidate)) return;

    const evalRes = evaluateCrawlUrl(candidate, effectiveBase, {
      startOrigin,
      allowedOriginsSet,
      allowPrivate,
      checkDestructive: false
    });

    if (!evalRes.allowed) {
      recordBlocked(evalRes);
      return;
    }

    const displayPath = isHash
      ? redactUrlSecrets(candidate)
      : cleanRouteDisplayPath(evalRes.url);
    const key = `${framework}::${displayPath}`;
    if (!routeMap.has(key)) {
      routeMap.set(key, {
        path: displayPath,
        url: baseObj ? evalRes.redactedUrl.replace(/%7Bparam%7D/gi, '{param}') : null,
        framework,
        kind: isHash ? 'hash' : 'route'
      });
    }
  };

  const addApiEndpoint = (rawCandidate, method = 'GET', source = 'fetch') => {
    const candidate = normalizeScriptTemplatePath(rawCandidate);
    if (!candidate) return;
    if (NON_HTTP_NAV_RE.test(candidate)) {
      recordBlocked({
        url: redactUrlSecrets(candidate),
        reason: 'Unsafe protocol in API call',
        category: 'protocol'
      });
      return;
    }
    if (!candidate.startsWith('/') && !/^https?:\/\//i.test(candidate)) {
      return;
    }

    const evalRes = evaluateCrawlUrl(candidate, effectiveBase, {
      startOrigin,
      allowedOriginsSet,
      allowPrivate,
      checkDestructive: false
    });

    if (!evalRes.allowed) {
      recordBlocked(evalRes);
      return;
    }

    const upperMethod = String(method || 'GET').toUpperCase();
    const redactedUrl = evalRes.redactedUrl.replace(/%7Bparam%7D/gi, '{param}');
    const displayPath = cleanRouteDisplayPath(redactedUrl);
    const key = `${upperMethod}::${redactedUrl}`;
    if (!apiMap.has(key)) {
      apiMap.set(key, {
        url: baseObj ? redactedUrl : displayPath,
        path: displayPath,
        method: upperMethod,
        source
      });
    }
  };

  // 1. JSX / HTML component routes: <Route path="...">, <Link to/href="...">, <router-link to="...">
  const jsxRouteRe = /<(?:Route|IndexRoute|Link|NavLink|router-link)\b[^<>]{0,240}\b(?:path|to|href)\s*=\s*(?:"(\/[^"<>\\\s]{0,180})"|'(\/[^'<>\\\s]{0,180})')/gi;
  for (const m of execBounded(jsxRouteRe, text)) {
    const tagLower = m[0].slice(0, 14).toLowerCase();
    const rawPath = m[1] ?? m[2] ?? '';
    const fw = tagLower.startsWith('<router-link')
      ? 'vue-router'
      : /\bhref\s*=/i.test(m[0])
        ? 'next'
        : 'react-router';
    if (rawPath) addRoute(rawPath, fw);
  }

  // 2. Object route configs: { path: '/...' } (React, Vue, Angular)
  const objPathRe = /\bpath\s*:\s*(?:"([^"\\\r\n]{1,180})"|'([^'\\\r\n]{1,180})')/g;
  for (const m of execBounded(objPathRe, text)) {
    const rawPath = (m[1] ?? m[2] ?? '').trim();
    if (!rawPath) continue;
    const ctxAfter = text.slice(m.index, Math.min(text.length, m.index + 240));
    const fw = /\b(?:loadChildren|canActivate|redirectTo)\b/.test(ctxAfter)
      ? 'angular'
      : /\b(?:element|ErrorBoundary|loader)\b/.test(ctxAfter)
        ? 'react-router'
        : /\b(?:component|children|meta|name)\b/.test(ctxAfter)
          ? (rawPath.startsWith('/') ? 'vue-router' : 'angular')
          : 'generic';
    addRoute(rawPath, fw);
  }

  // 3. Imperative router navigation: router.push/replace/navigateByUrl, history.push, navigate
  const navCallRe = /\b(?:this\.\$?router|\$?router|Router|history)\s*\.\s*(?:push|replace|navigateByUrl|go)\s*\(\s*(?:"([^"\\\r\n]{1,180})"|'([^'\\\r\n]{1,180})'|`([^`\\\r\n]{1,180})`|\{\s*path\s*:\s*(?:"([^"\\\r\n]{1,180})"|'([^'\\\r\n]{1,180})'))/g;
  for (const m of execBounded(navCallRe, text)) {
    const rawPath = m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? '';
    if (rawPath) {
      const fw = m[0].includes('$router') ? 'vue-router' : m[0].includes('navigateByUrl') ? 'angular' : 'next';
      addRoute(rawPath, fw);
    }
  }

  const standaloneNavRe = /(?<![.\w$])navigate\s*\(\s*(?:"((?:\/|javascript:|data:|file:)[^"\\\r\n]{0,180})"|'((?:\/|javascript:|data:|file:)[^'\\\r\n]{0,180})')/gi;
  for (const m of execBounded(standaloneNavRe, text)) {
    const rawPath = m[1] ?? m[2] ?? '';
    if (rawPath) addRoute(rawPath, 'react-router');
  }

  const ngNavArrayRe = /\b(?:this\.)?router\s*\.\s*navigate\s*\(\s*\[\s*(?:"([^"\\\r\n]{1,180})"|'([^'\\\r\n]{1,180})')/g;
  for (const m of execBounded(ngNavArrayRe, text)) {
    const rawPath = m[1] ?? m[2] ?? '';
    if (rawPath) addRoute(rawPath, 'angular');
  }

  // 4. AngularJS $routeProvider.when / $stateProvider.state
  const ngWhenRe = /\.\s*when\s*\(\s*(?:"([^"\\\r\n]{1,180})"|'([^'\\\r\n]{1,180})')/g;
  for (const m of execBounded(ngWhenRe, text)) {
    const rawPath = m[1] ?? m[2] ?? '';
    if (rawPath) addRoute(rawPath, 'angular');
  }

  const ngStateRe = /\.\s*state\s*\(\s*(?:"[^"\\\r\n]{1,80}"|'[^'\\\r\n]{1,80}')\s*,\s*\{[^}]{0,240}\burl\s*:\s*(?:"([^"\\\r\n]{1,180})"|'([^'\\\r\n]{1,180})')/g;
  for (const m of execBounded(ngStateRe, text)) {
    const rawPath = m[1] ?? m[2] ?? '';
    if (rawPath) addRoute(rawPath, 'angular');
  }

  // 5. Next.js build manifest / sortedPages / _next/data
  const nextSortedRe = /\bsortedPages\s*[:=]\s*\[([^\]]{1,2048})\]/g;
  for (const m of execBounded(nextSortedRe, text)) {
    const inner = m[1] || '';
    const itemRe = /(?:"(\/[^"\\\r\n]{0,180})"|'(\/[^'\\\r\n]{0,180})')/g;
    for (const im of execBounded(itemRe, inner, 100)) {
      const p = im[1] ?? im[2] ?? '';
      if (p) addRoute(p, 'next');
    }
  }

  const nextDataRe = /\/_next\/data\/[A-Za-z0-9_-]{1,64}(\/[A-Za-z0-9._~/%-]{1,180})\.json/g;
  for (const m of execBounded(nextDataRe, text)) {
    const p = m[1] === '/index' ? '/' : m[1].replace(/\/index$/, '') || '/';
    addRoute(p, 'next');
  }

  // 6. Hash routes (#/..., #!/...)
  const hashRouteRe = /(?:["'`])(#!?\/[A-Za-z0-9._~!$()*+,;=:@%\/\-:?&]{0,180})(?=["'`])/g;
  for (const m of execBounded(hashRouteRe, text)) {
    if (m[1]) addRoute(m[1], 'hash');
  }

  // 7. API Calls: fetch(...)
  const fetchCallRe = /\bfetch\s*\(\s*(?:"([^"\\\r\n]{1,240})"|'([^'\\\r\n]{1,240})'|`([^`\\\r\n]{1,240})`)/g;
  for (const m of execBounded(fetchCallRe, text)) {
    const urlLit = m[1] ?? m[2] ?? m[3] ?? '';
    const rawTail = text.slice(m.index + m[0].length, Math.min(text.length, m.index + m[0].length + 280));
    const endCallIdx = rawTail.indexOf(');');
    const tail = endCallIdx !== -1 ? rawTail.slice(0, endCallIdx) : rawTail;
    let method = 'GET';
    if (/^\s*,\s*\{/.test(tail)) {
      const methodMatch = tail.match(/\bmethod\s*:\s*(?:"([A-Za-z]{3,10})"|'([A-Za-z]{3,10})')/i);
      const hasBody = /\bbody\s*:/i.test(tail);
      method = (methodMatch?.[1] ?? methodMatch?.[2] ?? (hasBody ? 'POST' : 'GET')).toUpperCase();
    }
    addApiEndpoint(urlLit, method, 'fetch');
  }

  // 8. API Calls: axios.method(...) and axios({...})
  const axiosMethodRe = /\baxios\s*\.\s*(get|post|put|patch|delete|head|options|request)\s*(?:<[^>\r\n]{1,64}>)?\s*\(\s*(?:"([^"\\\r\n]{1,240})"|'([^'\\\r\n]{1,240})'|`([^`\\\r\n]{1,240})`)/gi;
  for (const m of execBounded(axiosMethodRe, text)) {
    const method = m[1].toUpperCase() === 'REQUEST' ? 'GET' : m[1].toUpperCase();
    const urlLit = m[2] ?? m[3] ?? m[4] ?? '';
    addApiEndpoint(urlLit, method, 'axios');
  }

  const axiosObjRe = /\baxios\s*\(\s*\{/g;
  for (const m of execBounded(axiosObjRe, text)) {
    const slice = text.slice(m.index, Math.min(text.length, m.index + 320));
    const urlM = slice.match(/\burl\s*:\s*(?:"([^"\\\r\n]{1,240})"|'([^'\\\r\n]{1,240})'|`([^`\\\r\n]{1,240})`)/);
    if (!urlM) continue;
    const methodM = slice.match(/\bmethod\s*:\s*(?:"([A-Za-z]{3,10})"|'([A-Za-z]{3,10})')/i);
    const method = (methodM?.[1] ?? methodM?.[2] ?? 'GET').toUpperCase();
    addApiEndpoint(urlM[1] ?? urlM[2] ?? urlM[3] ?? '', method, 'axios');
  }

  // 9. Angular HttpClient / $http
  const httpClientRe = /\b(?:this\.)?(?:httpClient|http|\$http)\s*\.\s*(get|post|put|patch|delete|head|options)\s*(?:<[^>\r\n]{1,64}>)?\s*\(\s*(?:"([^"\\\r\n]{1,240})"|'([^'\\\r\n]{1,240})'|`([^`\\\r\n]{1,240})`)/gi;
  for (const m of execBounded(httpClientRe, text)) {
    const method = m[1].toUpperCase();
    const urlLit = m[2] ?? m[3] ?? m[4] ?? '';
    addApiEndpoint(urlLit, method, 'httpClient');
  }

  // 10. Explicit GraphQL endpoints & operations
  const gqlEndpoints = [];
  const gqlUrlRe = /(?:["'`])((?:https?:\/\/[^"'\\\s]{1,180})?\/(?:[A-Za-z0-9._-]{1,40}\/){0,5}graphql[A-Za-z0-9._/?=&-]{0,120})(?=["'`])/gi;
  for (const m of execBounded(gqlUrlRe, text)) {
    const ep = m[1];
    if (!ep) continue;
    addApiEndpoint(ep, 'POST', 'graphql');
    const resolvedGql = evaluateCrawlUrl(ep, effectiveBase, {
      startOrigin,
      allowedOriginsSet,
      allowPrivate,
      checkDestructive: false
    });
    if (resolvedGql.allowed) {
      gqlEndpoints.push(baseObj ? resolvedGql.redactedUrl : cleanRouteDisplayPath(ep));
    }
  }

  const defaultGqlEndpoint = gqlEndpoints[0] || null;

  const gqlOpRe = /\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s*(?:\([^()\r\n]{0,240}\))?\s*\{/g;
  for (const m of execBounded(gqlOpRe, text)) {
    const operationType = m[1].toLowerCase();
    const operationName = m[2];
    const key = `${operationType}::${operationName}`;
    if (!gqlMap.has(key)) {
      gqlMap.set(key, {
        operationType,
        operationName,
        endpoint: defaultGqlEndpoint
      });
    }
  }

  const gqlOpNameRe = /\boperationName\s*:\s*(?:"([A-Za-z_][A-Za-z0-9_]{0,63})"|'([A-Za-z_][A-Za-z0-9_]{0,63})')/g;
  for (const m of execBounded(gqlOpNameRe, text)) {
    const operationName = m[1] ?? m[2] ?? '';
    if (!operationName) continue;
    const objStart = Math.max(0, text.lastIndexOf('{', m.index));
    const closeBrace = text.indexOf('}', m.index);
    const objEnd = closeBrace === -1 ? Math.min(text.length, m.index + 240) : Math.min(text.length, closeBrace);
    const localCtx = text.slice(Math.max(objStart, m.index - 200), Math.min(objEnd, m.index + 200));
    const qMatch = localCtx.match(/\bquery\s*:\s*["'`]\s*(mutation|subscription|query)\b/i);
    const operationType = qMatch ? qMatch[1].toLowerCase() : 'query';
    const key = `${operationType}::${operationName}`;
    if (!gqlMap.has(key)) {
      gqlMap.set(key, {
        operationType,
        operationName,
        endpoint: defaultGqlEndpoint
      });
    }
  }

  return {
    routes: Array.from(routeMap.values()),
    apiEndpoints: Array.from(apiMap.values()),
    graphqlOperations: Array.from(gqlMap.values()),
    blockedUrls: Array.from(blockedMap.values())
  };
}

function parseTagAttrs(attrStr) {
  const attrs = Object.create(null);
  const re = /([A-Za-z_:][-A-Za-z0-9_:.]{0,63})\s*(?:=\s*(?:"([^"<>]{0,512})"|'([^'<>]{0,512})'|([^\s"'=<>`]{1,512})))?/g;
  for (const m of execBounded(re, attrStr, 40)) {
    const key = m[1].toLowerCase();
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    attrs[key] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return attrs;
}

function extractInlineAndExternalScriptsFromHtml(html, baseUrl) {
  const bounded = String(html || '').slice(0, DEFAULT_MAX_HTML_BYTES);
  const lower = bounded.toLowerCase();
  const inlineChunks = [];
  const scriptUrls = [];
  let inlineTotal = 0;

  let cursor = 0;
  let tagsSeen = 0;
  while (cursor < lower.length && tagsSeen < 300) {
    const startIdx = lower.indexOf('<script', cursor);
    if (startIdx === -1) break;
    tagsSeen++;

    const after = lower[startIdx + 7];
    if (after && after !== '>' && after !== '/' && !/\s/.test(after)) {
      cursor = startIdx + 7;
      continue;
    }

    const openEnd = bounded.indexOf('>', startIdx + 7);
    if (openEnd === -1) break;

    const attrsText = bounded.slice(startIdx + 7, openEnd);
    const attrs = parseTagAttrs(attrsText);
    const scriptType = String(attrs.type || '').trim().toLowerCase();

    if (attrs.src) {
      scriptUrls.push(attrs.src);
    }

    const closeIdx = lower.indexOf('</script', openEnd + 1);
    if (closeIdx === -1) {
      cursor = openEnd + 1;
      continue;
    }
    const closeEnd = bounded.indexOf('>', closeIdx + 8);
    if (closeEnd === -1) break;

    if (
      !attrs.src &&
      (!scriptType || /^(?:text\/javascript|application\/javascript|application\/ecmascript|text\/ecmascript|module)$/.test(scriptType))
    ) {
      const body = bounded.slice(openEnd + 1, closeIdx).trim();
      if (body && inlineTotal < DEFAULT_MAX_SCRIPT_BYTES) {
        const remaining = DEFAULT_MAX_SCRIPT_BYTES - inlineTotal;
        const slice = body.slice(0, remaining);
        inlineChunks.push(slice);
        inlineTotal += slice.length;
      }
    }

    cursor = closeEnd + 1;
  }

  return {
    inlineScriptText: inlineChunks.join('\n'),
    scriptUrls
  };
}

function extractHtmlDocumentInfo(html, baseUrl) {
  const bounded = String(html || '').slice(0, DEFAULT_MAX_HTML_BYTES);
  const links = [];
  const forms = [];

  let title = '';
  const titleStart = bounded.toLowerCase().indexOf('<title');
  if (titleStart !== -1) {
    const tOpenEnd = bounded.indexOf('>', titleStart);
    const tClose = tOpenEnd !== -1 ? bounded.toLowerCase().indexOf('</title>', tOpenEnd + 1) : -1;
    if (tOpenEnd !== -1 && tClose !== -1 && tClose - tOpenEnd < 512) {
      title = bounded.slice(tOpenEnd + 1, tClose).replace(/\s+/g, ' ').trim();
    }
  }

  // Extract links from <a ...>, <area ...>, <link rel="modulepreload" ...>
  const linkTagRe = /<(a|area|button)\b([^<>]{0,1024})>/gi;
  for (const m of execBounded(linkTagRe, bounded, 500)) {
    const attrs = parseTagAttrs(m[2] || '');
    for (const attrKey of ['href', 'routerlink', 'ng-href', 'data-href', 'data-url', 'to']) {
      if (attrs[attrKey]) {
        links.push({ url: attrs[attrKey], label: attrs['aria-label'] || attrs.title || '' });
      }
    }
  }

  // Extract forms
  const lower = bounded.toLowerCase();
  let formCursor = 0;
  let formCount = 0;
  while (formCursor < lower.length && formCount < 100) {
    const fStart = lower.indexOf('<form', formCursor);
    if (fStart === -1) break;
    formCount++;
    const fOpenEnd = bounded.indexOf('>', fStart + 5);
    if (fOpenEnd === -1) break;
    const formAttrs = parseTagAttrs(bounded.slice(fStart + 5, fOpenEnd));
    const fClose = lower.indexOf('</form', fOpenEnd + 1);
    const formInnerEnd = fClose !== -1 ? Math.min(fClose, fOpenEnd + 32768) : Math.min(bounded.length, fOpenEnd + 16384);
    const formInner = bounded.slice(fOpenEnd + 1, formInnerEnd);

    const fields = [];
    const seenFields = new Set();
    const inputRe = /<(?:input|select|textarea)\b([^<>]{0,512})>/gi;
    for (const im of execBounded(inputRe, formInner, 80)) {
      const iAttrs = parseTagAttrs(im[1] || '');
      const name = String(iAttrs.name || iAttrs.id || '').trim();
      if (!name || seenFields.has(name)) continue;
      seenFields.add(name);
      const type = String(iAttrs.type || 'text').toLowerCase();
      const rawVal = iAttrs.value ?? '';
      const safeVal = (type === 'password' || SENSITIVE_PARAM_KEY_RE.test(name))
        ? (rawVal ? '<REDACTED>' : '')
        : redactSecretsInText(String(rawVal)).slice(0, 128);
      fields.push({ name, type, value: safeVal });
    }

    forms.push({
      action: formAttrs.action || baseUrl,
      method: String(formAttrs.method || 'GET').toUpperCase(),
      fields
    });

    formCursor = fClose !== -1 ? fClose + 7 : fOpenEnd + 1;
  }

  const { inlineScriptText, scriptUrls } = extractInlineAndExternalScriptsFromHtml(bounded, baseUrl);

  return {
    title,
    links,
    forms,
    inlineScriptText,
    scriptUrls
  };
}

function browserInitScriptFn() {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  if (window.__secscanHookInstalled) return;
  window.__secscanHookInstalled = true;
  window.__secscanSpaRoutes = [];
  window.__secscanDomSinks = [];

  const pushRoute = (url, trigger) => {
    try {
      if (window.__secscanSpaRoutes.length >= 100) return;
      const resolved = new URL(String(url || location.href), location.href);
      window.__secscanSpaRoutes.push({
        url: resolved.href,
        path: (resolved.pathname || '/') + (resolved.search || '') + (resolved.hash || ''),
        trigger: String(trigger || 'navigation')
      });
    } catch {}
  };

  const recordSink = (sink, val) => {
    try {
      if (window.__secscanDomSinks.length >= 50) return;
      window.__secscanDomSinks.push({
        sink: String(sink),
        preview: String(val ?? '').slice(0, 160),
        url: String(location.href || ''),
        sourceType: 'runtime'
      });
    } catch {}
  };

  try {
    const origPushState = history.pushState;
    history.pushState = function (_state, _title, url) {
      if (url !== undefined && url !== null) pushRoute(url, 'pushState');
      return origPushState.apply(this, arguments);
    };
    const origReplaceState = history.replaceState;
    history.replaceState = function (_state, _title, url) {
      if (url !== undefined && url !== null) pushRoute(url, 'replaceState');
      return origReplaceState.apply(this, arguments);
    };
  } catch {}

  try {
    window.addEventListener('hashchange', () => pushRoute(location.href, 'hashchange'));
  } catch {}

  try {
    const innerDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (innerDesc && innerDesc.set) {
      Object.defineProperty(Element.prototype, 'innerHTML', {
        configurable: true,
        enumerable: innerDesc.enumerable,
        get: innerDesc.get,
        set: function (val) {
          recordSink('innerHTML', val);
          return innerDesc.set.call(this, val);
        }
      });
    }
    const outerDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
    if (outerDesc && outerDesc.set) {
      Object.defineProperty(Element.prototype, 'outerHTML', {
        configurable: true,
        enumerable: outerDesc.enumerable,
        get: outerDesc.get,
        set: function (val) {
          recordSink('outerHTML', val);
          return outerDesc.set.call(this, val);
        }
      });
    }
    const origInsertAdjacentHTML = Element.prototype.insertAdjacentHTML;
    if (typeof origInsertAdjacentHTML === 'function') {
      Element.prototype.insertAdjacentHTML = function (_position, html) {
        recordSink('insertAdjacentHTML', html);
        return origInsertAdjacentHTML.apply(this, arguments);
      };
    }
  } catch {}

  try {
    const origWrite = document.write;
    document.write = function () {
      recordSink('document.write', Array.prototype.join.call(arguments, ''));
      return origWrite.apply(this, arguments);
    };
  } catch {}

  try {
    const origEval = window.eval;
    window.eval = function (code) {
      recordSink('eval', code);
      return origEval.call(this, code);
    };
  } catch {}
}

function domExtractionFn() {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return {
      title: '',
      url: '',
      links: [],
      ariaRoutes: [],
      forms: [],
      inlineScripts: '',
      runtimeRoutes: [],
      runtimeDomSinks: []
    };
  }
  const links = [];
  const seenLinks = new Set();
  const pushLink = (url, label) => {
    if (!url || seenLinks.size >= 300) return;
    const val = String(url).trim();
    if (!val || seenLinks.has(val)) return;
    seenLinks.add(val);
    links.push({ url: val, label: String(label || '').trim().slice(0, 120) });
  };

  document.querySelectorAll('a[href], [data-href], [data-url], [routerlink], [ng-href], [to]').forEach((el) => {
    const raw =
      el.getAttribute('href') ||
      el.getAttribute('routerlink') ||
      el.getAttribute('ng-href') ||
      el.getAttribute('data-href') ||
      el.getAttribute('data-url') ||
      el.getAttribute('to');
    const label = el.getAttribute('aria-label') || el.textContent || '';
    pushLink(raw, label);
  });

  const ariaRoutes = [];
  document.querySelectorAll('button, [role="link"], [role="menuitem"], [role="tab"]').forEach((el) => {
    if (ariaRoutes.length >= 100) return;
    const label = (el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 120);
    const target = el.getAttribute('href') || el.getAttribute('data-route') || el.getAttribute('data-href') || el.getAttribute('to') || '';
    const typeAttr = (el.getAttribute('type') || '').toLowerCase();
    ariaRoutes.push({
      tag: el.tagName.toLowerCase(),
      role: el.getAttribute('role') || '',
      type: typeAttr,
      label,
      target
    });
  });

  const forms = [];
  document.querySelectorAll('form').forEach((form) => {
    if (forms.length >= 50) return;
    const fields = [];
    form.querySelectorAll('input, select, textarea').forEach((inp) => {
      const name = inp.getAttribute('name') || inp.getAttribute('id') || '';
      if (!name) return;
      fields.push({
        name,
        type: (inp.getAttribute('type') || inp.tagName || 'text').toLowerCase(),
        value: (inp.getAttribute('type') || '').toLowerCase() === 'password' ? '<REDACTED>' : String(inp.value || '').slice(0, 128)
      });
    });
    forms.push({
      action: form.getAttribute('action') || location.href,
      method: (form.getAttribute('method') || 'GET').toUpperCase(),
      fields
    });
  });

  const inlineScripts = [];
  let totalChars = 0;
  document.querySelectorAll('script:not([src])').forEach((s) => {
    if (totalChars >= 262144) return;
    const txt = s.textContent || '';
    if (txt.trim()) {
      inlineScripts.push(txt.slice(0, 262144 - totalChars));
      totalChars += txt.length;
    }
  });

  return {
    title: document.title || '',
    url: location.href,
    links,
    ariaRoutes,
    forms,
    inlineScripts: inlineScripts.join('\n'),
    runtimeRoutes: Array.isArray(window.__secscanSpaRoutes) ? window.__secscanSpaRoutes : [],
    runtimeDomSinks: Array.isArray(window.__secscanDomSinks) ? window.__secscanDomSinks : []
  };
}

function inferSpaScopeRuleType(pattern) {
  const pat = String(pattern || '').trim();
  if (/^https?:\/\//i.test(pat)) return 'fuzzy_url';
  if (/\/\d{1,3}$/.test(pat)) return 'cidr';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(pat) || pat.includes(':')) return 'exact_ip';
  if (/^[\d.*]+$/.test(pat) && pat.includes('.')) return 'fuzzy_ip';
  return 'fuzzy_domain';
}

function normalizeSpaScopeRules(scopeRules) {
  if (!scopeRules) return [];
  const rawList = Array.isArray(scopeRules)
    ? scopeRules
    : String(scopeRules).split(',').map((s) => s.trim()).filter(Boolean);

  const normalized = [];
  for (const item of rawList) {
    if (!item) continue;
    if (typeof item === 'object') {
      const pattern = String(item.pattern ?? item.value ?? '').trim();
      if (!pattern) continue;
      const existingType = item.ruleType || item.rule_type || item.kind || item.type;
      const ruleType = existingType ? String(existingType).toLowerCase() : inferSpaScopeRuleType(pattern);
      let isAllowed = true;
      if (typeof item.isAllowed === 'boolean') isAllowed = item.isAllowed;
      else if (typeof item.is_allowed === 'boolean') isAllowed = item.is_allowed;
      else if (typeof item.is_allowed === 'number') isAllowed = item.is_allowed !== 0;
      else {
        const act = String(item.action || item.effect || item.constraint_type || item.constraintType || '').toLowerCase();
        if (act === 'deny' || act === 'block') isAllowed = false;
      }
      normalized.push({
        ...item,
        ruleType,
        pattern,
        isAllowed,
        action: item.action || (isAllowed ? 'allow' : 'deny')
      });
      continue;
    }

    let raw = String(item).trim();
    if (!raw) continue;

    let isAllowed = true;
    if (raw.startsWith('!')) {
      isAllowed = false;
      raw = raw.slice(1).trim();
    } else if (/^deny:/i.test(raw)) {
      isAllowed = false;
      raw = raw.slice(5).trim();
    } else if (/^allow:/i.test(raw)) {
      isAllowed = true;
      raw = raw.slice(6).trim();
    }

    let ruleType = null;
    const typeMatch = raw.match(/^(exact_domain|fuzzy_domain|domain|exact_ip|fuzzy_ip|ip|cidr|exact_url|fuzzy_url|url):(.+)$/i);
    if (typeMatch) {
      const prefix = typeMatch[1].toLowerCase();
      ruleType = prefix === 'url' ? 'fuzzy_url' : prefix === 'domain' ? 'fuzzy_domain' : prefix;
      raw = typeMatch[2].trim();
    } else {
      ruleType = inferSpaScopeRuleType(raw);
    }

    if (raw) {
      normalized.push({ ruleType, pattern: raw, isAllowed, action: isAllowed ? 'allow' : 'deny' });
    }
  }
  return normalized;
}

function resolveSpaDnsOptions(opts = {}) {
  const dnsResolver = opts.dnsResolver ?? opts.resolver ?? null;
  const shouldValidateDns = Boolean(dnsResolver || opts.targetPinStore || opts.enforceDnsValidation !== false);
  return { dnsResolver, shouldValidateDns };
}

async function validateCrawlDnsAndGate(targetUrl, opts = {}, { allowPrivate = false, dnsResolver = null } = {}) {
  const dnsCheck = await resolveAndValidateTarget(targetUrl, {
    resolver: dnsResolver,
    resolveCache: opts.resolveCache || null,
    fresh: Boolean(opts.freshDns || opts.targetPinStore),
    allowPrivate,
    targetPinStore: opts.targetPinStore,
    sourceIp: opts.sourceIp ?? null,
    sourceIpMap: opts.sourceIpMap ?? null
  });
  if (!dnsCheck.valid) {
    return {
      allowed: false,
      url: redactUrlSecrets(targetUrl),
      reason: dnsCheck.reason || dnsCheck.error || 'DNS SSRF validation failed',
      category: 'ssrf',
      code: dnsCheck.code || 'DNS_REBIND_OR_PRIVATE_IP'
    };
  }
  if ((opts.guard || opts.scopeRules) && Array.isArray(dnsCheck.resolvedIps) && dnsCheck.resolvedIps.length > 0) {
    const postDnsGate = runAssetGateCheck(
      { url: targetUrl, hostname: dnsCheck.hostname, resolvedIps: dnsCheck.resolvedIps },
      { guard: opts.guard, scopeRules: opts.scopeRules }
    );
    if (postDnsGate && postDnsGate.allowed === false) {
      return {
        allowed: false,
        url: redactUrlSecrets(targetUrl),
        reason: postDnsGate.reason || 'Blocked by scope gate after DNS resolution',
        category: 'governance',
        code: postDnsGate.code || 'TARGET_RULE_BLOCKED',
        matchedRule: postDnsGate.matchedRule || null
      };
    }
  }
  return { allowed: true, dnsCheck };
}

/**
 * Pluggable headless browser + pure-Node fallback SPA crawler.
 */
export class SpaCrawler {
  constructor(options = {}) {
    this.options = options && typeof options === 'object' ? { ...options } : {};
  }

  async detectBackend() {
    return detectBrowserBackend(this.options);
  }

  async crawl(targetUrl, overrideOptions = {}) {
    const opts = {
      ...this.options,
      ...(overrideOptions && typeof overrideOptions === 'object' ? overrideOptions : {})
    };
    if (opts.scopeRules !== undefined && opts.scopeRules !== null) {
      opts.scopeRules = normalizeSpaScopeRules(opts.scopeRules);
    }
    const startedAt = Date.now();
    const allowPrivate = Boolean(opts.allowPrivate);
    const { dnsResolver, shouldValidateDns } = resolveSpaDnsOptions(opts);

    const targetCheck = validateTargetUrl(targetUrl, { allowPrivate });
    if (!targetCheck.valid) {
      const err = new Error(`Target URL blocked by SSRF policy: ${targetCheck.error}`);
      err.code = 'SSRF_POLICY_BLOCKED';
      err.isGovernanceBlock = true;
      throw err;
    }

    if (opts.guard || opts.scopeRules) {
      const gate = runAssetGateCheck(targetCheck.normalized, {
        guard: opts.guard,
        scopeRules: opts.scopeRules,
        alwaysBuiltin: true
      });
      if (gate && gate.allowed === false) {
        const err = new Error(gate.reason || 'Target blocked by scope gate');
        err.code = gate.code || 'TARGET_RULE_BLOCKED';
        err.matchedRule = gate.matchedRule || null;
        err.isGovernanceBlock = true;
        throw err;
      }
    }

    if (shouldValidateDns) {
      const dnsGate = await validateCrawlDnsAndGate(targetCheck.normalized, opts, { allowPrivate, dnsResolver });
      if (!dnsGate.allowed) {
        const err = new Error(`Target URL blocked by SSRF policy: ${dnsGate.reason}`);
        err.code = dnsGate.code || 'DNS_REBIND_OR_PRIVATE_IP';
        if (dnsGate.matchedRule) err.matchedRule = dnsGate.matchedRule;
        err.isGovernanceBlock = true;
        throw err;
      }
    }

    const startObj = new URL(targetCheck.normalized);
    const startOrigin = startObj.origin;
    const allowedOriginsSet = normalizeAllowedOrigins(opts.allowedOrigins, { allowPrivate });

    const bounds = {
      maxPages: clampInt(opts.maxPages, DEFAULT_MAX_PAGES, 1, MAX_PAGES_CAP),
      maxDepth: clampInt(opts.maxDepth, DEFAULT_MAX_DEPTH, 0, MAX_DEPTH_CAP),
      maxDurationMs: clampInt(opts.maxDurationMs, DEFAULT_MAX_DURATION_MS, 50, MAX_DURATION_MS_CAP),
      maxHarEntries: clampInt(opts.maxHarEntries, DEFAULT_MAX_HAR_ENTRIES, 1, MAX_HAR_ENTRIES_CAP),
      maxBundles: clampInt(opts.maxBundles, MAX_BUNDLES, 1, MAX_BUNDLES),
      maxScriptBytes: clampInt(opts.maxScriptBytes, DEFAULT_MAX_SCRIPT_BYTES, 1024, DEFAULT_MAX_SCRIPT_BYTES),
      pageTimeoutMs: clampInt(opts.pageTimeoutMs, DEFAULT_PAGE_TIMEOUT_MS, 100, 30000)
    };

    const backendInfo = await detectBrowserBackend(opts);

    const state = {
      backend: backendInfo.backend,
      target: redactUrlSecrets(targetCheck.normalized),
      startUrl: targetCheck.normalized,
      startOrigin,
      allowedOriginsSet,
      allowPrivate,
      dnsResolver,
      shouldValidateDns,
      startedAt,
      bounds,
      opts,
      pages: [],
      routesMap: new Map(),
      apiMap: new Map(),
      gqlMap: new Map(),
      formsMap: new Map(),
      domFindingsMap: new Map(),
      harEntries: [],
      blockedMap: new Map(),
      visitedKeys: new Set(),
      queuedKeys: new Set([buildCanonicalNavKey(targetCheck.normalized)]),
      queue: [{ url: targetCheck.normalized, depth: 0 }],
      bundlesScanned: 0,
      errors: []
    };

    if (backendInfo.driver) {
      await this._crawlWithDriver(state, backendInfo);
    } else if (backendInfo.backend === 'cdp' && backendInfo.cdpEndpoint) {
      const cdpConnected = await this._crawlWithNativeCdp(state, backendInfo.cdpEndpoint);
      if (!cdpConnected && opts.fallbackOnCdpError !== false) {
        state.backend = 'node-spa-fallback';
        await this._crawlNodeFallback(state);
      }
    } else {
      await this._crawlNodeFallback(state);
    }

    return {
      backend: state.backend,
      target: state.target,
      pages: state.pages,
      routes: Array.from(state.routesMap.values()),
      apiEndpoints: Array.from(state.apiMap.values()),
      graphqlOperations: Array.from(state.gqlMap.values()),
      forms: Array.from(state.formsMap.values()),
      domFindings: Array.from(state.domFindingsMap.values()),
      harEntries: state.harEntries,
      blockedUrls: Array.from(state.blockedMap.values()),
      stats: {
        pagesVisited: state.pages.length,
        durationMs: Math.max(0, Date.now() - startedAt),
        bundlesScanned: state.bundlesScanned,
        harCount: state.harEntries.length
      },
      ...(state.errors.length > 0 ? { errors: state.errors } : {})
    };
  }

  _recordBlocked(state, entry) {
    if (state.blockedMap.size >= MAX_BLOCKED_URLS) return;
    const safeUrl = redactUrlSecrets(entry.url || '');
    const category = entry.category || 'blocked';
    const key = `${category}::${safeUrl}`;
    if (!state.blockedMap.has(key)) {
      state.blockedMap.set(key, {
        url: safeUrl.slice(0, 512),
        reason: redactSecretsInText(String(entry.reason || 'Blocked')).slice(0, 240),
        category
      });
    }
  }

  _addRoute(state, { path: routePath, url, framework = 'dom', kind = 'route' }) {
    const cleanUrl = redactUrlSecrets(url || '');
    const cleanPath = cleanRouteDisplayPath(routePath || cleanUrl);
    const key = `${cleanPath}::${framework}`;
    if (!state.routesMap.has(key)) {
      state.routesMap.set(key, {
        path: cleanPath,
        url: cleanUrl,
        framework,
        kind
      });
    }
  }

  _addApiEndpoint(state, ep) {
    if (!ep || !ep.url) return;
    const redactedUrl = redactUrlSecrets(ep.url);
    const method = String(ep.method || 'GET').toUpperCase();
    const key = `${method}::${redactedUrl}`;
    if (!state.apiMap.has(key)) {
      state.apiMap.set(key, {
        url: redactedUrl,
        path: cleanRouteDisplayPath(ep.path || redactedUrl),
        method,
        source: ep.source || 'network',
        ...(ep.status !== undefined ? { status: Number(ep.status) } : {})
      });
    }
  }

  _addGraphqlOp(state, op) {
    if (!op || !op.operationName) return;
    const opType = String(op.operationType || 'query').toLowerCase();
    const key = `${opType}::${op.operationName}`;
    if (!state.gqlMap.has(key)) {
      state.gqlMap.set(key, {
        operationType: opType,
        operationName: String(op.operationName).slice(0, 128),
        endpoint: op.endpoint ? redactUrlSecrets(op.endpoint) : null
      });
    }
  }

  _addForm(state, rawForm, pageUrl) {
    const evalRes = evaluateCrawlUrl(rawForm.action || pageUrl, pageUrl, {
      startOrigin: state.startOrigin,
      allowedOriginsSet: state.allowedOriginsSet,
      allowPrivate: state.allowPrivate,
      checkDestructive: false,
      guard: state.opts.guard,
      scopeRules: state.opts.scopeRules
    });
    if (!evalRes.allowed) {
      this._recordBlocked(state, evalRes);
      return;
    }

    const method = String(rawForm.method || 'GET').toUpperCase();
    const fields = Array.isArray(rawForm.fields)
      ? rawForm.fields.slice(0, 60).map((f) => {
          const name = String(f?.name || '').slice(0, 128);
          const type = String(f?.type || 'text').toLowerCase();
          const valStr = String(f?.value ?? '');
          const safeValue = (type === 'password' || SENSITIVE_PARAM_KEY_RE.test(name))
            ? (valStr ? '<REDACTED>' : '')
            : redactSecretsInText(valStr).slice(0, 128);
          return { name, type, value: safeValue };
        })
      : [];

    const key = `${method}::${evalRes.redactedUrl}::${fields.map((f) => f.name).join(',')}`;
    if (!state.formsMap.has(key)) {
      state.formsMap.set(key, {
        pageUrl: redactUrlSecrets(pageUrl),
        actionUrl: evalRes.redactedUrl,
        method,
        fields
      });
    }
  }

  _addDomFinding(state, finding) {
    if (state.domFindingsMap.size >= MAX_DOM_FINDINGS || !finding || !finding.sink) return;
    const safeUrl = redactUrlSecrets(finding.url || state.startUrl);
    const preview = redactSensitiveBody(finding.valuePreview ?? finding.preview ?? '', 200);
    const sourceType = finding.sourceType || 'direct_dom';
    const key = `${safeUrl}::${finding.sink}::${sourceType}::${preview}`;
    if (!state.domFindingsMap.has(key)) {
      state.domFindingsMap.set(key, {
        url: safeUrl,
        sink: String(finding.sink),
        valuePreview: preview,
        sourceType,
        runtimeVerified: Boolean(finding.runtimeVerified ?? true)
      });
    }
  }

  _recordHarAndTraffic(state, {
    method = 'GET',
    url,
    status = 200,
    reqHeaders = {},
    resHeaders = {},
    reqBody = '',
    resBody = '',
    resourceType = 'xhr',
    durationMs = 0
  }) {
    const safeUrl = redactUrlSecrets(url);
    const safeReqHeaders = stripSensitiveHeaders(reqHeaders);
    const safeResHeaders = stripSensitiveHeaders(resHeaders);
    const safeReqBody = redactSensitiveBody(reqBody, 4096);
    const safeResBody = redactSensitiveBody(resBody, MAX_HAR_BODY_CHARS);
    const reqContentType = safeReqHeaders['content-type'] || '';
    const resContentType = safeResHeaders['content-type'] || '';

    const isGraphql = /\/graphql\b/i.test(safeUrl)
      || (safeReqBody && safeReqBody.includes('"query"') && /query|mutation|subscription/i.test(safeReqBody));

    if (isGraphql && safeReqBody) {
      const gqlParsed = extractSpaRoutesFromScripts(safeReqBody, state.startUrl, {
        allowPrivate: state.allowPrivate,
        allowedOrigins: state.opts.allowedOrigins
      });
      for (const op of gqlParsed.graphqlOperations) {
        this._addGraphqlOp(state, { ...op, endpoint: safeUrl });
      }
      // Also inspect raw JSON query field for GraphQL ops
      try {
        const obj = JSON.parse(safeReqBody);
        if (obj && typeof obj.query === 'string') {
          const opsFromQuery = extractSpaRoutesFromScripts(obj.query, state.startUrl, {
            allowPrivate: state.allowPrivate,
            allowedOrigins: state.opts.allowedOrigins
          });
          for (const op of opsFromQuery.graphqlOperations) {
            this._addGraphqlOp(state, { ...op, endpoint: safeUrl });
          }
          if (obj.operationName && opsFromQuery.graphqlOperations.length === 0) {
            this._addGraphqlOp(state, {
              operationType: /^\s*mutation\b/i.test(obj.query) ? 'mutation' : 'query',
              operationName: String(obj.operationName),
              endpoint: safeUrl
            });
          }
        }
      } catch {}
    }

    const harEntry = {
      startedDateTime: new Date().toISOString(),
      time: Math.max(0, Number(durationMs) || 0),
      resourceType,
      isGraphql: Boolean(isGraphql),
      request: {
        method: String(method || 'GET').toUpperCase(),
        url: safeUrl,
        headers: safeReqHeaders,
        ...(safeReqBody ? { postData: { mimeType: reqContentType, text: safeReqBody } } : {})
      },
      response: {
        status: Number(status) || 0,
        headers: safeResHeaders,
        content: {
          size: safeResBody.length,
          mimeType: resContentType,
          text: safeResBody
        }
      }
    };

    if (state.harEntries.length < state.bounds.maxHarEntries) {
      state.harEntries.push(harEntry);
    }

    if (
      resourceType === 'xhr' ||
      resourceType === 'fetch' ||
      isGraphql ||
      /\/(?:api|v[1-3]|graphql|rest|trpc)\b/i.test(safeUrl)
    ) {
      this._addApiEndpoint(state, {
        url: safeUrl,
        method,
        source: isGraphql ? 'graphql' : resourceType || 'network',
        status
      });
    }

    const trafficStore = state.opts.trafficStore;
    if (trafficStore) {
      try {
        if (typeof trafficStore.recordExchange === 'function') {
          trafficStore.recordExchange({
            taskId: state.opts.taskId ?? null,
            source: 'browser',
            method: harEntry.request.method,
            url: safeUrl,
            statusCode: harEntry.response.status,
            reqHeaders: safeReqHeaders,
            resHeaders: safeResHeaders,
            reqBody: safeReqBody,
            resBody: safeResBody,
            mimeType: resContentType,
            durationMs: harEntry.time
          });
        } else if (typeof trafficStore.recordExternal === 'function') {
          trafficStore.recordExternal(harEntry);
        }
      } catch {
        // Ignore optional trafficStore logging failures
      }
    }
  }

  _enqueueDiscoveredUrl(state, rawUrl, basePageUrl, depth, { framework = 'dom' } = {}) {
    const evalRes = evaluateCrawlUrl(rawUrl, basePageUrl, {
      startOrigin: state.startOrigin,
      allowedOriginsSet: state.allowedOriginsSet,
      allowPrivate: state.allowPrivate,
      checkDestructive: true,
      guard: state.opts.guard,
      scopeRules: state.opts.scopeRules
    });

    if (!evalRes.allowed) {
      this._recordBlocked(state, evalRes);
      return;
    }

    if (STATIC_ASSET_EXT_RE.test(new URL(evalRes.url).pathname || '')) {
      return;
    }

    this._addRoute(state, {
      path: evalRes.isHashRoute ? new URL(evalRes.url).hash : cleanRouteDisplayPath(evalRes.url),
      url: evalRes.url,
      framework,
      kind: evalRes.isHashRoute ? 'hash' : 'route'
    });

    if (depth > state.bounds.maxDepth) return;
    if (state.visitedKeys.has(evalRes.canonicalKey) || state.queuedKeys.has(evalRes.canonicalKey)) return;

    state.queuedKeys.add(evalRes.canonicalKey);
    state.queue.push({ url: evalRes.url, depth });
  }

  _ingestScriptExtraction(state, extracted, pageUrl, currentDepth, { enqueueRoutes = true } = {}) {
    if (!extracted) return;
    for (const blocked of extracted.blockedUrls || []) {
      this._recordBlocked(state, blocked);
    }
    for (const ep of extracted.apiEndpoints || []) {
      this._addApiEndpoint(state, ep);
    }
    for (const op of extracted.graphqlOperations || []) {
      this._addGraphqlOp(state, op);
    }
    for (const route of extracted.routes || []) {
      this._addRoute(state, route);
      if (enqueueRoutes && route.url && route.kind !== 'hash' && !route.path.includes(':')) {
        this._enqueueDiscoveredUrl(state, route.url, pageUrl, currentDepth + 1, {
          framework: route.framework
        });
      }
    }
  }

  async _crawlWithDriver(state, backendInfo) {
    const driver = backendInfo.driver;
    let browser = null;
    let context = null;
    let page = null;
    const pendingAsyncTasks = new Set();

    const trackAsync = (promise) => {
      const p = Promise.resolve(promise).finally(() => pendingAsyncTasks.delete(p));
      pendingAsyncTasks.add(p);
      return p;
    };

    try {
      if (backendInfo.cdpEndpoint && typeof driver.chromium?.connectOverCDP === 'function') {
        browser = await driver.chromium.connectOverCDP(backendInfo.cdpEndpoint);
      } else if (backendInfo.cdpEndpoint && typeof driver.connectOverCDP === 'function') {
        browser = await driver.connectOverCDP(backendInfo.cdpEndpoint);
      } else if (typeof driver.chromium?.launch === 'function') {
        browser = await driver.chromium.launch({
          headless: true,
          args: ['--no-sandbox', '--disable-dev-shm-usage']
        });
      } else if (typeof driver.launch === 'function') {
        browser = await driver.launch({ headless: true });
      } else if (typeof driver === 'function') {
        browser = await driver({ headless: true, cdpEndpoint: backendInfo.cdpEndpoint });
      } else {
        throw new Error('Injected browser driver does not expose launch() or connectOverCDP()');
      }

      if (!browser) {
        throw new Error('Browser driver returned a null browser instance');
      }

      if (typeof browser.newContext === 'function') {
        context = await browser.newContext({
          ignoreHTTPSErrors: true,
          ...(state.opts.headers ? { extraHTTPHeaders: state.opts.headers } : {})
        });
      } else if (typeof browser.contexts === 'function') {
        const existing = browser.contexts();
        if (Array.isArray(existing) && existing.length > 0) {
          context = existing[0];
        }
      }

      if (context && typeof context.newPage === 'function') {
        page = await context.newPage();
      } else if (typeof browser.newPage === 'function') {
        page = await browser.newPage();
      }

      if (!page) {
        throw new Error('Browser driver did not provide a page instance');
      }

      if (typeof page.addInitScript === 'function') {
        await page.addInitScript(browserInitScriptFn);
      }

      if (typeof page.route === 'function') {
        await page.route('**/*', async (route, maybeReq) => {
          const req = maybeReq || (typeof route.request === 'function' ? route.request() : null);
          const reqUrl = typeof req?.url === 'function' ? req.url() : (req?.url || '');
          const rType = typeof req?.resourceType === 'function' ? req.resourceType() : (req?.resourceType || 'other');

          let dnsRes = null;
          let targetFetchUrl = reqUrl;
          if (reqUrl && !/^about:blank$/i.test(reqUrl)) {
            if (/^data:/i.test(reqUrl) && (rType === 'document' || rType === 'xhr' || rType === 'fetch' || rType === 'script')) {
              this._recordBlocked(state, { url: reqUrl, reason: 'data: URL navigation/script blocked', category: 'protocol' });
              await route.abort?.('blockedbyclient');
              return;
            }
            if (!/^data:image\//i.test(reqUrl) && !/^blob:/i.test(reqUrl)) {
              const checkDestructive = rType === 'document';
              const evalRes = evaluateCrawlUrl(reqUrl, state.startUrl, {
                startOrigin: state.startOrigin,
                allowedOriginsSet: state.allowedOriginsSet,
                allowPrivate: state.allowPrivate,
                checkDestructive,
                guard: state.opts.guard,
                scopeRules: state.opts.scopeRules
              });
              if (!evalRes.allowed) {
                this._recordBlocked(state, evalRes);
                await route.abort?.('blockedbyclient');
                return;
              }
              targetFetchUrl = evalRes.url;
              if (state.shouldValidateDns) {
                const dnsGate = await validateCrawlDnsAndGate(evalRes.url, state.opts, {
                  allowPrivate: state.allowPrivate,
                  dnsResolver: state.dnsResolver
                });
                if (!dnsGate.allowed) {
                  this._recordBlocked(state, dnsGate);
                  await route.abort?.('blockedbyclient');
                  return;
                }
                dnsRes = dnsGate.dnsCheck || null;
              }
            }
          }

          const canPinBrowserRequest =
            typeof route.fulfill === 'function' &&
            state.opts.pinBrowserRequests !== false &&
            targetFetchUrl &&
            /^https?:\/\//i.test(targetFetchUrl) &&
            Array.isArray(dnsRes?.resolvedIps) &&
            dnsRes.resolvedIps.length > 0;

          if (canPinBrowserRequest) {
            const dialer = typeof state.opts.pinnedDialer === 'function'
              ? state.opts.pinnedDialer
              : dialPinnedSourceIpRequest;
            const method = typeof req?.method === 'function' ? req.method() : (req?.method || 'GET');
            const rawReqHeaders = typeof req?.headers === 'function'
              ? await req.headers()
              : typeof req?.allHeaders === 'function'
                ? await req.allHeaders()
                : (req?.headers || {});
            const reqHeaders = {};
            if (state.opts.headers && typeof state.opts.headers === 'object') {
              for (const [hk, hv] of Object.entries(state.opts.headers)) {
                if (hv !== undefined && hv !== null) reqHeaders[hk] = String(hv);
              }
            }
            if (rawReqHeaders && typeof rawReqHeaders === 'object') {
              for (const [hk, hv] of Object.entries(rawReqHeaders)) {
                const lower = String(hk).toLowerCase();
                if (!lower || lower.startsWith(':') || lower === 'content-length') continue;
                if (hv !== undefined && hv !== null) {
                  reqHeaders[hk] = Array.isArray(hv) ? hv.join(', ') : String(hv);
                }
              }
            }
            const rawBody = typeof req?.postDataBuffer === 'function'
              ? req.postDataBuffer()
              : typeof req?.postData === 'function'
                ? req.postData()
                : (req?.postData ?? undefined);
            const body = rawBody !== null && rawBody !== undefined && rawBody !== '' ? rawBody : undefined;
            const remainingBudget = Math.max(500, state.bounds.maxDurationMs - (Date.now() - state.startedAt));
            const reqTimeout = Math.min(state.bounds.pageTimeoutMs, remainingBudget);

            try {
              const pinnedRes = await dialer(targetFetchUrl, {
                method,
                headers: reqHeaders,
                ...(body !== undefined ? { body } : {}),
                resolvedIps: dnsRes.resolvedIps,
                followRedirects: false,
                timeout: reqTimeout,
                tlsRejectUnauthorized: state.opts.tlsRejectUnauthorized !== false
              });
              const resStatus = Number(pinnedRes?.status ?? 200);
              const rawResHeaders = pinnedRes?.headers && typeof pinnedRes.headers === 'object' ? pinnedRes.headers : {};
              const fulfillHeaders = {};
              const hasRawBody = pinnedRes?.body !== undefined && pinnedRes?.body !== null;
              for (const [hk, hv] of Object.entries(rawResHeaders)) {
                const lower = String(hk).toLowerCase();
                if (lower === 'transfer-encoding') continue;
                if (!hasRawBody && (lower === 'content-encoding' || lower === 'content-length')) continue;
                if (hv !== undefined && hv !== null) {
                  fulfillHeaders[hk] = Array.isArray(hv) ? hv.join(', ') : String(hv);
                }
              }
              const fulfillBody = hasRawBody
                ? pinnedRes.body
                : typeof pinnedRes?.text === 'function'
                  ? await pinnedRes.text()
                  : String(pinnedRes?.text ?? '');
              await route.fulfill({
                status: resStatus,
                headers: fulfillHeaders,
                body: fulfillBody
              });
              return;
            } catch (dialErr) {
              state.errors.push({
                url: redactUrlSecrets(targetFetchUrl),
                error: redactSecretsInText(String(dialErr?.message || dialErr)).slice(0, 200)
              });
              await route.abort?.('failed');
              return;
            }
          }

          await route.continue?.();
        });
      }

      const reqTimings = new WeakMap();
      if (typeof page.on === 'function') {
        page.on('request', (req) => {
          try {
            if (req && typeof req === 'object') {
              reqTimings.set(req, Date.now());
            }
          } catch {}
        });

        page.on('response', (res) => {
          trackAsync((async () => {
            try {
              const req = typeof res?.request === 'function' ? res.request() : (res?.request || {});
              const resUrl = typeof res?.url === 'function' ? res.url() : (res?.url || (typeof req?.url === 'function' ? req.url() : req?.url) || '');
              if (!resUrl || /^about:blank$/i.test(resUrl) || /^data:image\//i.test(resUrl)) return;

              const rType = typeof req?.resourceType === 'function'
                ? req.resourceType()
                : (req?.resourceType || (typeof res?.resourceType === 'function' ? res.resourceType() : res?.resourceType) || 'xhr');

              if (['image', 'font', 'stylesheet', 'media'].includes(rType)) return;

              const method = typeof req?.method === 'function' ? req.method() : (req?.method || 'GET');
              const status = typeof res?.status === 'function' ? res.status() : (res?.status ?? 200);
              const reqHeaders = typeof req?.headers === 'function' ? await req.headers() : (req?.headers || {});
              const resHeaders = typeof res?.headers === 'function'
                ? await res.headers()
                : typeof res?.allHeaders === 'function'
                  ? await res.allHeaders()
                  : (res?.headers || {});
              const reqBody = typeof req?.postData === 'function'
                ? (req.postData() || '')
                : (req?.postData || req?.body || '');

              let resBody = '';
              if (typeof res?.text === 'function') {
                resBody = await res.text().catch(() => '');
              } else if (typeof res?.body === 'function') {
                const buf = await res.body().catch(() => null);
                resBody = buf ? buf.toString('utf8') : '';
              } else if (typeof res?.text === 'string') {
                resBody = res.text;
              }

              const startT = req && typeof req === 'object' && reqTimings.has(req) ? reqTimings.get(req) : Date.now();
              const durationMs = Math.max(0, Date.now() - startT);

              // Also inspect same-origin JS bundles delivered over network if within limits
              if (rType === 'script' && resBody && state.bundlesScanned < state.bounds.maxBundles) {
                const scriptEval = evaluateCrawlUrl(resUrl, state.startUrl, {
                  startOrigin: state.startOrigin,
                  allowedOriginsSet: state.allowedOriginsSet,
                  allowPrivate: state.allowPrivate,
                  checkDestructive: false
                });
                if (scriptEval.allowed) {
                  state.bundlesScanned++;
                  const extracted = extractSpaRoutesFromScripts(
                    resBody.slice(0, state.bounds.maxScriptBytes),
                    state.startUrl,
                    { allowPrivate: state.allowPrivate, allowedOrigins: state.opts.allowedOrigins }
                  );
                  this._ingestScriptExtraction(state, extracted, state.startUrl, 0, { enqueueRoutes: true });
                }
              }

              this._recordHarAndTraffic(state, {
                method,
                url: resUrl,
                status,
                reqHeaders,
                resHeaders,
                reqBody,
                resBody,
                resourceType: rType,
                durationMs
              });
            } catch {
              // Ignore individual response capture error
            }
          })());
        });
      }

      while (
        state.queue.length > 0 &&
        state.pages.length < state.bounds.maxPages &&
        (Date.now() - state.startedAt) < state.bounds.maxDurationMs
      ) {
        const nextItem = state.queue.shift();
        const evalNav = evaluateCrawlUrl(nextItem.url, state.startUrl, {
          startOrigin: state.startOrigin,
          allowedOriginsSet: state.allowedOriginsSet,
          allowPrivate: state.allowPrivate,
          checkDestructive: true,
          guard: state.opts.guard,
          scopeRules: state.opts.scopeRules
        });

        if (!evalNav.allowed) {
          this._recordBlocked(state, evalNav);
          continue;
        }
        if (state.visitedKeys.has(evalNav.canonicalKey)) continue;
        if (nextItem.depth > 0 && state.shouldValidateDns) {
          const navDnsGate = await validateCrawlDnsAndGate(evalNav.url, state.opts, {
            allowPrivate: state.allowPrivate,
            dnsResolver: state.dnsResolver
          });
          if (!navDnsGate.allowed) {
            this._recordBlocked(state, navDnsGate);
            continue;
          }
        }
        state.visitedKeys.add(evalNav.canonicalKey);

        const pageStartedAt = Date.now();
        const remainingBudget = Math.max(100, state.bounds.maxDurationMs - (Date.now() - state.startedAt));
        const navTimeout = Math.min(state.bounds.pageTimeoutMs, remainingBudget);

        let navResponse = null;
        try {
          navResponse = await page.goto(evalNav.url, {
            waitUntil: 'domcontentloaded',
            timeout: navTimeout
          });
          if (typeof page.waitForLoadState === 'function') {
            await page.waitForLoadState('networkidle', { timeout: Math.min(1000, navTimeout) }).catch(() => {});
          }
        } catch (navErr) {
          state.errors.push({
            url: evalNav.redactedUrl,
            error: redactSecretsInText(String(navErr?.message || navErr)).slice(0, 200)
          });
          if (state.opts.strictErrors) {
            throw navErr;
          }
          continue;
        }

        const currentUrlRaw = typeof page.url === 'function' ? page.url() : (navResponse?.url?.() || evalNav.url);
        const currentCheck = evaluateCrawlUrl(currentUrlRaw || evalNav.url, evalNav.url, {
          startOrigin: state.startOrigin,
          allowedOriginsSet: state.allowedOriginsSet,
          allowPrivate: state.allowPrivate,
          checkDestructive: false,
          guard: state.opts.guard,
          scopeRules: state.opts.scopeRules
        });
        if (!currentCheck.allowed) {
          this._recordBlocked(state, currentCheck);
          continue;
        }
        if (currentCheck.url !== evalNav.url && state.shouldValidateDns) {
          const redirDnsGate = await validateCrawlDnsAndGate(currentCheck.url, state.opts, {
            allowPrivate: state.allowPrivate,
            dnsResolver: state.dnsResolver
          });
          if (!redirDnsGate.allowed) {
            this._recordBlocked(state, redirDnsGate);
            continue;
          }
        }

        const activePageUrl = currentCheck.url;
        if (currentCheck.canonicalKey !== evalNav.canonicalKey) {
          state.visitedKeys.add(currentCheck.canonicalKey);
          this._addRoute(state, {
            path: cleanRouteDisplayPath(activePageUrl),
            url: activePageUrl,
            framework: 'redirect',
            kind: currentCheck.isHashRoute ? 'hash' : 'route'
          });
        }

        let evalData = null;
        if (typeof page.evaluate === 'function') {
          try {
            evalData = await page.evaluate(domExtractionFn);
          } catch (evalErr) {
            state.errors.push({
              url: redactUrlSecrets(activePageUrl),
              error: redactSecretsInText(String(evalErr?.message || evalErr)).slice(0, 200)
            });
            if (state.opts.strictErrors) {
              throw evalErr;
            }
          }
        }

        let rawHtml = '';
        if (typeof page.content === 'function') {
          try {
            rawHtml = String(await page.content() || '').slice(0, DEFAULT_MAX_HTML_BYTES);
          } catch {}
        }

        const htmlInfo = rawHtml ? extractHtmlDocumentInfo(rawHtml, activePageUrl) : null;
        const pageTitle = String(evalData?.title ?? htmlInfo?.title ?? '').slice(0, 200);
        const rawLinks = [
          ...(Array.isArray(evalData?.links) ? evalData.links : []),
          ...(htmlInfo?.links || [])
        ];
        const rawForms = [
          ...(Array.isArray(evalData?.forms) ? evalData.forms : []),
          ...(htmlInfo?.forms || [])
        ];
        const rawAria = Array.isArray(evalData?.ariaRoutes) ? evalData.ariaRoutes : [];
        const runtimeRoutes = [
          ...(Array.isArray(evalData?.runtimeRoutes) ? evalData.runtimeRoutes : []),
          ...(Array.isArray(evalData?.routes) ? evalData.routes : [])
        ];
        const runtimeSinks = [
          ...(Array.isArray(evalData?.runtimeDomSinks) ? evalData.runtimeDomSinks : []),
          ...(Array.isArray(evalData?.domSinks) ? evalData.domSinks : []),
          ...(Array.isArray(evalData?.domFindings) ? evalData.domFindings : [])
        ];

        for (const link of rawLinks) {
          const href = typeof link === 'string' ? link : link?.url;
          const label = typeof link === 'object' ? (link?.label || '') : '';
          if (!href) continue;
          if (label && DESTRUCTIVE_LABEL_RE.test(label)) {
            let safeResolved = href;
            try {
              safeResolved = new URL(href, activePageUrl).href;
            } catch {}
            this._recordBlocked(state, {
              url: safeResolved,
              reason: 'Destructive or logout link excluded',
              category: 'destructive-or-logout'
            });
            continue;
          }
          this._enqueueDiscoveredUrl(state, href, activePageUrl, nextItem.depth + 1, { framework: 'dom' });
        }

        for (const aria of rawAria) {
          if (aria?.target) {
            if (DESTRUCTIVE_LABEL_RE.test(aria.label || '') || isDestructiveOrLogoutUrl(aria.target)) {
              this._recordBlocked(state, {
                url: aria.target,
                reason: 'Destructive/logout ARIA control excluded',
                category: 'destructive-or-logout'
              });
            } else {
              this._enqueueDiscoveredUrl(state, aria.target, activePageUrl, nextItem.depth + 1, { framework: 'aria' });
            }
          }
        }

        for (const form of rawForms) {
          this._addForm(state, form, activePageUrl);
        }

        for (const rRoute of runtimeRoutes) {
          const rUrl = typeof rRoute === 'string' ? rRoute : rRoute?.url || rRoute?.path;
          if (!rUrl) continue;
          this._enqueueDiscoveredUrl(state, rUrl, activePageUrl, nextItem.depth + 1, {
            framework: rRoute?.trigger || 'pushState'
          });
        }

        for (const sink of runtimeSinks) {
          this._addDomFinding(state, {
            url: sink.url || activePageUrl,
            sink: sink.sink,
            valuePreview: sink.preview ?? sink.valuePreview ?? '',
            sourceType: sink.sourceType || 'runtime',
            runtimeVerified: true
          });
        }

        const inlineCode = Array.isArray(evalData?.inlineScripts)
          ? evalData.inlineScripts.join('\n')
          : String(evalData?.inlineScripts || htmlInfo?.inlineScriptText || '');
        if (inlineCode) {
          const extracted = extractSpaRoutesFromScripts(inlineCode, activePageUrl, {
            allowPrivate: state.allowPrivate,
            allowedOrigins: state.opts.allowedOrigins
          });
          this._ingestScriptExtraction(state, extracted, activePageUrl, nextItem.depth, { enqueueRoutes: true });
        }

        if (rawHtml || inlineCode) {
          const sandboxRes = verifyDomSinksInSandbox(rawHtml || inlineCode, {
            timeoutMs: 120,
            totalBudgetMs: 500
          });
          for (const call of sandboxRes.taintedSinkCalls) {
            this._addDomFinding(state, {
              url: activePageUrl,
              sink: call.sink,
              valuePreview: call.valuePreview,
              sourceType: call.sourceType,
              runtimeVerified: true
            });
          }
        }

        const status = typeof navResponse?.status === 'function'
          ? navResponse.status()
          : (navResponse?.status ?? 200);

        state.pages.push({
          url: redactUrlSecrets(activePageUrl),
          status: Number(status) || 200,
          title: redactSecretsInText(pageTitle),
          depth: nextItem.depth,
          linksCount: rawLinks.length,
          formsCount: rawForms.length,
          durationMs: Math.max(0, Date.now() - pageStartedAt)
        });
      }

      if (pendingAsyncTasks.size > 0) {
        await Promise.race([
          Promise.allSettled(Array.from(pendingAsyncTasks)),
          new Promise((resolve) => setTimeout(resolve, 500).unref?.())
        ]);
      }
    } finally {
      if (page && typeof page.close === 'function') {
        try { await page.close(); } catch {}
      }
      if (context && typeof context.close === 'function') {
        try { await context.close(); } catch {}
      }
      if (browser && typeof browser.close === 'function') {
        try { await browser.close(); } catch {}
      }
    }
  }

  async _crawlWithNativeCdp(state, cdpEndpoint) {
    // Minimal CDP support requires WebSocket; if unreachable or unsupported, caller falls back cleanly
    if (typeof globalThis.WebSocket !== 'function') {
      return false;
    }
    try {
      let wsUrl = cdpEndpoint;
      if (/^http:/i.test(cdpEndpoint)) {
        const versionRes = await fetchWithRetry(`${cdpEndpoint.replace(/\/+$/, '')}/json/version`, {
          allowPrivate: true,
          fetcher: state.opts.fetcher,
          timeout: 1500,
          retries: 0,
          failFast: true
        });
        const info = JSON.parse(versionRes.text || '{}');
        if (!info.webSocketDebuggerUrl) return false;
        const check = validateCdpEndpoint(info.webSocketDebuggerUrl, { allowPrivate: state.allowPrivate });
        if (!check.valid) return false;
        wsUrl = check.normalized;
      }

      const wsFactory = typeof state.opts.webSocketFactory === 'function'
        ? state.opts.webSocketFactory
        : (u) => new globalThis.WebSocket(u);

      const ws = await new Promise((resolve, reject) => {
        const socket = wsFactory(wsUrl);
        const timer = setTimeout(() => {
          try { socket.close?.(); } catch {}
          reject(new Error('CDP WebSocket connection timeout'));
        }, 2000);
        timer.unref?.();
        socket.onopen = () => { clearTimeout(timer); resolve(socket); };
        socket.onerror = () => { clearTimeout(timer); reject(new Error('CDP WebSocket connection failed')); };
      });

      try {
        // Basic connectivity verified; close cleanly unless full page target driver injected
        ws.close?.();
      } catch {}
      return false;
    } catch {
      return false;
    }
  }

  async _crawlNodeFallback(state) {
    const effectiveEnforceDnsValidation =
      state.opts.enforceDnsValidation !== undefined
        ? Boolean(state.opts.enforceDnsValidation)
        : state.shouldValidateDns;
    const fetchFn = typeof state.opts.governedFetch === 'function'
      ? state.opts.governedFetch
      : (u, reqOpts) => fetchWithRetry(u, {
          ...reqOpts,
          guard: state.opts.guard,
          scopeRules: state.opts.scopeRules,
          governor: state.opts.governor,
          trafficStore: null,
          taskId: state.opts.taskId,
          dnsResolver: state.dnsResolver,
          resolveCache: state.opts.resolveCache,
          targetPinStore: state.opts.targetPinStore,
          enforceDnsValidation: effectiveEnforceDnsValidation,
          allowPrivate: state.allowPrivate,
          sourceIp: state.opts.sourceIp,
          sourceIpMap: state.opts.sourceIpMap,
          fetcher: state.opts.fetcher,
          sameOriginRedirects: true,
          retries: state.opts.retries ?? 1,
          failFast: true
        });

    const seenBundles = new Set();
    const pendingBundleUrls = [];

    while (
      state.queue.length > 0 &&
      state.pages.length < state.bounds.maxPages &&
      (Date.now() - state.startedAt) < state.bounds.maxDurationMs
    ) {
      const nextItem = state.queue.shift();
      const evalNav = evaluateCrawlUrl(nextItem.url, state.startUrl, {
        startOrigin: state.startOrigin,
        allowedOriginsSet: state.allowedOriginsSet,
        allowPrivate: state.allowPrivate,
        checkDestructive: true,
        guard: state.opts.guard,
        scopeRules: state.opts.scopeRules
      });

      if (!evalNav.allowed) {
        this._recordBlocked(state, evalNav);
        continue;
      }
      if (state.visitedKeys.has(evalNav.canonicalKey)) continue;
      state.visitedKeys.add(evalNav.canonicalKey);

      const pageStartedAt = Date.now();
      const remainingBudget = Math.max(100, state.bounds.maxDurationMs - (Date.now() - state.startedAt));
      const reqTimeout = Math.min(state.bounds.pageTimeoutMs, remainingBudget);

      let res;
      try {
        res = await fetchFn(evalNav.url, {
          method: 'GET',
          headers: state.opts.headers || {},
          timeout: reqTimeout,
          maxBytes: DEFAULT_MAX_HTML_BYTES
        });
      } catch (err) {
        if (err?.isGovernanceBlock) {
          this._recordBlocked(state, {
            url: evalNav.url,
            reason: err.message,
            category: 'governance'
          });
          if (state.pages.length === 0 && nextItem.depth === 0) {
            throw err;
          }
        } else {
          state.errors.push({
            url: evalNav.redactedUrl,
            error: redactSecretsInText(String(err?.message || err)).slice(0, 200)
          });
        }
        continue;
      }

      const finalUrl = res?.finalUrl || res?.url || evalNav.url;
      const finalCheck = evaluateCrawlUrl(finalUrl, evalNav.url, {
        startOrigin: state.startOrigin,
        allowedOriginsSet: state.allowedOriginsSet,
        allowPrivate: state.allowPrivate,
        checkDestructive: true,
        guard: state.opts.guard,
        scopeRules: state.opts.scopeRules
      });
      if (!finalCheck.allowed) {
        this._recordBlocked(state, finalCheck);
        continue;
      }

      const resStatus = Number(res?.status ?? 200);
      const redirectLocation = res?.headers?.location || res?.headers?.Location || null;
      if (resStatus >= 300 && resStatus < 400 && redirectLocation) {
        const redirectCheck = evaluateCrawlUrl(redirectLocation, finalCheck.url, {
          startOrigin: state.startOrigin,
          allowedOriginsSet: state.allowedOriginsSet,
          allowPrivate: state.allowPrivate,
          checkDestructive: true,
          guard: state.opts.guard,
          scopeRules: state.opts.scopeRules
        });
        if (!redirectCheck.allowed) {
          this._recordBlocked(state, redirectCheck);
          continue;
        }
      }
      state.visitedKeys.add(finalCheck.canonicalKey);

      const pageDurationMs = Math.max(0, Date.now() - pageStartedAt);
      const htmlText = String(res?.text || '').slice(0, DEFAULT_MAX_HTML_BYTES);

      this._recordHarAndTraffic(state, {
        method: 'GET',
        url: finalCheck.url,
        status: res?.status ?? 200,
        reqHeaders: state.opts.headers || {},
        resHeaders: res?.headers || {},
        resBody: htmlText,
        resourceType: 'document',
        durationMs: pageDurationMs
      });

      const docInfo = extractHtmlDocumentInfo(htmlText, finalCheck.url);

      for (const link of docInfo.links) {
        if (link.label && DESTRUCTIVE_LABEL_RE.test(link.label)) {
          let safeResolved = link.url;
          try {
            safeResolved = new URL(link.url, finalCheck.url).href;
          } catch {}
          this._recordBlocked(state, {
            url: safeResolved,
            reason: 'Destructive or logout link excluded',
            category: 'destructive-or-logout'
          });
          continue;
        }
        this._enqueueDiscoveredUrl(state, link.url, finalCheck.url, nextItem.depth + 1, { framework: 'dom' });
      }

      for (const form of docInfo.forms) {
        this._addForm(state, form, finalCheck.url);
      }

      for (const rawScriptUrl of docInfo.scriptUrls) {
        const scriptEval = evaluateCrawlUrl(rawScriptUrl, finalCheck.url, {
          startOrigin: state.startOrigin,
          allowedOriginsSet: state.allowedOriginsSet,
          allowPrivate: state.allowPrivate,
          checkDestructive: false,
          guard: state.opts.guard,
          scopeRules: state.opts.scopeRules
        });
        if (!scriptEval.allowed) {
          this._recordBlocked(state, scriptEval);
          continue;
        }
        if (!seenBundles.has(scriptEval.url)) {
          seenBundles.add(scriptEval.url);
          pendingBundleUrls.push({ url: scriptEval.url, basePageUrl: finalCheck.url, depth: nextItem.depth });
        }
      }

      if (docInfo.inlineScriptText) {
        const inlineExtracted = extractSpaRoutesFromScripts(docInfo.inlineScriptText, finalCheck.url, {
          allowPrivate: state.allowPrivate,
          allowedOrigins: state.opts.allowedOrigins,
          maxScriptBytes: state.bounds.maxScriptBytes
        });
        this._ingestScriptExtraction(state, inlineExtracted, finalCheck.url, nextItem.depth, { enqueueRoutes: true });
      }

      if (htmlText) {
        const sandboxRes = verifyDomSinksInSandbox(htmlText, {
          timeoutMs: 120,
          totalBudgetMs: 600
        });
        for (const call of sandboxRes.taintedSinkCalls) {
          this._addDomFinding(state, {
            url: finalCheck.url,
            sink: call.sink,
            valuePreview: call.valuePreview,
            sourceType: call.sourceType,
            runtimeVerified: true
          });
        }
      }

      state.pages.push({
        url: redactUrlSecrets(finalCheck.url),
        status: Number(res?.status ?? 200),
        title: redactSecretsInText(docInfo.title),
        depth: nextItem.depth,
        linksCount: docInfo.links.length,
        formsCount: docInfo.forms.length,
        durationMs: pageDurationMs
      });

      // Scan prioritized same-origin JS bundles up to MAX_BUNDLES
      if (pendingBundleUrls.length > 0 && state.bundlesScanned < state.bounds.maxBundles) {
        pendingBundleUrls.sort((a, b) => {
          const aVendor = VENDOR_SCRIPT_RE.test(a.url) ? 1 : 0;
          const bVendor = VENDOR_SCRIPT_RE.test(b.url) ? 1 : 0;
          return aVendor - bVendor;
        });

        while (
          pendingBundleUrls.length > 0 &&
          state.bundlesScanned < state.bounds.maxBundles &&
          (Date.now() - state.startedAt) < state.bounds.maxDurationMs
        ) {
          const bundleJob = pendingBundleUrls.shift();
          const bStarted = Date.now();
          try {
            const bRes = await fetchFn(bundleJob.url, {
              method: 'GET',
              headers: state.opts.headers || {},
              timeout: Math.min(state.bounds.pageTimeoutMs, Math.max(100, state.bounds.maxDurationMs - (Date.now() - state.startedAt))),
              maxBytes: state.bounds.maxScriptBytes
            });
            const bFinalUrl = bRes?.finalUrl || bRes?.url || bundleJob.url;
            const bFinalCheck = evaluateCrawlUrl(bFinalUrl, bundleJob.basePageUrl, {
              startOrigin: state.startOrigin,
              allowedOriginsSet: state.allowedOriginsSet,
              allowPrivate: state.allowPrivate,
              checkDestructive: false,
              guard: state.opts.guard,
              scopeRules: state.opts.scopeRules
            });
            if (!bFinalCheck.allowed) {
              this._recordBlocked(state, bFinalCheck);
              continue;
            }

            state.bundlesScanned++;
            const scriptBody = String(bRes?.text || '').slice(0, state.bounds.maxScriptBytes);

            this._recordHarAndTraffic(state, {
              method: 'GET',
              url: bFinalCheck.url,
              status: bRes?.status ?? 200,
              reqHeaders: state.opts.headers || {},
              resHeaders: bRes?.headers || {},
              resBody: scriptBody.slice(0, MAX_HAR_BODY_CHARS),
              resourceType: 'script',
              durationMs: Math.max(0, Date.now() - bStarted)
            });

            const extracted = extractSpaRoutesFromScripts(scriptBody, bundleJob.basePageUrl, {
              allowPrivate: state.allowPrivate,
              allowedOrigins: state.opts.allowedOrigins,
              maxScriptBytes: state.bounds.maxScriptBytes
            });
            this._ingestScriptExtraction(state, extracted, bundleJob.basePageUrl, bundleJob.depth, { enqueueRoutes: true });
          } catch (bErr) {
            if (bErr?.isGovernanceBlock) {
              this._recordBlocked(state, {
                url: bundleJob.url,
                reason: bErr.message,
                category: 'governance'
              });
            }
          }
        }
      }
    }
  }
}

/**
 * Crawls a target SPA using an available browser driver/Playwright/CDP backend,
 * or falls back cleanly to pure-Node bundle/DOM-sandbox SPA crawling when no browser is installed.
 *
 * @param {string} targetUrl
 * @param {object} [options={}]
 * @returns {Promise<object>}
 */
export async function crawlSpaWithBrowser(targetUrl, options = {}) {
  const crawler = new SpaCrawler(options);
  return crawler.crawl(targetUrl);
}
