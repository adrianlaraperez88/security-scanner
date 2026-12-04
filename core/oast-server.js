import crypto from 'node:crypto';
import dgram from 'node:dgram';
import http from 'node:http';
import net from 'node:net';
import {
  validateTargetUrl,
  resolveAndValidateTarget,
  isPrivateOrReservedIP,
  isMetadataOrForbiddenIP,
  isForbiddenMetadataHost
} from './validator.js';
import { evaluateAssetGate } from './guard.js';
import { dialPinnedSourceIpRequest } from './fetch.js';
import { redactSecretsInText, redactEndpointQuery } from './ai-advisor.js';

const MAX_CALLBACK_BODY_BYTES = 8192;
const MAX_SOCKET_DRAIN_BYTES = 65536;
const DEFAULT_MAX_INTERACTIONS = 500;
const DEFAULT_WAIT_TIMEOUT_MS = 800;
const DNS_HEADER_BYTES = 12;
const MAX_DNS_PACKET_BYTES = 512;
const MAX_DNS_LABEL_BYTES = 63;
const MAX_DNS_NAME_CHARS = 253;
const MAX_SIGNED_DNS_DOMAIN_CHARS = MAX_DNS_NAME_CHARS - 46; // 207 (24-hex tokenId + '.' + 20-hex hmacSig + '.')
const MAX_DNS_COMPRESSION_JUMPS = 16;
const MAX_REMOTE_RELAY_RESPONSE_BYTES = 256 * 1024;
const OAST_PATH_RE = /^\/oast\/([^/?#]+)\/([^/?#]+)(?:[/?#].*)?$/;
const OAST_CALLBACK_PATH_OR_ENCODED_RE = /(\/|%(?:25)?2f)(oast)(\/|%(?:25)?2f)((?:[A-Za-z0-9._-]|%(?!2f|252f)[0-9a-f]{2}){1,64})(\/|%(?:25)?2f)((?:[0-9a-f]|%3[0-9]|%[46][1-6]|%253[0-9]|%25[46][1-6]){16,64})(?![0-9a-f]|%3[0-9]|%[46][1-6]|%253[0-9]|%25[46][1-6])/gi;
const OAST_CALLBACK_DNS_RE = /(?<![0-9a-z_-])([0-9a-f]{24})\.([0-9a-f]{20})\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)/gi;
const VALID_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const SENSITIVE_RELAY_QUERY_KEY_RE = /^(?:.*(?:token|secret|key|pass|auth|bearer|sig|hmac|session|cred).*)$/i;
const SENSITIVE_INTERACTION_HEADER_RE = /(?:authorization|cookie|token|secret|api[-_]?key|password|passwd|session|credential|csrf|xsrf|amz-security|signature|hmac|(?<![a-z])(?:auth|bearer|jwt)(?![a-z]))/i;

export const DNS_TYPE = Object.freeze({
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  ANY: 255
});

const DNS_TYPE_NAMES = Object.freeze({
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  255: 'ANY'
});

export const OAST_PROVIDER_MODES = Object.freeze([
  'local-http',
  'local-dns-http',
  'interactsh',
  'remote-relay'
]);

export const OAST_SCAN_MODE_OPTIONS = Object.freeze([
  'auto',
  'off',
  ...OAST_PROVIDER_MODES
]);

const LOCAL_OAST_HOSTNAMES = new Set([
  'localhost',
  'host.docker.internal',
  'gateway.docker.internal'
]);

const LOCAL_OAST_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.lan',
  '.home.arpa'
];

/**
 * Returns true if a scan target URL or host points to a local loopback or
 * RFC1918/private host where an ephemeral local OAST HTTP listener can receive callbacks.
 * Cloud metadata hosts/IPs are strictly excluded.
 *
 * @param {string} rawTarget
 * @returns {boolean}
 */
export function isLocalOrPrivateTarget(rawTarget) {
  if (typeof rawTarget !== 'string') return false;
  const trimmed = rawTarget.trim();
  if (!trimmed) return false;

  let host = '';
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
    host = new URL(withScheme).hostname;
  } catch {
    host = trimmed.split('/')[0];
  }

  const clean = String(host || '')
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '')
    .toLowerCase();
  if (!clean) return false;

  // Never classify cloud metadata hostnames as local OAST targets
  if (isForbiddenMetadataHost(clean)) return false;

  if (LOCAL_OAST_HOSTNAMES.has(clean)) return true;
  if (LOCAL_OAST_SUFFIXES.some(suffix => clean.endsWith(suffix))) {
    return true;
  }

  if (net.isIP(clean) !== 0) {
    return isPrivateOrReservedIP(clean) && !isMetadataOrForbiddenIP(clean);
  }

  return false;
}

/**
 * Resolves a requested OAST scan mode (`auto`, `off`, or an explicit provider mode)
 * into the effective provider mode for a scan's targets and relay configuration.
 *
 * - `off`: disabled
 * - explicit mode (`local-http`, `local-dns-http`, `interactsh`, `remote-relay`): used as-is
 * - `auto`: uses `remote-relay` if `relayUrl` is supplied; otherwise enables `local-http`
 *   when at least one target is localhost/private, and stays off for public internet targets.
 *
 * @param {{ requestedMode?: string, targets?: string|string[], relayUrl?: string|null, allowPrivate?: boolean }} [params={}]
 * @returns {{ requestedMode: string, effectiveMode: string|null, enabled: boolean, autoResolved: boolean, reason: string }}
 */
export function resolveAutoOastMode({
  requestedMode = 'auto',
  targets = [],
  relayUrl = null
} = {}) {
  const normMode = String(requestedMode ?? 'auto').trim().toLowerCase() || 'auto';
  if (!OAST_SCAN_MODE_OPTIONS.includes(normMode)) {
    throw new Error(
      `Unsupported OAST mode "${requestedMode}"; expected one of: ${OAST_SCAN_MODE_OPTIONS.join(', ')}`
    );
  }

  if (normMode === 'off') {
    return {
      requestedMode: 'off',
      effectiveMode: null,
      enabled: false,
      autoResolved: false,
      reason: 'OAST explicitly disabled'
    };
  }

  if (OAST_PROVIDER_MODES.includes(normMode)) {
    return {
      requestedMode: normMode,
      effectiveMode: normMode,
      enabled: true,
      autoResolved: false,
      reason: `Explicit OAST mode (${normMode})`
    };
  }

  const cleanRelay = typeof relayUrl === 'string' ? relayUrl.trim() : '';
  if (cleanRelay) {
    return {
      requestedMode: 'auto',
      effectiveMode: 'remote-relay',
      enabled: true,
      autoResolved: true,
      reason: 'Auto-selected remote-relay because OAST Relay URL is configured'
    };
  }

  const targetList = Array.isArray(targets)
    ? targets
    : (typeof targets === 'string' && targets.trim() ? [targets] : []);
  const hasLocalTarget = targetList.some(t => isLocalOrPrivateTarget(t));

  if (hasLocalTarget) {
    return {
      requestedMode: 'auto',
      effectiveMode: 'local-http',
      enabled: true,
      autoResolved: true,
      reason: 'Auto-enabled local-http callback server for local/private target'
    };
  }

  return {
    requestedMode: 'auto',
    effectiveMode: null,
    enabled: false,
    autoResolved: true,
    reason: 'Auto-skipped for public target (configure interactsh or remote-relay with an OAST Relay URL for internet-facing blind callbacks)'
  };
}

function normalizeSecretBuffer(secretInput) {
  if (Buffer.isBuffer(secretInput) && secretInput.length > 0) {
    return Buffer.from(secretInput);
  }
  if (secretInput instanceof Uint8Array && secretInput.byteLength > 0) {
    return Buffer.from(secretInput.buffer, secretInput.byteOffset, secretInput.byteLength);
  }
  if (typeof secretInput === 'string' && secretInput.length > 0) {
    return Buffer.from(secretInput, 'utf8');
  }
  return crypto.randomBytes(32);
}

function computeProbeHmac(secret, tokenId, checkId, target) {
  return crypto
    .createHmac('sha256', secret)
    .update(`${tokenId}:${checkId}:${target}`)
    .digest('hex')
    .slice(0, 20);
}

function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function normalizeStoreBounds(options = {}) {
  const maxInt = Number(options.maxInteractions ?? DEFAULT_MAX_INTERACTIONS);
  const maxInteractions = Number.isInteger(maxInt) && maxInt > 0
    ? Math.min(maxInt, 10000)
    : DEFAULT_MAX_INTERACTIONS;
  const maxInteractionsPerToken = Math.min(
    Number.isFinite(Number(options.maxInteractionsPerToken)) && Number(options.maxInteractionsPerToken) > 0
      ? Math.floor(Number(options.maxInteractionsPerToken))
      : 10,
    50
  );
  const tokenTtlMs = Number.isFinite(Number(options.tokenTtlMs)) && Number(options.tokenTtlMs) > 0
    ? Number(options.tokenTtlMs)
    : 300_000;
  const maxTokens = Math.max(maxInteractions * 2, 1000);
  return { maxInteractions, maxInteractionsPerToken, tokenTtlMs, maxTokens };
}

function appendBoundedInteraction(
  globalInteractions,
  tokensMap,
  tokenRecord,
  interaction,
  maxInteractions,
  maxInteractionsPerToken
) {
  if (tokenRecord && Array.isArray(tokenRecord.interactions)) {
    while (tokenRecord.interactions.length >= maxInteractionsPerToken) {
      const evictedPerToken = tokenRecord.interactions.shift();
      if (evictedPerToken) {
        const gIdx = globalInteractions.indexOf(evictedPerToken);
        if (gIdx !== -1) globalInteractions.splice(gIdx, 1);
      }
    }
    tokenRecord.interactions.push(interaction);
  } else if (interaction && interaction.tokenId && maxInteractionsPerToken > 0) {
    let tokenCount = 0;
    for (const item of globalInteractions) {
      if (item && item.tokenId === interaction.tokenId) {
        tokenCount++;
      }
    }
    while (tokenCount >= maxInteractionsPerToken) {
      const oldestIdx = globalInteractions.findIndex(
        item => item && item.tokenId === interaction.tokenId
      );
      if (oldestIdx === -1) break;
      globalInteractions.splice(oldestIdx, 1);
      tokenCount--;
    }
  }
  while (globalInteractions.length >= maxInteractions) {
    const evictedGlobal = globalInteractions.shift();
    if (evictedGlobal && tokensMap) {
      const owner = tokensMap.get(evictedGlobal.tokenId);
      if (owner && Array.isArray(owner.interactions)) {
        const oIdx = owner.interactions.indexOf(evictedGlobal);
        if (oIdx !== -1) owner.interactions.splice(oIdx, 1);
      }
    }
  }
  globalInteractions.push(interaction);
}

function wakeTokenWaiters(waitersMap, tokenId, interaction) {
  const waiterSet = waitersMap.get(tokenId);
  if (!waiterSet || waiterSet.size === 0) return;
  const remaining = new Set();
  for (const waiter of waiterSet) {
    if (typeof waiter.predicate === 'function' && !waiter.predicate(interaction)) {
      remaining.add(waiter);
      continue;
    }
    clearTimeout(waiter.timer);
    waiter.resolve(interaction);
  }
  if (remaining.size > 0) {
    waitersMap.set(tokenId, remaining);
  } else {
    waitersMap.delete(tokenId);
  }
}

function clearAllWaiters(waitersMap) {
  for (const [, waiterSet] of waitersMap.entries()) {
    for (const waiter of waiterSet) {
      clearTimeout(waiter.timer);
      waiter.resolve(null);
    }
  }
  waitersMap.clear();
}

function registerTokenWaiter(waitersMap, tokenId, timeoutMs, predicate = null) {
  const rawTimeout = Number(timeoutMs);
  const boundedMs = Number.isFinite(rawTimeout)
    ? Math.max(1, Math.min(rawTimeout, 30000))
    : DEFAULT_WAIT_TIMEOUT_MS;

  return new Promise(resolve => {
    const waiterSet = waitersMap.get(tokenId) || new Set();
    waitersMap.set(tokenId, waiterSet);

    const waiter = {
      resolve,
      predicate,
      timer: null
    };

    waiter.timer = setTimeout(() => {
      const set = waitersMap.get(tokenId);
      if (set) {
        set.delete(waiter);
        if (set.size === 0) waitersMap.delete(tokenId);
      }
      resolve(null);
    }, boundedMs);

    waiterSet.add(waiter);
  });
}

/**
 * Validates a remote OAST `publicDomain` / callback hostname against SSRF, metadata,
 * IP-literal, and private/internal network policies.
 *
 * @param {string} domain
 * @param {{ allowPrivate?: boolean }} [options={}]
 * @returns {{ valid: boolean, domain?: string, code?: string, error?: string }}
 */
export function validateRemotePublicDomain(domain, { allowPrivate = false } = {}) {
  if (typeof domain !== 'string' || !domain.trim()) {
    return {
      valid: false,
      code: 'INVALID_TARGET_URL',
      error: 'Remote OAST publicDomain must be a non-empty string'
    };
  }

  const raw = domain.trim();
  if (/[\x00-\x1f\x7f\s/\\?#@]/.test(raw)) {
    return {
      valid: false,
      code: 'INVALID_TARGET_URL',
      error: 'Remote OAST publicDomain contains invalid characters'
    };
  }

  const clean = raw.toLowerCase().replace(/^\[|\]$/g, '').replace(/^\.+|\.+$/g, '');
  if (!clean || clean.length > MAX_DNS_NAME_CHARS) {
    return {
      valid: false,
      code: 'INVALID_TARGET_URL',
      error: 'Remote OAST publicDomain is empty or exceeds 253 characters'
    };
  }

  if (isForbiddenMetadataHost(clean)) {
    return {
      valid: false,
      code: 'SSRF_POLICY_BLOCKED',
      error: `Cloud metadata or forbidden publicDomain is blocked: "${clean}"`
    };
  }

  const ipFamily = net.isIP(clean);
  if (ipFamily !== 0) {
    if (isMetadataOrForbiddenIP(clean)) {
      return {
        valid: false,
        code: 'SSRF_POLICY_BLOCKED',
        error: `Cloud metadata or forbidden IP publicDomain is blocked: "${clean}"`
      };
    }
    if (!allowPrivate) {
      if (isPrivateOrReservedIP(clean)) {
        return {
          valid: false,
          code: 'SSRF_POLICY_BLOCKED',
          error: `Private or loopback IP publicDomain is blocked: "${clean}"`
        };
      }
      return {
        valid: false,
        code: 'SSRF_POLICY_BLOCKED',
        error: `IP literal publicDomain is blocked unless allowPrivate is enabled: "${clean}"`
      };
    }
    return { valid: true, domain: clean };
  }

  if (!VALID_HOSTNAME_RE.test(clean)) {
    return {
      valid: false,
      code: 'INVALID_TARGET_URL',
      error: `Invalid remote OAST publicDomain hostname: "${clean}"`
    };
  }

  if (!allowPrivate && isLocalOrPrivateTarget(clean)) {
    return {
      valid: false,
      code: 'SSRF_POLICY_BLOCKED',
      error: `Internal or private publicDomain is blocked: "${clean}"`
    };
  }

  const urlCheck = validateTargetUrl(`https://${clean}`, { allowPrivate: Boolean(allowPrivate) });
  if (!urlCheck.valid) {
    return {
      valid: false,
      code: 'SSRF_POLICY_BLOCKED',
      error: urlCheck.error || `Disallowed remote OAST publicDomain: "${clean}"`
    };
  }

  return { valid: true, domain: clean };
}

/**
 * Masks credentials, sensitive query parameters, and URL fragments on remote OAST relay URLs.
 *
 * @param {string} rawUrl
 * @returns {string|null}
 */
export function maskRelayUrlSecrets(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  try {
    const parsed = new URL(rawUrl);
    parsed.username = '';
    parsed.password = '';
    parsed.hash = '';
    let modified = false;
    const maskedEntries = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      const keySensitive = SENSITIVE_RELAY_QUERY_KEY_RE.test(k);
      const valSensitive = Boolean(v) && redactSecretsInText(v) !== v;
      if ((keySensitive || valSensitive) && v) {
        maskedEntries.push([k, '__masked__']);
        modified = true;
      } else {
        maskedEntries.push([k, v]);
      }
    }
    if (modified) {
      parsed.search = maskedEntries
        .map(([k, v]) => `${encodeURIComponent(k)}=${v === '__masked__' ? v : encodeURIComponent(v)}`)
        .join('&');
    }
    return parsed.toString();
  } catch {
    return '[invalid-url]';
  }
}

function sanitizeControl(str, maxLen = 256) {
  return String(str ?? '')
    .replace(/[\x00-\x1F\x7F]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function sanitizeHeaders(rawHeaders = {}) {
  const out = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') return out;
  const entries = Object.entries(rawHeaders).slice(0, 40);
  for (const [rawKey, rawVal] of entries) {
    const key = sanitizeControl(rawKey, 80).toLowerCase();
    if (!key) continue;
    const valStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal ?? '');
    out[key] = sanitizeControl(valStr, 512);
  }
  return out;
}

/**
 * Masks an OAST HMAC signature into a short preview (e.g. `abcd...ef01`).
 * Never returns the raw signature.
 *
 * @param {string|null|undefined} sig
 * @returns {string|null}
 */
export function maskOastHmacSig(sig) {
  if (sig === null || sig === undefined) return null;
  const clean = String(sig)
    .replace(/[\x00-\x1F\x7F]+/g, '')
    .trim()
    .slice(0, 128);
  if (!clean) return null;
  if (clean.length <= 2) return '***';
  if (clean.length <= 8) return `${clean.slice(0, 2)}...`;
  return `${clean.slice(0, 4)}...${clean.slice(-4)}`;
}

function escapeRegExpChars(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildPercentEncodedSigRegex(rawSig) {
  const parts = [];
  for (const ch of rawSig) {
    const escaped = escapeRegExpChars(ch);
    const code = ch.charCodeAt(0);
    if (code < 128) {
      const lowerHex = ch.toLowerCase().charCodeAt(0).toString(16).padStart(2, '0');
      const upperHex = ch.toUpperCase().charCodeAt(0).toString(16).padStart(2, '0');
      const alts = [escaped, `%${lowerHex}`, `%25${lowerHex}`];
      if (upperHex !== lowerHex) {
        alts.push(`%${upperHex}`, `%25${upperHex}`);
      }
      parts.push(`(?:${alts.join('|')})`);
    } else {
      parts.push(escaped);
    }
  }
  return new RegExp(parts.join(''), 'gi');
}

/**
 * Masks raw OAST HMAC callback signatures in arbitrary text across:
 * - literal `/oast/<tokenId>/<16..64 hex>`
 * - percent-encoded `%2Foast%2F<tokenId>%2F<hex/percent-encoded sig>` (case-insensitive `%2f`)
 * - DNS `<24-hex-tokenId>.<20-hex-hmacSig>.<domain>`
 *
 * @param {string} text
 * @returns {string}
 */
export function redactOastCallbackSignaturesInText(text) {
  const str = String(text ?? '');
  if (!str) return '';

  let out = str.replace(
    OAST_CALLBACK_PATH_OR_ENCODED_RE,
    (full, s1, oastWord, s2, tokenId, s3, rawEncodedSig) => {
      let decodedSig = rawEncodedSig;
      for (let pass = 0; pass < 2 && decodedSig.includes('%'); pass++) {
        try {
          const next = decodeURIComponent(decodedSig);
          if (next === decodedSig) break;
          decodedSig = next;
        } catch {
          return full;
        }
      }
      if (!/^[0-9a-f]{16,64}$/i.test(decodedSig)) {
        return full;
      }
      const masked = maskOastHmacSig(decodedSig);
      return masked ? `${s1}${oastWord}${s2}${tokenId}${s3}${masked}` : full;
    }
  );

  out = out.replace(OAST_CALLBACK_DNS_RE, (full, tokenId, sig, domain) => {
    const masked = maskOastHmacSig(sig);
    return masked ? `${tokenId}.${masked}.${domain}` : full;
  });

  return out;
}

/**
 * Redacts raw OAST HMAC callback signatures in HTTP header maps without altering key casing.
 *
 * @param {object|null|undefined} headers
 * @returns {object}
 */
export function redactOastCallbackSignaturesInHeaders(headers) {
  if (!headers || typeof headers !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    if (Array.isArray(v)) {
      out[k] = v.map(item => (typeof item === 'string' ? redactOastCallbackSignaturesInText(item) : item));
    } else if (typeof v === 'string') {
      out[k] = redactOastCallbackSignaturesInText(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Safely redacts raw OAST HMAC callback signatures in uncompressed UTF-8 text buffers,
 * leaving binary or compressed payloads untouched.
 *
 * @param {Buffer|Uint8Array} buf
 * @param {string} [contentEncoding='']
 * @returns {Buffer}
 */
export function redactOastCallbackSignaturesInBuffer(buf, contentEncoding = '') {
  const raw = Buffer.isBuffer(buf)
    ? buf
    : buf instanceof Uint8Array
      ? Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength)
      : Buffer.alloc(0);
  if (raw.byteLength === 0) return raw;
  const enc = String(contentEncoding || '').trim().toLowerCase();
  if (enc && enc !== 'identity' && enc !== 'none') return raw;
  if (raw.includes(0)) return raw;
  const str = raw.toString('utf8');
  if (!Buffer.from(str, 'utf8').equals(raw)) return raw;
  const scrubbed = redactOastCallbackSignaturesInText(str);
  return scrubbed === str ? raw : Buffer.from(scrubbed, 'utf8');
}

function redactHmacSigInText(text, rawSig, hmacPreview) {
  if (!text || typeof text !== 'string') return text;
  let out = text;
  if (rawSig && hmacPreview && rawSig.length >= 8) {
    if (out.includes(rawSig)) {
      out = out.split(rawSig).join(hmacPreview);
    }
    const lowerSig = rawSig.toLowerCase();
    if (out.toLowerCase().includes(lowerSig)) {
      out = out.replace(new RegExp(escapeRegExpChars(lowerSig), 'gi'), hmacPreview);
    }
    if (out.includes('%')) {
      out = out.replace(buildPercentEncodedSigRegex(rawSig), hmacPreview);
    }
  }
  return redactOastCallbackSignaturesInText(out);
}

/**
 * Pure, hardened serializer for OAST interaction telemetry exposed to SSE/UI/API consumers.
 * Strips control characters, caps field lengths, redacts sensitive headers, and masks HMAC signatures.
 *
 * @param {object|null|undefined} interaction
 * @returns {object}
 */
export function serializeOastInteractionForUi(interaction) {
  const item = interaction && typeof interaction === 'object' ? interaction : {};

  const rawSig = typeof item.hmacSig === 'string'
    ? item.hmacSig.replace(/[\x00-\x1F\x7F]+/g, '').trim().slice(0, 128)
    : '';
  const hmacPreview = rawSig
    ? maskOastHmacSig(rawSig)
    : (typeof item.hmacPreview === 'string' && item.hmacPreview.includes('...')
        ? (sanitizeControl(item.hmacPreview, 32) || null)
        : maskOastHmacSig(item.hmacPreview));

  const id = sanitizeControl(item.id ?? '', 64) || null;
  const tokenId = sanitizeControl(item.tokenId ?? '', 64) || null;

  const inferredProtocol = item.qname
    ? 'dns'
    : (item.path || item.method ? 'http' : '');
  const protocol = sanitizeControl(item.protocol ?? inferredProtocol, 16).toLowerCase() || null;

  const method = item.method !== undefined && item.method !== null && String(item.method).trim()
    ? sanitizeControl(item.method, 16).toUpperCase()
    : null;

  let path = item.path !== undefined && item.path !== null && String(item.path).trim()
    ? sanitizeControl(item.path, 512)
    : null;
  if (path) {
    if (rawSig && hmacPreview) {
      path = redactHmacSigInText(path, rawSig, hmacPreview);
    } else {
      path = redactOastCallbackSignaturesInText(path);
      const pathMatch = OAST_PATH_RE.exec(path);
      if (pathMatch && /^[0-9a-f]{16,}$/i.test(pathMatch[2])) {
        const maskedSeg = maskOastHmacSig(pathMatch[2]);
        if (maskedSeg) {
          path = path.replace(pathMatch[2], maskedSeg);
        }
      }
    }
    path = redactEndpointQuery(path);
    path = redactSecretsInText(path);
    path = sanitizeControl(path, 256) || null;
  }

  let qname = item.qname !== undefined && item.qname !== null && String(item.qname).trim()
    ? sanitizeControl(item.qname, 512).toLowerCase()
    : null;
  if (qname) {
    if (rawSig && hmacPreview) {
      qname = redactHmacSigInText(qname, rawSig, hmacPreview);
    } else {
      const before = qname;
      if (tokenId) {
        qname = qname.replace(
          new RegExp(`(^|\\.)(${escapeRegExpChars(tokenId.toLowerCase())})\\.([0-9a-f]{16,64})(?=\\.|$)`, 'gi'),
          (full, prefix, tok, sig) => {
            const masked = maskOastHmacSig(sig);
            return masked ? `${prefix}${tok}.${masked}` : full;
          }
        );
      }
      qname = redactOastCallbackSignaturesInText(qname);
      if (qname === before) {
        qname = qname.replace(
          /(^|\.)([a-z0-9_-]{1,64})\.([0-9a-f]{16,64})(?=\.|$)/gi,
          (full, prefix, tok, sig) => {
            const masked = maskOastHmacSig(sig);
            return masked ? `${prefix}${tok}.${masked}` : full;
          }
        );
      }
    }
    qname = sanitizeControl(qname, 256).toLowerCase() || null;
  }

  let qtype = null;
  if (item.qtype !== undefined && item.qtype !== null && String(item.qtype).trim() !== '') {
    if (typeof item.qtype === 'number' && Number.isFinite(item.qtype)) {
      qtype = item.qtype;
    } else {
      qtype = sanitizeControl(item.qtype, 16) || null;
    }
  }

  const remoteAddress = item.remoteAddress !== undefined && item.remoteAddress !== null && String(item.remoteAddress).trim()
    ? sanitizeControl(item.remoteAddress, 64)
    : null;

  const rawUa = item.userAgent ?? item.headers?.['user-agent'] ?? item.headers?.['User-Agent'] ?? '';
  let userAgent = rawUa !== undefined && rawUa !== null && String(rawUa).trim()
    ? sanitizeControl(rawUa, 512)
    : null;
  if (userAgent) {
    userAgent = redactHmacSigInText(userAgent, rawSig, hmacPreview);
    userAgent = redactSecretsInText(userAgent);
    userAgent = sanitizeControl(userAgent, 256) || null;
  }

  const headers = {};
  if (item.headers && typeof item.headers === 'object' && !Array.isArray(item.headers)) {
    let headerCount = 0;
    for (const [rawKey, rawVal] of Object.entries(item.headers)) {
      if (headerCount >= 20) break;
      const key = sanitizeControl(rawKey, 80).toLowerCase();
      if (!key || key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      if (SENSITIVE_INTERACTION_HEADER_RE.test(key)) {
        headers[key] = '[REDACTED]';
      } else {
        const valStr = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal ?? '');
        let cleanVal = sanitizeControl(valStr, 512);
        cleanVal = redactHmacSigInText(cleanVal, rawSig, hmacPreview);
        cleanVal = redactSecretsInText(cleanVal);
        headers[key] = sanitizeControl(cleanVal, 512);
      }
      headerCount++;
    }
  }

  let bodyPreview = item.bodyPreview !== undefined && item.bodyPreview !== null
    ? sanitizeControl(item.bodyPreview, 1024)
    : '';
  if (bodyPreview) {
    bodyPreview = redactHmacSigInText(bodyPreview, rawSig, hmacPreview);
    bodyPreview = redactSecretsInText(bodyPreview);
  }
  bodyPreview = sanitizeControl(bodyPreview, 512);

  let timestamp = null;
  const numTs = Number(item.timestamp);
  if (item.timestamp !== undefined && item.timestamp !== null && item.timestamp !== '' && Number.isFinite(numTs) && numTs > 0) {
    timestamp = numTs;
  } else if (typeof item.timestamp === 'string' && !Number.isNaN(Date.parse(item.timestamp))) {
    timestamp = Date.parse(item.timestamp);
  }

  return {
    id,
    tokenId,
    hmacPreview,
    protocol,
    method,
    path,
    qname,
    qtype,
    remoteAddress,
    userAgent,
    headers,
    bodyPreview,
    timestamp,
    verified: Boolean(item.verified)
  };
}

function formatHostForUrl(host) {
  const clean = String(host || '127.0.0.1').trim();
  if (clean.includes(':') && !clean.startsWith('[')) {
    return `[${clean}]`;
  }
  return clean;
}

/**
 * Cryptographic HMAC-Tokenized Out-of-Band Application Security Testing (OAST)
 * Blind Callback Receiver for SSRF & Blind XXE verification.
 */
export class OastServer {
  /**
   * @param {object} [options={}]
   * @param {string} [options.host='127.0.0.1']
   * @param {number} [options.port=0]
   * @param {Buffer|Uint8Array|string} [options.secret]
   * @param {number} [options.maxInteractions=500]
   */
  constructor(options = {}) {
    this.host = typeof options.host === 'string' && options.host.trim()
      ? options.host.trim()
      : '127.0.0.1';
    const rawPort = Number(options.port ?? 0);
    this.port = Number.isInteger(rawPort) && rawPort >= 0 && rawPort <= 65535 ? rawPort : 0;

    this.secret = normalizeSecretBuffer(options.secret);

    const bounds = normalizeStoreBounds(options);
    this.maxInteractions = bounds.maxInteractions;
    this.maxInteractionsPerToken = bounds.maxInteractionsPerToken;
    this.tokenTtlMs = bounds.tokenTtlMs;
    this.maxTokens = bounds.maxTokens;

    this.running = false;
    this.server = null;
    this.actualPort = null;
    this.baseUrl = null;
    this.tokens = new Map();
    this.interactions = [];
    this.waiters = new Map();
    this._verifiedCount = 0;
    this._onInteraction = typeof options.onInteraction === 'function' ? options.onInteraction : null;
    this._onTokenEvict = typeof options.onTokenEvict === 'function' ? options.onTokenEvict : null;
  }

  /**
   * Starts the local OAST callback HTTP server bound to `this.host:this.port`.
   *
   * @returns {Promise<{ running: boolean, baseUrl: string, host: string, port: number, issuedTokensCount: number, verifiedInteractionsCount: number }>}
   */
  async start() {
    if (this.running && this.server) {
      return this.getStatus();
    }

    const server = http.createServer((req, res) => {
      this._handleRequest(req, res);
    });

    await new Promise((resolve, reject) => {
      const onError = err => {
        server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.removeListener('error', onError);
        resolve();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(this.port, this.host);
    });

    const address = server.address();
    this.server = server;
    this.actualPort = typeof address === 'object' && address ? address.port : this.port;
    this.running = true;
    this.baseUrl = `http://${formatHostForUrl(this.host)}:${this.actualPort}`;
    return this.getStatus();
  }

  /**
   * Stops the OAST server, closes active sockets, and cancels pending waiters.
   *
   * @returns {Promise<void>}
   */
  async stop() {
    this.running = false;
    clearAllWaiters(this.waiters);

    if (this.server) {
      const srv = this.server;
      this.server = null;
      this.baseUrl = null;
      this.actualPort = null;
      try {
        srv.closeAllConnections?.();
      } catch {}
      await new Promise(resolve => {
        srv.close(() => resolve());
      });
    }
  }

  _deleteTokenRecord(tokenId) {
    this.tokens.delete(tokenId);
    if (this.interactions.length > 0) {
      this.interactions = this.interactions.filter(item => item.tokenId !== tokenId);
    }
    this._onTokenEvict?.(tokenId);
  }

  _pruneExpiredTokens(now = Date.now()) {
    for (const [tid, rec] of this.tokens.entries()) {
      if (now - rec.createdAt > this.tokenTtlMs) {
        this._deleteTokenRecord(tid);
      }
    }
  }

  /**
   * Issues a cryptographically signed HMAC probe token and callback URL.
   *
   * @param {{ checkId?: string, target?: string, parameter?: string }} [params={}]
   * @returns {{ tokenId: string, hmacSig: string, callbackPath: string, callbackUrl: string }}
   */
  issueProbe({ checkId = 'unknown', target = '', parameter = '' } = {}) {
    const now = Date.now();
    this._pruneExpiredTokens(now);

    const tokenId = crypto.randomBytes(12).toString('hex');
    const normCheckId = String(checkId ?? 'unknown');
    const normTarget = String(target ?? '');
    const normParam = String(parameter ?? '');

    const hmacSig = computeProbeHmac(this.secret, tokenId, normCheckId, normTarget);

    while (this.tokens.size >= this.maxTokens) {
      const oldestKey = this.tokens.keys().next().value;
      if (oldestKey === undefined) break;
      this._deleteTokenRecord(oldestKey);
    }

    this.tokens.set(tokenId, {
      tokenId,
      hmacSig,
      checkId: normCheckId,
      target: normTarget,
      parameter: normParam,
      createdAt: now,
      interactions: []
    });

    const callbackPath = `/oast/${tokenId}/${hmacSig}`;
    return {
      tokenId,
      hmacSig,
      callbackPath,
      callbackUrl: this.baseUrl ? `${this.baseUrl}${callbackPath}` : callbackPath
    };
  }

  /**
   * Constant-time verification of a callback `(tokenId, suppliedSig)` pair.
   *
   * @param {string} tokenId
   * @param {string} suppliedSig
   * @returns {boolean}
   */
  verifyToken(tokenId, suppliedSig) {
    if (typeof tokenId !== 'string' || !tokenId || typeof suppliedSig !== 'string') {
      return false;
    }
    const record = this.tokens.get(tokenId);
    if (!record) return false;
    if (Date.now() - record.createdAt > this.tokenTtlMs) {
      this._deleteTokenRecord(tokenId);
      return false;
    }

    return timingSafeEqualStrings(suppliedSig, record.hmacSig);
  }

  _sendResponse(res, statusCode, contentType, bodyText) {
    if (res.writableEnded || res.destroyed) return;
    const buf = Buffer.from(String(bodyText), 'utf8');
    res.writeHead(statusCode, {
      'Content-Type': contentType,
      'Content-Length': buf.length,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store'
    });
    res.end(buf);
  }

  _handleRequest(req, res) {
    const rawUrl = String(req.url || '/').slice(0, 2048);
    let pathname = '/';
    try {
      pathname = new URL(rawUrl, 'http://127.0.0.1').pathname;
    } catch {
      pathname = rawUrl.split('?')[0] || '/';
    }

    const match = OAST_PATH_RE.exec(pathname);
    const tokenId = match ? match[1] : '';
    const suppliedSig = match ? match[2] : '';

    const chunks = [];
    let bufferedBytes = 0;
    let totalReceived = 0;
    let settled = false;

    const finalize = () => {
      if (settled) return;
      settled = true;

      if (!match || !this.verifyToken(tokenId, suppliedSig)) {
        this._sendResponse(res, 403, 'application/json; charset=utf-8', '{"verified":false}');
        return;
      }

      const record = this.tokens.get(tokenId);
      if (!record) {
        this._sendResponse(res, 403, 'application/json; charset=utf-8', '{"verified":false}');
        return;
      }

      const rawBody = Buffer.concat(chunks).toString('utf8');
      const interaction = {
        id: `oast_${crypto.randomBytes(8).toString('hex')}`,
        tokenId: record.tokenId,
        hmacSig: record.hmacSig,
        method: sanitizeControl(req.method || 'GET', 16).toUpperCase(),
        path: sanitizeControl(pathname, 256),
        remoteAddress: sanitizeControl(req.socket?.remoteAddress || '', 64),
        userAgent: sanitizeControl(req.headers?.['user-agent'] || '', 256),
        headers: sanitizeHeaders(req.headers),
        bodyPreview: sanitizeControl(rawBody, MAX_CALLBACK_BODY_BYTES),
        timestamp: Date.now(),
        verified: true
      };

      appendBoundedInteraction(
        this.interactions,
        this.tokens,
        record,
        interaction,
        this.maxInteractions,
        this.maxInteractionsPerToken
      );
      this._verifiedCount++;

      wakeTokenWaiters(this.waiters, record.tokenId, interaction);
      this._onInteraction?.(interaction);

      this._sendResponse(res, 200, 'text/plain; charset=utf-8', `oast_ack_${record.tokenId}`);
    };

    req.setTimeout(2000, () => {
      try {
        req.destroy();
      } catch {}
      finalize();
    });

    req.on('data', chunk => {
      totalReceived += chunk.length;
      if (bufferedBytes < MAX_CALLBACK_BODY_BYTES) {
        const remaining = MAX_CALLBACK_BODY_BYTES - bufferedBytes;
        const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
        chunks.push(slice);
        bufferedBytes += slice.length;
      }
      if (totalReceived > MAX_SOCKET_DRAIN_BYTES) {
        try {
          req.destroy();
        } catch {}
        finalize();
      }
    });

    req.once('end', finalize);
    req.once('error', () => {
      if (!settled && !res.writableEnded && !res.destroyed) {
        settled = true;
        this._sendResponse(res, 403, 'application/json; charset=utf-8', '{"verified":false}');
      }
    });
  }

  /**
   * Returns verified callback interactions for a specific `tokenId` or all tokens.
   *
   * @param {string|null} [tokenId=null]
   * @returns {Array<object>}
   */
  getInteractions(tokenId = null) {
    if (tokenId !== null && tokenId !== undefined) {
      const record = this.tokens.get(String(tokenId));
      return record ? record.interactions.slice() : [];
    }
    return this.interactions.slice();
  }

  /**
   * Waits for the first verified interaction matching `tokenId` up to `timeoutMs`.
   *
   * @param {string} tokenId
   * @param {number} [timeoutMs=800]
   * @returns {Promise<object|null>}
   */
  async waitForInteraction(tokenId, timeoutMs = DEFAULT_WAIT_TIMEOUT_MS) {
    const key = String(tokenId || '');
    const record = this.tokens.get(key);
    if (!record) return null;
    if (record.interactions.length > 0) {
      return record.interactions[0];
    }
    if (!this.running) return null;
    return registerTokenWaiter(this.waiters, key, timeoutMs);
  }

  /**
   * Returns current OAST server status and metrics.
   *
   * @returns {{ running: boolean, baseUrl: string|null, host: string, port: number, issuedTokensCount: number, verifiedInteractionsCount: number }}
   */
  getStatus() {
    return {
      running: this.running,
      baseUrl: this.baseUrl,
      host: this.host,
      port: this.actualPort ?? this.port,
      issuedTokensCount: this.tokens.size,
      verifiedInteractionsCount: this._verifiedCount
    };
  }
}

/**
 * Starts an ephemeral `OastServer`, invokes `fn(oastServer)`, and guarantees shutdown in `finally`.
 *
 * @param {object|Function} options
 * @param {Function} [fn]
 * @returns {Promise<any>}
 */
export async function withOastServer(options = {}, fn) {
  let opts = options;
  let callback = fn;
  if (typeof options === 'function') {
    callback = options;
    opts = {};
  }
  const server = new OastServer(opts || {});
  await server.start();
  try {
    return await callback(server);
  } finally {
    await server.stop();
  }
}


function ipv4ToBytes(ip) {
  const clean = net.isIPv4(String(ip || '').trim()) ? String(ip).trim() : '127.0.0.1';
  return Buffer.from(clean.split('.').map(part => Number.parseInt(part, 10) & 0xff));
}

function ipv6ToBytes(ip) {
  let clean = net.isIPv6(String(ip || '').trim()) ? String(ip).trim().toLowerCase() : '::1';
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);

  // Convert IPv4-embedded tail if present (e.g. ::ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToBytes(clean.slice(lastColon + 1));
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = clean.split('::');
  if (parts.length > 2) return ipv6ToBytes('::1');
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return ipv6ToBytes('::1');
  const groups = [
    ...left,
    ...Array.from({ length: parts.length === 2 ? missing : 0 }, () => '0'),
    ...right
  ];
  if (groups.length !== 8) return ipv6ToBytes('::1');

  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    out.writeUInt16BE(Number.parseInt(groups[i], 16) & 0xffff, i * 2);
  }
  return out;
}

function encodeDnsLabels(labels) {
  const chunks = [];
  for (const raw of labels) {
    const labelBuf = Buffer.from(String(raw), 'ascii');
    if (labelBuf.length === 0 || labelBuf.length > MAX_DNS_LABEL_BYTES) {
      return null;
    }
    chunks.push(Buffer.from([labelBuf.length]), labelBuf);
  }
  chunks.push(Buffer.from([0]));
  return Buffer.concat(chunks);
}

/**
 * Hardened binary wire parser for DNS query packets (RFC 1035).
 * Enforces 12..512 byte bounds, label <= 63B, total name <= 253 chars,
 * and circular compression pointer protection without throwing.
 *
 * @param {Buffer} buf
 * @returns {{ id: number, flags: number, opcode: number, rd: boolean, qdcount: number, qname: string, labels: string[], qtype: number, qclass: number, questionEndOffset: number } | null}
 */
export function parseDnsQueryPacket(buf) {
  if (!Buffer.isBuffer(buf)) return null;
  if (buf.length < DNS_HEADER_BYTES || buf.length > MAX_DNS_PACKET_BYTES) return null;

  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qr = (flags >>> 15) & 1;
  if (qr !== 0) return null;

  const opcode = (flags >>> 11) & 0x0f;
  const rd = Boolean((flags >>> 8) & 1);
  const qdcount = buf.readUInt16BE(4);
  if (qdcount < 1) return null;

  const labels = [];
  const visitedOffsets = new Set();
  let pos = DNS_HEADER_BYTES;
  let jumped = false;
  let jumps = 0;
  let questionEndOffset = DNS_HEADER_BYTES;
  let totalChars = 0;

  while (true) {
    if (pos < DNS_HEADER_BYTES || pos >= buf.length) return null;
    if (visitedOffsets.has(pos)) return null;
    visitedOffsets.add(pos);

    const lenByte = buf[pos];
    if (lenByte === 0) {
      if (!jumped) {
        questionEndOffset = pos + 1;
      }
      break;
    }

    const typeBits = lenByte & 0xc0;
    if (typeBits === 0xc0) {
      if (pos + 1 >= buf.length) return null;
      jumps += 1;
      if (jumps > MAX_DNS_COMPRESSION_JUMPS) return null;

      const pointer = ((lenByte & 0x3f) << 8) | buf[pos + 1];
      if (pointer < DNS_HEADER_BYTES || pointer >= buf.length) return null;
      if (visitedOffsets.has(pointer)) return null;

      if (!jumped) {
        questionEndOffset = pos + 2;
        jumped = true;
      }
      pos = pointer;
      continue;
    }

    if (typeBits !== 0) {
      return null;
    }

    const labelLen = lenByte;
    if (labelLen > MAX_DNS_LABEL_BYTES) return null;
    if (pos + 1 + labelLen >= buf.length) return null;

    const nextTotal = totalChars + (labels.length > 0 ? 1 : 0) + labelLen;
    if (nextTotal > MAX_DNS_NAME_CHARS) return null;

    for (let i = pos + 1; i < pos + 1 + labelLen; i++) {
      const b = buf[i];
      // Reject control chars, spaces, DEL, non-ASCII, and literal '.' inside a single wire label
      if (b <= 0x20 || b >= 0x7f || b === 0x2e) {
        return null;
      }
    }

    labels.push(buf.subarray(pos + 1, pos + 1 + labelLen).toString('ascii').toLowerCase());
    totalChars = nextTotal;
    pos += 1 + labelLen;
  }

  if (questionEndOffset + 4 > buf.length) return null;

  const qtype = buf.readUInt16BE(questionEndOffset);
  const qclass = buf.readUInt16BE(questionEndOffset + 2);
  const qname = labels.join('.');
  if (qname.length > MAX_DNS_NAME_CHARS) return null;

  return {
    id,
    flags,
    opcode,
    rd,
    qdcount,
    qname,
    labels,
    qtype,
    qclass,
    questionEndOffset: questionEndOffset + 4
  };
}

/**
 * Builds an RFC 1035 DNS response packet (<= 512 bytes) for a parsed DNS query.
 *
 * @param {Buffer|null} queryBuf
 * @param {object|null} parsed
 * @param {{ answerIp?: string, answerIpv6?: string, txtValue?: string, cnameTarget?: string, ttl?: number, rcode?: number }} [options={}]
 * @returns {Buffer|null}
 */
export function buildDnsResponsePacket(queryBuf, parsed, options = {}) {
  const query = parsed || (Buffer.isBuffer(queryBuf) ? parseDnsQueryPacket(queryBuf) : null);
  if (!query || typeof query !== 'object') return null;

  const labels = Array.isArray(query.labels)
    ? query.labels
    : String(query.qname || '').split('.').filter(Boolean);
  const qnameWire = encodeDnsLabels(labels);
  if (!qnameWire) return null;

  const qtype = Number.isInteger(query.qtype) ? query.qtype & 0xffff : DNS_TYPE.A;
  const qclass = Number.isInteger(query.qclass) ? query.qclass & 0xffff : 1;
  const opcode = Number.isInteger(query.opcode) ? query.opcode & 0x0f : 0;
  const rdBit = query.rd ? 0x0100 : 0;
  const rcode = Number.isInteger(options.rcode) && options.rcode >= 0 && options.rcode <= 15
    ? options.rcode
    : 0;
  const ttl = Number.isInteger(options.ttl) && options.ttl >= 0
    ? Math.min(options.ttl, 0x7fffffff)
    : 60;

  const questionSection = Buffer.allocUnsafe(qnameWire.length + 4);
  qnameWire.copy(questionSection, 0);
  questionSection.writeUInt16BE(qtype, qnameWire.length);
  questionSection.writeUInt16BE(qclass, qnameWire.length + 2);

  if (DNS_HEADER_BYTES + questionSection.length > MAX_DNS_PACKET_BYTES) {
    return null;
  }

  let answerSection = null;
  if (rcode === 0) {
    let ansType = qtype;
    let rdata = null;

    if (qtype === DNS_TYPE.A || qtype === DNS_TYPE.ANY) {
      ansType = DNS_TYPE.A;
      rdata = ipv4ToBytes(options.answerIp || '127.0.0.1');
    } else if (qtype === DNS_TYPE.AAAA) {
      ansType = DNS_TYPE.AAAA;
      rdata = ipv6ToBytes(options.answerIpv6 || '::1');
    } else if (qtype === DNS_TYPE.TXT) {
      ansType = DNS_TYPE.TXT;
      const maxTxtAllowed = Math.max(0, MAX_DNS_PACKET_BYTES - (DNS_HEADER_BYTES + questionSection.length + 13));
      const cleanTxt = sanitizeControl(options.txtValue ?? 'oast-verified', 255);
      const txtBytes = Buffer.from(cleanTxt, 'utf8').subarray(0, Math.min(255, maxTxtAllowed));
      rdata = Buffer.concat([Buffer.from([txtBytes.length]), txtBytes]);
    } else if (qtype === DNS_TYPE.CNAME && options.cnameTarget) {
      ansType = DNS_TYPE.CNAME;
      const targetLabels = String(options.cnameTarget).trim().toLowerCase().replace(/\.+$/, '').split('.').filter(Boolean);
      rdata = targetLabels.length > 0 ? encodeDnsLabels(targetLabels) : null;
    }

    if (rdata && DNS_HEADER_BYTES + questionSection.length + 12 + rdata.length <= MAX_DNS_PACKET_BYTES) {
      answerSection = Buffer.allocUnsafe(12 + rdata.length);
      // Pointer 0xC00C references QNAME at byte offset 12
      answerSection.writeUInt16BE(0xc00c, 0);
      answerSection.writeUInt16BE(ansType, 2);
      answerSection.writeUInt16BE(qclass, 4);
      answerSection.writeUInt32BE(ttl, 6);
      answerSection.writeUInt16BE(rdata.length, 10);
      rdata.copy(answerSection, 12);
    }
  }

  const header = Buffer.alloc(DNS_HEADER_BYTES);
  header.writeUInt16BE((query.id ?? 0) & 0xffff, 0);
  // QR=1 (0x8000), AA=1 (0x0400), RD echoed, RCODE set
  const respFlags = 0x8000 | (opcode << 11) | 0x0400 | rdBit | rcode;
  header.writeUInt16BE(respFlags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answerSection ? 1 : 0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  return answerSection
    ? Buffer.concat([header, questionSection, answerSection])
    : Buffer.concat([header, questionSection]);
}

/**
 * Pure-Node UDP DNS Callback Receiver for HMAC-authenticated OAST DNS probing.
 */
export class OastDnsServer {
  /**
   * @param {object} [options={}]
   * @param {string} [options.host='127.0.0.1']
   * @param {number} [options.port=0]
   * @param {string} [options.baseDomain='oast.local']
   * @param {Buffer|Uint8Array|string} [options.secret]
   * @param {string} [options.answerIp='127.0.0.1']
   * @param {string} [options.answerIpv6='::1']
   * @param {number} [options.maxInteractions=500]
   * @param {number} [options.maxInteractionsPerToken=10]
   * @param {number} [options.tokenTtlMs=300000]
   */
  constructor(options = {}) {
    this.host = typeof options.host === 'string' && options.host.trim()
      ? options.host.trim()
      : '127.0.0.1';
    const rawPort = Number(options.port ?? 0);
    this.port = Number.isInteger(rawPort) && rawPort >= 0 && rawPort <= 65535 ? rawPort : 0;

    const rawBase = typeof options.baseDomain === 'string'
      ? options.baseDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
      : '';
    if (rawBase && rawBase.length > MAX_SIGNED_DNS_DOMAIN_CHARS) {
      throw new Error(
        `OastDnsServer baseDomain is too long (${rawBase.length} chars; max ${MAX_SIGNED_DNS_DOMAIN_CHARS}) to embed HMAC signature within ${MAX_DNS_NAME_CHARS}-char DNS limit`
      );
    }
    this.baseDomain = rawBase && VALID_HOSTNAME_RE.test(rawBase) ? rawBase : 'oast.local';
    this.baseLabels = this.baseDomain.split('.').filter(Boolean);

    this.secret = normalizeSecretBuffer(options.secret);
    this.answerIp = net.isIPv4(String(options.answerIp || '').trim())
      ? String(options.answerIp).trim()
      : '127.0.0.1';
    this.answerIpv6 = net.isIPv6(String(options.answerIpv6 || '').trim())
      ? String(options.answerIpv6).trim()
      : '::1';

    const bounds = normalizeStoreBounds(options);
    this.maxInteractions = bounds.maxInteractions;
    this.maxInteractionsPerToken = bounds.maxInteractionsPerToken;
    this.tokenTtlMs = bounds.tokenTtlMs;
    this.maxTokens = bounds.maxTokens;

    this.running = false;
    this.socket = null;
    this.actualPort = null;
    this.tokens = new Map();
    this.interactions = [];
    this.waiters = new Map();
    this._verifiedCount = 0;

    this._externalVerifyToken = typeof options.tokenVerifier === 'function' ? options.tokenVerifier : null;
    this._externalGetToken = typeof options.tokenGetter === 'function' ? options.tokenGetter : null;
    this._onInteraction = typeof options.onInteraction === 'function' ? options.onInteraction : null;
  }

  /**
   * Starts the UDP DNS callback socket bound to `this.host:this.port`.
   */
  async start() {
    if (this.running && this.socket) {
      return this.getStatus();
    }

    const socketType = net.isIPv6(this.host) ? 'udp6' : 'udp4';
    const sock = dgram.createSocket(socketType);

    sock.on('message', (msg, rinfo) => {
      try {
        this._handlePacket(msg, rinfo);
      } catch {
        // Ignore malformed packets safely without crashing the UDP socket
      }
    });

    await new Promise((resolve, reject) => {
      const onBindErr = err => {
        sock.removeListener('listening', onListening);
        try {
          sock.close();
        } catch {}
        reject(err);
      };
      const onListening = () => {
        sock.removeListener('error', onBindErr);
        resolve();
      };
      sock.once('error', onBindErr);
      sock.once('listening', onListening);
      sock.bind(this.port, this.host);
    });

    sock.on('error', () => {
      // Keep runtime UDP socket resilient against transient ICMP/ECONNRESET errors
    });

    const addr = sock.address();
    this.socket = sock;
    this.actualPort = typeof addr === 'object' && addr ? addr.port : this.port;
    this.running = true;
    return this.getStatus();
  }

  /**
   * Stops the UDP DNS socket and cancels pending waiters.
   */
  async stop() {
    this.running = false;
    clearAllWaiters(this.waiters);

    if (this.socket) {
      const sock = this.socket;
      this.socket = null;
      this.actualPort = null;
      await new Promise(resolve => {
        try {
          sock.close(() => resolve());
        } catch {
          resolve();
        }
      });
    }
  }

  _deleteTokenRecord(tokenId) {
    this.tokens.delete(tokenId);
    if (this.interactions.length > 0) {
      this.interactions = this.interactions.filter(item => item.tokenId !== tokenId);
    }
  }

  _pruneExpiredTokens(now = Date.now()) {
    for (const [tid, rec] of this.tokens.entries()) {
      if (now - rec.createdAt > this.tokenTtlMs) {
        this._deleteTokenRecord(tid);
      }
    }
  }

  /**
   * Issues a signed DNS OAST probe hostname `<tokenId>.<hmacSig>.<baseDomain>`.
   *
   * @param {{ checkId?: string, target?: string, parameter?: string }} [params={}]
   * @returns {{ tokenId: string, hmacSig: string, hmacTag: string, dnsHost: string, qname: string, baseDomain: string }}
   */
  issueProbe({ checkId = 'unknown', target = '', parameter = '' } = {}) {
    const now = Date.now();
    this._pruneExpiredTokens(now);

    const tokenId = crypto.randomBytes(12).toString('hex');
    const normCheckId = String(checkId ?? 'unknown');
    const normTarget = String(target ?? '');
    const normParam = String(parameter ?? '');
    const hmacSig = computeProbeHmac(this.secret, tokenId, normCheckId, normTarget);
    const dnsHost = `${tokenId}.${hmacSig}.${this.baseDomain}`;
    if (dnsHost.length > MAX_DNS_NAME_CHARS) {
      throw new Error(
        `OastDnsServer baseDomain is too long to embed HMAC signature within ${MAX_DNS_NAME_CHARS}-char DNS limit`
      );
    }

    while (this.tokens.size >= this.maxTokens) {
      const oldestKey = this.tokens.keys().next().value;
      if (oldestKey === undefined) break;
      this._deleteTokenRecord(oldestKey);
    }

    this.tokens.set(tokenId, {
      tokenId,
      hmacSig,
      checkId: normCheckId,
      target: normTarget,
      parameter: normParam,
      createdAt: now,
      interactions: []
    });

    return {
      tokenId,
      hmacSig,
      hmacTag: hmacSig,
      dnsHost,
      qname: dnsHost,
      baseDomain: this.baseDomain
    };
  }

  /**
   * Constant-time verification of a DNS `(tokenId, suppliedTag)` pair.
   */
  verifyToken(tokenId, suppliedTag) {
    if (this._externalVerifyToken) {
      return Boolean(this._externalVerifyToken(tokenId, suppliedTag));
    }
    if (typeof tokenId !== 'string' || !tokenId || typeof suppliedTag !== 'string' || !suppliedTag) {
      return false;
    }
    const record = this.tokens.get(tokenId);
    if (!record) return false;
    if (Date.now() - record.createdAt > this.tokenTtlMs) {
      this._deleteTokenRecord(tokenId);
      return false;
    }
    return timingSafeEqualStrings(suppliedTag, record.hmacSig);
  }

  _extractTokenAndTag(labels) {
    if (!Array.isArray(labels) || labels.length <= this.baseLabels.length) {
      return null;
    }
    const offset = labels.length - this.baseLabels.length;
    for (let i = 0; i < this.baseLabels.length; i++) {
      if (labels[offset + i] !== this.baseLabels[i]) {
        return null;
      }
    }
    const prefix = labels.slice(0, offset);
    if (prefix.length >= 2) {
      return {
        tokenId: prefix[prefix.length - 2],
        hmacTag: prefix[prefix.length - 1]
      };
    }
    const single = prefix[0] || '';
    const dashIdx = single.lastIndexOf('-');
    if (dashIdx > 0 && dashIdx < single.length - 1) {
      return {
        tokenId: single.slice(0, dashIdx),
        hmacTag: single.slice(dashIdx + 1)
      };
    }
    // Single label without embedded HMAC tag cannot verify
    return { tokenId: single, hmacTag: '' };
  }

  _sendUdpResponse(respBuf, rinfo) {
    if (!respBuf || !this.socket || !this.running || !rinfo?.address || !rinfo?.port) return;
    try {
      this.socket.send(respBuf, rinfo.port, rinfo.address, () => {
        // Ignore asynchronous UDP send errors cleanly
      });
    } catch {
      // Ignore closed socket races
    }
  }

  _handlePacket(msg, rinfo) {
    const parsed = parseDnsQueryPacket(msg);
    if (!parsed) {
      return;
    }

    const extracted = this._extractTokenAndTag(parsed.labels);
    if (!extracted || !this.verifyToken(extracted.tokenId, extracted.hmacTag)) {
      const nxdomain = buildDnsResponsePacket(msg, parsed, { rcode: 3 });
      this._sendUdpResponse(nxdomain, rinfo);
      return;
    }

    const { tokenId, hmacTag } = extracted;
    const localRecord = this.tokens.get(tokenId) || this._externalGetToken?.(tokenId) || null;
    const interaction = {
      id: `oast_dns_${crypto.randomBytes(8).toString('hex')}`,
      protocol: 'dns',
      tokenId,
      hmacSig: hmacTag,
      qname: parsed.qname,
      qtype: parsed.qtype,
      qtypeName: DNS_TYPE_NAMES[parsed.qtype] || String(parsed.qtype),
      qclass: parsed.qclass,
      remoteAddress: sanitizeControl(rinfo?.address || '', 64),
      remotePort: Number.isInteger(rinfo?.port) ? rinfo.port : null,
      timestamp: Date.now(),
      verified: true
    };

    const ownedRecord = this.tokens.get(tokenId) || null;
    appendBoundedInteraction(
      this.interactions,
      this.tokens,
      ownedRecord,
      interaction,
      this.maxInteractions,
      this.maxInteractionsPerToken
    );
    this._verifiedCount++;

    wakeTokenWaiters(this.waiters, tokenId, interaction);
    this._onInteraction?.({
      ...interaction,
      ...(localRecord ? { checkId: localRecord.checkId, target: localRecord.target } : {})
    });

    const respBuf = buildDnsResponsePacket(msg, parsed, {
      answerIp: this.answerIp,
      answerIpv6: this.answerIpv6,
      txtValue: `oast_ack_${tokenId}`,
      rcode: 0
    });
    this._sendUdpResponse(respBuf, rinfo);
  }

  /**
   * Returns verified DNS callback interactions for a specific `tokenId` or all tokens.
   */
  getInteractions(tokenId = null) {
    if (tokenId !== null && tokenId !== undefined) {
      const key = String(tokenId);
      const record = this.tokens.get(key);
      if (record) return record.interactions.slice();
      return this.interactions.filter(item => item.tokenId === key);
    }
    return this.interactions.slice();
  }

  /**
   * Waits for the first verified DNS interaction matching `tokenId` up to `timeoutMs`.
   */
  async waitForInteraction(tokenId, timeoutMs = DEFAULT_WAIT_TIMEOUT_MS) {
    const key = String(tokenId || '');
    const record = this.tokens.get(key);
    const hasToken = Boolean(record || this._externalGetToken?.(key));
    if (!hasToken) return null;

    const existing = this.getInteractions(key);
    if (existing.length > 0) return existing[0];
    if (!this.running) return null;

    return registerTokenWaiter(this.waiters, key, timeoutMs);
  }

  /**
   * Returns current DNS OAST server status without exposing the HMAC secret.
   */
  getStatus() {
    return {
      running: this.running,
      host: this.host,
      port: this.actualPort ?? this.port,
      baseDomain: this.baseDomain,
      issuedTokensCount: this.tokens.size,
      verifiedInteractionsCount: this._verifiedCount
    };
  }
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return null;
  const target = name.toLowerCase();
  if (typeof headers.get === 'function') {
    return headers.get(name) ?? headers.get(target) ?? null;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (String(k).toLowerCase() === target && v !== undefined && v !== null) {
      return Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return null;
}

async function readBoundedTextResponse(res, maxBytes = MAX_REMOTE_RELAY_RESPONSE_BYTES) {
  const rawContentLen = getHeaderCaseInsensitive(res?.headers, 'content-length');
  if (rawContentLen !== undefined && rawContentLen !== null && String(rawContentLen).trim() !== '') {
    const parsedLen = Number(rawContentLen);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      try {
        await res?.body?.cancel?.();
      } catch {}
      throw new Error(`OAST relay response Content-Length (${parsedLen}) exceeds limit of ${maxBytes} bytes`);
    }
  }

  if (res?.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          try {
            await reader.cancel();
          } catch {}
          throw new Error(`OAST relay response exceeded maximum size of ${maxBytes} bytes`);
        }
        chunks.push(chunk);
      }
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  if (typeof res?.text === 'function' || typeof res?.text === 'string') {
    const text = typeof res.text === 'function' ? await res.text() : res.text;
    const byteLen = Buffer.byteLength(String(text ?? ''), 'utf8');
    if (byteLen > maxBytes) {
      throw new Error(`OAST relay response exceeded maximum size of ${maxBytes} bytes`);
    }
    return String(text ?? '');
  }

  if (typeof res?.json === 'function') {
    const data = await res.json();
    const text = JSON.stringify(data ?? null);
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error(`OAST relay response exceeded maximum size of ${maxBytes} bytes`);
    }
    return text;
  }

  return '';
}

/**
 * Pluggable Multi-Protocol OAST Provider Manager supporting:
 * - `'local-http'` (default, wraps `OastServer`)
 * - `'local-dns-http'` (unified HTTP + UDP DNS sharing one HMAC secret)
 * - `'interactsh'` / `'remote-relay'` (SSRF-hardened remote relay client)
 */
export class OastProviderManager {
  /**
   * @param {object} [options={}]
   */
  constructor(options = {}) {
    const rawMode = String(options.mode || 'local-http').trim().toLowerCase();
    if (!OAST_PROVIDER_MODES.includes(rawMode)) {
      throw new Error(`Unsupported OAST provider mode "${options.mode}"; expected one of: ${OAST_PROVIDER_MODES.join(', ')}`);
    }
    this.mode = rawMode;
    this.isRemoteMode = rawMode === 'interactsh' || rawMode === 'remote-relay';
    this.allowPrivate = Boolean(options.allowPrivate);
    this.secret = normalizeSecretBuffer(options.secret);

    const bounds = normalizeStoreBounds(options);
    this.maxInteractions = bounds.maxInteractions;
    this.maxInteractionsPerToken = bounds.maxInteractionsPerToken;
    this.tokenTtlMs = bounds.tokenTtlMs;
    this.maxTokens = bounds.maxTokens;

    this.host = typeof options.host === 'string' && options.host.trim()
      ? options.host.trim()
      : '127.0.0.1';
    this.httpPort = options.httpPort ?? options.port ?? 0;
    this.dnsHost = typeof options.dnsHost === 'string' && options.dnsHost.trim()
      ? options.dnsHost.trim()
      : this.host;
    this.dnsPort = options.dnsPort ?? 0;

    const rawBaseDomain = typeof options.baseDomain === 'string'
      ? options.baseDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
      : '';
    if (this.mode === 'local-dns-http' && rawBaseDomain && rawBaseDomain.length > MAX_SIGNED_DNS_DOMAIN_CHARS) {
      throw new Error(
        `OAST local-dns-http baseDomain is too long (${rawBaseDomain.length} chars; max ${MAX_SIGNED_DNS_DOMAIN_CHARS}) to embed HMAC signature within ${MAX_DNS_NAME_CHARS}-char DNS limit`
      );
    }
    this.baseDomain = rawBaseDomain && VALID_HOSTNAME_RE.test(rawBaseDomain) && rawBaseDomain.length <= MAX_SIGNED_DNS_DOMAIN_CHARS
      ? rawBaseDomain
      : 'oast.local';

    this.running = false;
    this.interactions = [];
    this.probes = new Map();
    this.waiters = new Map();
    this._verifiedCount = 0;
    this._onInteraction = typeof options.onInteraction === 'function' ? options.onInteraction : null;

    this.httpServer = null;
    this.dnsServer = null;

    // Remote relay configuration
    this.relayUrl = typeof options.relayUrl === 'string' ? options.relayUrl.trim() : '';
    if (options.publicDomain !== undefined && options.publicDomain !== null && options.publicDomain !== '') {
      const domainCheck = validateRemotePublicDomain(options.publicDomain, { allowPrivate: this.allowPrivate });
      if (!domainCheck.valid) {
        const err = new Error(`Invalid or disallowed OAST publicDomain: ${domainCheck.error}`);
        err.code = domainCheck.code || 'SSRF_POLICY_BLOCKED';
        throw err;
      }
      this.publicDomain = domainCheck.domain;
    } else {
      this.publicDomain = '';
    }
    this._validatedPublicDomain = null;
    this._hasCustomFetcher = typeof options.fetcher === 'function' && options.fetcher !== globalThis.fetch;
    this.fetcher = this._hasCustomFetcher ? options.fetcher : null;
    this.pinnedDialer = typeof options.pinnedDialer === 'function'
      ? options.pinnedDialer
      : dialPinnedSourceIpRequest;
    this.dnsResolver = options.dnsResolver ?? options.resolver ?? null;
    this.scopeRules = Array.isArray(options.scopeRules) ? options.scopeRules.slice() : null;
    this.autoRegister = options.autoRegister !== false;

    const reqTimeout = Number(options.requestTimeoutMs ?? 5000);
    this.requestTimeoutMs = Number.isFinite(reqTimeout) ? Math.max(100, Math.min(reqTimeout, 30000)) : 5000;
    const pollMs = Number(options.pollIntervalMs ?? 250);
    this.pollIntervalMs = Number.isFinite(pollMs) ? Math.max(25, Math.min(pollMs, 10000)) : 250;
    const maxBytes = Number(options.maxResponseBytes ?? MAX_REMOTE_RELAY_RESPONSE_BYTES);
    this.maxResponseBytes = Number.isFinite(maxBytes) && maxBytes > 0
      ? Math.min(Math.floor(maxBytes), MAX_REMOTE_RELAY_RESPONSE_BYTES)
      : MAX_REMOTE_RELAY_RESPONSE_BYTES;

    const rawBearer = options.bearerToken ?? options.token ?? options.authToken;
    if (rawBearer !== undefined && rawBearer !== null && String(rawBearer).length > 0) {
      const bearerStr = String(rawBearer);
      if (/[\r\n\x00-\x1f\x7f]/.test(bearerStr)) {
        throw new Error('OAST relay bearerToken contains invalid control characters');
      }
      this._bearerToken = bearerStr;
    } else {
      this._bearerToken = '';
    }

    this.correlationId = sanitizeControl(options.correlationId || '', 64) || null;
    this._relaySessionSecret = crypto.randomBytes(16).toString('hex');
    this._seenRemoteIds = new Set();

    if (!this.isRemoteMode) {
      this.httpServer = new OastServer({
        host: this.host,
        port: this.httpPort,
        secret: this.secret,
        maxInteractions: this.maxInteractions,
        maxInteractionsPerToken: this.maxInteractionsPerToken,
        tokenTtlMs: this.tokenTtlMs,
        onInteraction: item => this._recordUnifiedInteraction({ ...item, protocol: 'http' }),
        onTokenEvict: tokenId => this._onLocalTokenEvicted(tokenId)
      });

      if (this.mode === 'local-dns-http') {
        this.dnsServer = new OastDnsServer({
          host: this.dnsHost,
          port: this.dnsPort,
          baseDomain: this.baseDomain,
          secret: this.secret,
          answerIp: options.answerIp,
          answerIpv6: options.answerIpv6,
          maxInteractions: this.maxInteractions,
          maxInteractionsPerToken: this.maxInteractionsPerToken,
          tokenTtlMs: this.tokenTtlMs,
          tokenVerifier: (tokenId, sig) => this.httpServer.verifyToken(tokenId, sig),
          tokenGetter: tokenId => this.httpServer.tokens.get(tokenId) || null,
          onInteraction: item => this._recordUnifiedInteraction({ ...item, protocol: 'dns' })
        });
      }
    }
  }

  _onLocalTokenEvicted(tokenId) {
    this.probes.delete(tokenId);
    if (this.interactions.length > 0) {
      this.interactions = this.interactions.filter(item => item.tokenId !== tokenId);
    }
  }

  _pruneExpiredProbes(now = Date.now()) {
    for (const [tid, rec] of this.probes.entries()) {
      if (now > rec.expiresAt) {
        this.probes.delete(tid);
        if (this.interactions.length > 0) {
          this.interactions = this.interactions.filter(item => item.tokenId !== tid);
        }
      }
    }
  }

  _recordUnifiedInteraction(interaction) {
    const tokenId = String(interaction?.tokenId || '');
    const probeMeta = this.probes.get(tokenId) || null;
    if (probeMeta && Date.now() > probeMeta.expiresAt) {
      this.probes.delete(tokenId);
      return;
    }

    const cleanInteraction = {
      ...interaction,
      protocol: sanitizeControl(interaction.protocol || 'http', 16).toLowerCase(),
      ...(this.correlationId ? { correlationId: this.correlationId } : {})
    };

    appendBoundedInteraction(
      this.interactions,
      this.probes,
      probeMeta,
      cleanInteraction,
      this.maxInteractions,
      this.maxInteractionsPerToken
    );
    this._verifiedCount++;
    wakeTokenWaiters(this.waiters, tokenId, cleanInteraction);
    try {
      this._onInteraction?.(cleanInteraction);
    } catch {}
  }

  _getDenyScopeRules() {
    const hasScopeRules = Array.isArray(this.scopeRules) && this.scopeRules.length > 0;
    if (!hasScopeRules) {
      return { hasScopeRules: false, denyOnlyRules: [] };
    }
    const denyOnlyRules = this.scopeRules.filter(
      r =>
        r &&
        r.enabled !== false &&
        (r.isAllowed === false ||
          r.is_allowed === false ||
          r.is_allowed === 0 ||
          ['deny', 'block'].includes(String(r.action || r.effect || r.constraint_type || r.constraintType || '').toLowerCase()))
    );
    return { hasScopeRules: true, denyOnlyRules };
  }

  async _validateAndResolvePublicDomain(domain) {
    const domainCheck = validateRemotePublicDomain(domain, { allowPrivate: this.allowPrivate });
    if (!domainCheck.valid) {
      const err = new Error(`Remote OAST publicDomain blocked by SSRF policy: ${domainCheck.error}`);
      err.code = domainCheck.code || 'SSRF_POLICY_BLOCKED';
      throw err;
    }

    const cleanDomain = domainCheck.domain;
    const domainUrl = `https://${formatHostForUrl(cleanDomain)}`;
    const { hasScopeRules, denyOnlyRules } = this._getDenyScopeRules();

    if (hasScopeRules) {
      const preGate = evaluateAssetGate(domainUrl, { rules: denyOnlyRules });
      if (!preGate.allowed) {
        const err = new Error(`Remote OAST publicDomain blocked by scope policy: ${preGate.reason}`);
        err.code = preGate.code || 'TARGET_RULE_BLOCKED';
        throw err;
      }
    }

    const dnsCheck = await resolveAndValidateTarget(domainUrl, {
      allowPrivate: this.allowPrivate,
      resolver: this.dnsResolver
    });
    if (!dnsCheck.valid) {
      const err = new Error(`Remote OAST publicDomain failed DNS/SSRF validation: ${dnsCheck.reason || dnsCheck.error}`);
      err.code = dnsCheck.code || 'DNS_REBIND_OR_PRIVATE_IP';
      throw err;
    }

    const resolvedIps = Array.isArray(dnsCheck.resolvedIps) ? dnsCheck.resolvedIps : [];
    if (hasScopeRules) {
      const postGate = evaluateAssetGate(
        {
          url: domainUrl,
          hostname: dnsCheck.hostname || cleanDomain,
          resolvedIps
        },
        { rules: denyOnlyRules }
      );
      if (!postGate.allowed) {
        const err = new Error(`Remote OAST publicDomain blocked by post-DNS scope policy: ${postGate.reason}`);
        err.code = postGate.code || 'TARGET_RULE_BLOCKED';
        throw err;
      }
    }

    return {
      domain: cleanDomain,
      resolvedIps
    };
  }

  async _validateAndResolveRelayUrl(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
      const err = new Error('Remote OAST relay mode requires a non-empty relayUrl');
      err.code = 'INVALID_TARGET_URL';
      throw err;
    }

    const baseCheck = validateTargetUrl(rawUrl, { allowPrivate: this.allowPrivate });
    if (!baseCheck.valid) {
      const err = new Error(`OAST relayUrl blocked by SSRF policy: ${baseCheck.error}`);
      err.code = 'SSRF_POLICY_BLOCKED';
      throw err;
    }

    const parsed = new URL(baseCheck.normalized || rawUrl);
    if (!this.allowPrivate && parsed.protocol !== 'https:') {
      const err = new Error('Remote OAST relayUrl must use https:// unless allowPrivate is enabled');
      err.code = 'SSRF_POLICY_BLOCKED';
      throw err;
    }

    const normalizedUrl = baseCheck.normalized || rawUrl;
    const { hasScopeRules, denyOnlyRules } = this._getDenyScopeRules();

    if (hasScopeRules) {
      const preGate = evaluateAssetGate(normalizedUrl, { rules: denyOnlyRules });
      if (!preGate.allowed) {
        const err = new Error(`OAST relayUrl blocked by scope policy: ${preGate.reason}`);
        err.code = preGate.code || 'TARGET_RULE_BLOCKED';
        throw err;
      }
    }

    const dnsCheck = await resolveAndValidateTarget(normalizedUrl, {
      allowPrivate: this.allowPrivate,
      resolver: this.dnsResolver
    });
    if (!dnsCheck.valid) {
      const err = new Error(`OAST relayUrl failed DNS/SSRF validation: ${dnsCheck.reason || dnsCheck.error}`);
      err.code = dnsCheck.code || 'DNS_REBIND_OR_PRIVATE_IP';
      throw err;
    }

    const resolvedIps = Array.isArray(dnsCheck.resolvedIps) ? dnsCheck.resolvedIps : [];
    const finalUrl = dnsCheck.normalized || normalizedUrl;
    if (hasScopeRules) {
      const postGate = evaluateAssetGate(
        {
          url: finalUrl,
          hostname: dnsCheck.hostname,
          resolvedIps
        },
        { rules: denyOnlyRules }
      );
      if (!postGate.allowed) {
        const err = new Error(`OAST relayUrl blocked by post-DNS scope policy: ${postGate.reason}`);
        err.code = postGate.code || 'TARGET_RULE_BLOCKED';
        throw err;
      }
    }

    return {
      url: finalUrl,
      resolvedIps
    };
  }

  async _validateRelayUrl(rawUrl) {
    const { url } = await this._validateAndResolveRelayUrl(rawUrl);
    return url;
  }

  async _safeRelayFetch(endpointUrl, { method = 'GET', body = null } = {}) {
    if (this._hasCustomFetcher && typeof this.fetcher !== 'function') {
      throw new Error('No fetch implementation available for remote OAST relay');
    }

    const { url: validatedUrl, resolvedIps } = await this._validateAndResolveRelayUrl(endpointUrl);
    const headers = {
      Accept: 'application/json'
    };
    const serializedBody = body !== null && body !== undefined ? JSON.stringify(body) : undefined;
    if (serializedBody !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (this._bearerToken) {
      headers.Authorization = `Bearer ${this._bearerToken}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    timer.unref?.();
    let response;
    try {
      if (this._hasCustomFetcher) {
        response = await this.fetcher(validatedUrl, {
          method,
          headers,
          redirect: 'manual',
          signal: controller.signal,
          ...(serializedBody !== undefined ? { body: serializedBody } : {})
        });
      } else {
        if (!Array.isArray(resolvedIps) || resolvedIps.length === 0) {
          const err = new Error('OAST relayUrl failed DNS/SSRF validation: no resolved IP addresses');
          err.code = 'DNS_RESOLUTION_FAILED';
          throw err;
        }
        response = await this.pinnedDialer(validatedUrl, {
          method,
          headers,
          ...(serializedBody !== undefined ? { body: serializedBody } : {}),
          signal: controller.signal,
          timeout: this.requestTimeoutMs,
          maxBytes: this.maxResponseBytes + 1024,
          resolvedIps,
          pinnedIp: resolvedIps[0],
          tlsRejectUnauthorized: true
        });
      }
    } finally {
      clearTimeout(timer);
    }

    const status = Number(response?.status ?? 0);
    if (response?.type === 'opaqueredirect' || (status >= 300 && status < 400)) {
      const err = new Error(`OAST relay redirect (HTTP ${status}) blocked by SSRF policy`);
      err.code = 'SSRF_POLICY_BLOCKED';
      throw err;
    }
    if (!response || (response.ok === false && (status < 200 || status >= 300)) || status < 200 || status >= 300) {
      throw new Error(`OAST relay request to ${method} failed with HTTP ${status || 'unknown'}`);
    }

    const rawText = await readBoundedTextResponse(response, this.maxResponseBytes);
    if (!rawText.trim()) return {};
    try {
      return JSON.parse(rawText);
    } catch {
      throw new Error('OAST relay returned malformed JSON');
    }
  }

  _buildRelayEndpoint(normalizedBaseUrl, suffixPath, queryParams = null) {
    const urlObj = new URL(normalizedBaseUrl);
    const cleanBasePath = urlObj.pathname.replace(/\/+$/, '');
    const cleanSuffix = suffixPath.startsWith('/') ? suffixPath : `/${suffixPath}`;
    urlObj.pathname = `${cleanBasePath}${cleanSuffix}`;
    if (queryParams && typeof queryParams === 'object') {
      for (const [k, v] of Object.entries(queryParams)) {
        if (v !== undefined && v !== null) {
          urlObj.searchParams.set(k, String(v));
        }
      }
    }
    return urlObj.toString();
  }

  /**
   * Starts the configured OAST provider(s) and registers remote sessions if applicable.
   */
  async start() {
    if (this.running) {
      return this.getStatus();
    }

    if (!this.isRemoteMode) {
      await this.httpServer.start();
      if (this.dnsServer) {
        try {
          await this.dnsServer.start();
        } catch (err) {
          await this.httpServer.stop();
          throw err;
        }
      }
      this.running = true;
      return this.getStatus();
    }

    this._validatedPublicDomain = null;
    const normalizedRelay = await this._validateRelayUrl(this.relayUrl);
    const parsedRelay = new URL(normalizedRelay);
    const relayHostname = parsedRelay.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    let resolvedPublicDomain = '';

    if (this.publicDomain) {
      if (this.publicDomain === relayHostname) {
        resolvedPublicDomain = this.publicDomain;
      } else {
        const domainCheck = await this._validateAndResolvePublicDomain(this.publicDomain);
        resolvedPublicDomain = domainCheck.domain;
      }
    } else {
      const fallbackCheck = validateRemotePublicDomain(parsedRelay.hostname, { allowPrivate: this.allowPrivate });
      if (!fallbackCheck.valid) {
        const err = new Error(`Remote OAST publicDomain blocked by SSRF policy: ${fallbackCheck.error}`);
        err.code = fallbackCheck.code || 'SSRF_POLICY_BLOCKED';
        throw err;
      }
      resolvedPublicDomain = fallbackCheck.domain;
    }

    if (!this.correlationId) {
      this.correlationId = crypto.randomBytes(10).toString('hex');
    }

    if (this.autoRegister) {
      const registerUrl = this._buildRelayEndpoint(normalizedRelay, '/register');
      const regData = await this._safeRelayFetch(registerUrl, {
        method: 'POST',
        body: {
          correlationId: this.correlationId,
          'correlation-id': this.correlationId,
          'secret-key': this._relaySessionSecret
        }
      });

      const returnedCorr = sanitizeControl(
        regData?.correlationId || regData?.['correlation-id'] || '',
        64
      );
      if (returnedCorr && /^[a-z0-9_-]+$/i.test(returnedCorr)) {
        this.correlationId = returnedCorr;
      }

      const rawReturnedDomain = regData?.publicDomain ?? regData?.domain;
      if (rawReturnedDomain !== undefined && rawReturnedDomain !== null && String(rawReturnedDomain).trim() !== '') {
        const returnedCheck = await this._validateAndResolvePublicDomain(String(rawReturnedDomain));
        resolvedPublicDomain = returnedCheck.domain;
      }
    }

    this.publicDomain = resolvedPublicDomain;
    this._validatedPublicDomain = resolvedPublicDomain;
    this.running = true;
    return this.getStatus();
  }

  /**
   * Stops local listeners or deregisters remote session and cancels pending waiters.
   */
  async stop() {
    this.running = false;
    clearAllWaiters(this.waiters);

    if (this.dnsServer) {
      await this.dnsServer.stop();
    }
    if (this.httpServer) {
      await this.httpServer.stop();
    }

    if (this.isRemoteMode && this.autoRegister && this.relayUrl && this.correlationId) {
      try {
        const normalizedRelay = await this._validateRelayUrl(this.relayUrl);
        const deregisterUrl = this._buildRelayEndpoint(normalizedRelay, '/deregister');
        await this._safeRelayFetch(deregisterUrl, {
          method: 'POST',
          body: {
            correlationId: this.correlationId,
            'correlation-id': this.correlationId,
            'secret-key': this._relaySessionSecret
          }
        });
      } catch {
        // Best-effort remote deregister during shutdown
      }
    }
  }

  /**
   * Generates a correlated OAST probe for HTTP and/or DNS callbacks.
   *
   * @param {{ checkId?: string, target?: string, parameter?: string, protocol?: string }} [params={}]
   * @returns {{ tokenId: string, hmacSig: string, httpUrl: string|null, callbackUrl: string|null, dnsHost: string|null, correlationId: string, expiresAt: number }}
   */
  generateProbe({ checkId = 'unknown', target = '', parameter = '', protocol = 'any' } = {}) {
    const now = Date.now();
    this._pruneExpiredProbes(now);

    if (!this.isRemoteMode) {
      const httpProbe = this.httpServer.issueProbe({ checkId, target, parameter });
      const record = this.httpServer.tokens.get(httpProbe.tokenId);
      const expiresAt = (record?.createdAt ?? now) + this.tokenTtlMs;
      const dnsHost = this.dnsServer
        ? `${httpProbe.tokenId}.${httpProbe.hmacSig}.${this.dnsServer.baseDomain}`
        : null;
      if (dnsHost && dnsHost.length > MAX_DNS_NAME_CHARS) {
        this.httpServer?.tokens?.delete(httpProbe.tokenId);
        throw new Error(
          `Local OAST baseDomain is too long to embed HMAC signature within ${MAX_DNS_NAME_CHARS}-char DNS limit`
        );
      }
      const httpUrl = this.httpServer.baseUrl ? httpProbe.callbackUrl : null;

      while (this.probes.size >= this.maxTokens) {
        const oldestKey = this.probes.keys().next().value;
        if (oldestKey === undefined) break;
        this.probes.delete(oldestKey);
      }

      this.probes.set(httpProbe.tokenId, {
        tokenId: httpProbe.tokenId,
        hmacSig: httpProbe.hmacSig,
        checkId: String(checkId ?? 'unknown'),
        target: String(target ?? ''),
        parameter: String(parameter ?? ''),
        protocol: String(protocol || 'any'),
        createdAt: record?.createdAt ?? now,
        expiresAt,
        interactions: []
      });

      return {
        tokenId: httpProbe.tokenId,
        hmacSig: httpProbe.hmacSig,
        httpUrl,
        callbackUrl: httpUrl,
        callbackPath: httpProbe.callbackPath,
        dnsHost,
        correlationId: this.correlationId || httpProbe.tokenId,
        expiresAt
      };
    }

    const tokenId = crypto.randomBytes(12).toString('hex');
    const normCheckId = String(checkId ?? 'unknown');
    const normTarget = String(target ?? '');
    const normParam = String(parameter ?? '');
    const hmacSig = computeProbeHmac(this.secret, tokenId, normCheckId, normTarget);
    const expiresAt = now + this.tokenTtlMs;

    let domain = this.publicDomain;
    if (!domain && this.relayUrl) {
      try {
        domain = new URL(this.relayUrl).hostname.toLowerCase();
      } catch {
        domain = '';
      }
    }
    if (!domain) {
      throw new Error('Cannot generate remote OAST probe without publicDomain or relayUrl');
    }
    const domainCheck = validateRemotePublicDomain(domain, { allowPrivate: this.allowPrivate });
    if (!domainCheck.valid) {
      const err = new Error(`Cannot generate remote OAST probe with disallowed publicDomain: ${domainCheck.error}`);
      err.code = domainCheck.code || 'SSRF_POLICY_BLOCKED';
      throw err;
    }
    domain = domainCheck.domain;

    const httpScheme = this.allowPrivate && this.relayUrl.startsWith('http://') ? 'http:' : 'https:';
    const callbackPath = `/oast/${tokenId}/${hmacSig}`;
    const httpUrl = `${httpScheme}//${formatHostForUrl(domain)}${callbackPath}`;
    const signedDnsHost = `${tokenId}.${hmacSig}.${domain}`;
    if (signedDnsHost.length > MAX_DNS_NAME_CHARS) {
      throw new Error('Remote OAST publicDomain is too long to embed HMAC signature within 253-char DNS limit');
    }
    const dnsHost = signedDnsHost;

    while (this.probes.size >= this.maxTokens) {
      const oldestKey = this.probes.keys().next().value;
      if (oldestKey === undefined) break;
      this.probes.delete(oldestKey);
    }

    this.probes.set(tokenId, {
      tokenId,
      hmacSig,
      checkId: normCheckId,
      target: normTarget,
      parameter: normParam,
      protocol: String(protocol || 'any'),
      createdAt: now,
      expiresAt,
      interactions: []
    });

    return {
      tokenId,
      hmacSig,
      httpUrl,
      callbackUrl: httpUrl,
      callbackPath,
      dnsHost,
      correlationId: this.correlationId || tokenId,
      expiresAt
    };
  }

  /**
   * Compatibility alias for checks expecting `oastServer.issueProbe(...)`.
   */
  issueProbe(params = {}) {
    return this.generateProbe(params);
  }

  _correlateRemoteItem(rawItem) {
    let item = rawItem;
    if (typeof item === 'string') {
      try {
        item = JSON.parse(item);
      } catch {
        return null;
      }
    }
    if (!item || typeof item !== 'object') return null;

    const rawProto = String(item.protocol || item.type || '').trim().toLowerCase();
    const rawReqStr = typeof (item['raw-request'] ?? item.rawRequest) === 'string'
      ? String(item['raw-request'] ?? item.rawRequest)
      : '';

    let proto = '';
    if (rawProto === 'dns' || item.qname || item.qtype || item['q-type']) {
      proto = 'dns';
    } else if (rawProto === 'http' || rawProto === 'https' || item.method || item.path || item.url || rawReqStr) {
      proto = 'http';
    } else {
      return null;
    }

    let tokenId = '';
    let hmacSig = '';
    let itemPath = '';
    if (typeof item.path === 'string' && item.path.trim()) {
      const rawItemPath = sanitizeControl(item.path, 512);
      if (/^https?:\/\//i.test(rawItemPath)) {
        try {
          itemPath = new URL(rawItemPath).pathname;
        } catch {
          itemPath = rawItemPath.split(/[?#]/)[0];
        }
      } else {
        itemPath = rawItemPath.split(/[?#]/)[0];
      }
    }
    if (!itemPath && typeof item.url === 'string') {
      try {
        itemPath = new URL(item.url).pathname;
      } catch {
        itemPath = sanitizeControl(item.url, 512).split(/[?#]/)[0];
      }
    }
    if (!itemPath && rawReqStr) {
      const reqLineMatch = /^[A-Z]+\s+(\S+)/.exec(rawReqStr);
      if (reqLineMatch) {
        itemPath = reqLineMatch[1].split(/[?#]/)[0];
      }
    }
    itemPath = sanitizeControl(itemPath, 256);

    const qname = sanitizeControl(
      item.qname || item.domain || item['full-id'] || item.fullId || '',
      MAX_DNS_NAME_CHARS
    ).toLowerCase().replace(/\.+$/, '');

    if (proto === 'http' && itemPath) {
      const pathMatch = OAST_PATH_RE.exec(itemPath);
      if (pathMatch) {
        tokenId = pathMatch[1];
        hmacSig = pathMatch[2];
      }
    }

    if (!tokenId) {
      const directToken = item.tokenId || item.token || item.uniqueId || item['unique-id'];
      if (typeof directToken === 'string' && directToken.trim()) {
        tokenId = directToken.trim();
        if (typeof (item.hmacSig || item.sig) === 'string') {
          hmacSig = String(item.hmacSig || item.sig).trim();
        }
      }
    }

    if (qname) {
      const qLabels = qname.split('.').filter(Boolean);
      if (!tokenId) {
        for (const candidateId of this.probes.keys()) {
          if (qLabels.includes(candidateId) || qname.startsWith(`${candidateId}.`)) {
            tokenId = candidateId;
            break;
          }
        }
      }
      if (tokenId && !hmacSig) {
        const idx = qLabels.indexOf(tokenId);
        if (idx !== -1 && idx + 1 < qLabels.length && qLabels[idx + 1].length === 20) {
          const possibleSig = qLabels[idx + 1];
          if (/^[0-9a-f]{20}$/i.test(possibleSig)) {
            hmacSig = possibleSig;
          }
        }
      }
    }

    if (!hmacSig && typeof (item.hmacSig || item.sig) === 'string') {
      hmacSig = String(item.hmacSig || item.sig).trim();
    }

    if (!tokenId) return null;
    const probe = this.probes.get(tokenId);
    if (!probe) return null;
    if (Date.now() > probe.expiresAt) {
      this.probes.delete(tokenId);
      return null;
    }

    // Unconditionally enforce constant-time HMAC verification for BOTH HTTP and DNS callbacks
    if (!hmacSig || !timingSafeEqualStrings(hmacSig, probe.hmacSig)) {
      return null;
    }

    const remoteAddress = sanitizeControl(item.remoteAddress || item['remote-address'] || '', 64);
    const parsedTs = Number(item.timestamp);
    const timestamp = Number.isFinite(parsedTs) && parsedTs > 0
      ? parsedTs
      : (typeof item.timestamp === 'string' && !Number.isNaN(Date.parse(item.timestamp))
        ? Date.parse(item.timestamp)
        : Date.now());

    const dedupeBasis = item.id
      ? `id:${String(item.id)}`
      : crypto
          .createHash('sha256')
          .update(`${proto}|${tokenId}|${qname}|${itemPath}|${timestamp}|${remoteAddress}`)
          .digest('hex');

    if (this._seenRemoteIds.has(dedupeBasis)) {
      return null;
    }
    if (this._seenRemoteIds.size >= 5000) {
      const oldest = this._seenRemoteIds.values().next().value;
      if (oldest !== undefined) this._seenRemoteIds.delete(oldest);
    }
    this._seenRemoteIds.add(dedupeBasis);

    let normMethod = 'GET';
    if (typeof item.method === 'string' && item.method.trim()) {
      normMethod = sanitizeControl(item.method, 16).toUpperCase();
    } else if (rawReqStr) {
      const mMatch = /^([A-Z]+)\s+/.exec(rawReqStr);
      if (mMatch) normMethod = sanitizeControl(mMatch[1], 16).toUpperCase();
    }

    return {
      id: sanitizeControl(item.id || `oast_remote_${crypto.randomBytes(8).toString('hex')}`, 64),
      protocol: proto,
      tokenId: probe.tokenId,
      hmacSig: probe.hmacSig,
      correlationId: this.correlationId,
      ...(proto === 'dns'
        ? {
            qname: qname || `${probe.tokenId}.${probe.hmacSig}.${this.publicDomain}`,
            qtype: item.qtype ?? item['q-type'] ?? 1
          }
        : {
            method: normMethod,
            path: itemPath || `/oast/${probe.tokenId}/${probe.hmacSig}`
          }),
      remoteAddress,
      timestamp,
      verified: true,
      source: 'remote-relay'
    };
  }

  /**
   * Polls the remote relay endpoint safely (`redirect: 'manual'`, bounded <= 256 KiB)
   * and correlates any new DNS/HTTP callbacks against issued probe tokens.
   *
   * @returns {Promise<Array<object>>}
   */
  async pollRemote() {
    if (!this.isRemoteMode) {
      return [];
    }
    if (!this.running) {
      await this._validateRelayUrl(this.relayUrl);
      return [];
    }

    const normalizedRelay = await this._validateRelayUrl(this.relayUrl);
    const pollUrl = this._buildRelayEndpoint(normalizedRelay, '/poll', {
      id: this.correlationId || ''
    });
    const payload = await this._safeRelayFetch(pollUrl, { method: 'GET' });

    const rawItems = Array.isArray(payload)
      ? payload
      : Array.isArray(payload?.data)
        ? payload.data
        : Array.isArray(payload?.interactions)
          ? payload.interactions
          : Array.isArray(payload?.events)
            ? payload.events
            : [];

    const newlyRecorded = [];
    for (const rawItem of rawItems) {
      const normalized = this._correlateRemoteItem(rawItem);
      if (normalized) {
        this._recordUnifiedInteraction(normalized);
        newlyRecorded.push(normalized);
      }
    }
    return newlyRecorded;
  }

  /**
   * Waits for a verified callback matching `tokenId` up to `timeoutMs`.
   *
   * @param {string} tokenId
   * @param {{ timeoutMs?: number, protocol?: string|null, pollIntervalMs?: number }|number} [options={}]
   * @returns {Promise<object|null>}
   */
  async waitForCallback(tokenId, options = {}) {
    const key = String(tokenId || '');
    const opts = typeof options === 'number' ? { timeoutMs: options } : (options || {});
    const rawTimeout = Number(opts.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS);
    const boundedMs = Number.isFinite(rawTimeout)
      ? Math.max(1, Math.min(rawTimeout, 30000))
      : DEFAULT_WAIT_TIMEOUT_MS;
    const protocolFilter = opts.protocol ? String(opts.protocol).trim().toLowerCase() : null;

    const matchPredicate = item => !protocolFilter || item.protocol === protocolFilter;

    this._pruneExpiredProbes();
    const probeMeta = this.probes.get(key);
    if (!probeMeta) return null;

    const existing = this.getInteractions(key).find(matchPredicate);
    if (existing) return existing;
    if (!this.running) return null;

    if (!this.isRemoteMode) {
      return registerTokenWaiter(this.waiters, key, boundedMs, matchPredicate);
    }

    const deadline = Date.now() + boundedMs;
    const interval = Math.max(20, Math.min(Number(opts.pollIntervalMs ?? this.pollIntervalMs) || 250, 5000));
    while (this.running && Date.now() < deadline) {
      await this.pollRemote();
      const hit = this.getInteractions(key).find(matchPredicate);
      if (hit) return hit;
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await new Promise(resolve => setTimeout(resolve, Math.min(interval, remaining)));
    }
    return this.getInteractions(key).find(matchPredicate) || null;
  }

  /**
   * Compatibility alias for checks calling `waitForInteraction(tokenId, timeoutMs)`.
   */
  async waitForInteraction(tokenId, timeoutMs = DEFAULT_WAIT_TIMEOUT_MS) {
    return this.waitForCallback(tokenId, { timeoutMs });
  }

  /**
   * Returns verified interactions across HTTP and/or DNS for a specific `tokenId` or all tokens.
   */
  getInteractions(tokenId = null) {
    this._pruneExpiredProbes();
    if (tokenId !== null && tokenId !== undefined) {
      const key = String(tokenId);
      const probe = this.probes.get(key);
      return probe ? probe.interactions.slice() : [];
    }
    return this.interactions.slice();
  }

  /**
   * Returns provider status and metrics without ever exposing HMAC secrets or bearer tokens.
   */
  getStatus() {
    const httpBaseUrl = this.httpServer ? this.httpServer.baseUrl : null;
    return {
      mode: this.mode,
      running: this.running,
      baseUrl: httpBaseUrl,
      httpBaseUrl,
      httpPort: this.httpServer ? (this.httpServer.actualPort ?? this.httpServer.port) : null,
      dnsHost: this.dnsServer ? this.dnsServer.host : null,
      dnsPort: this.dnsServer ? (this.dnsServer.actualPort ?? this.dnsServer.port) : null,
      baseDomain: this.dnsServer ? this.dnsServer.baseDomain : (this.publicDomain || null),
      publicDomain: this.publicDomain || null,
      relayUrl: this.relayUrl ? maskRelayUrlSecrets(this.relayUrl) : null,
      correlationId: this.correlationId || null,
      hasBearerToken: Boolean(this._bearerToken),
      bearerToken: this._bearerToken ? '__masked__' : null,
      hmacSecretConfigured: true,
      issuedTokensCount: this.isRemoteMode
        ? this.probes.size
        : (this.httpServer ? this.httpServer.tokens.size : this.probes.size),
      verifiedInteractionsCount: this._verifiedCount
    };
  }
}

/**
 * Starts an `OastProviderManager`, invokes `fn(provider)`, and guarantees shutdown in `finally`.
 */
export async function withOastProvider(options = {}, fn) {
  let opts = options;
  let callback = fn;
  if (typeof options === 'function') {
    callback = options;
    opts = {};
  }
  const provider = new OastProviderManager(opts || {});
  await provider.start();
  try {
    return await callback(provider);
  } finally {
    await provider.stop();
  }
}
