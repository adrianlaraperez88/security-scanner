import crypto from 'node:crypto';
import { URL } from 'node:url';

export const tags = [
  'all',
  'api',
  'node',
  'nextjs',
  'frontend',
  'python',
  'django',
  'spring',
  'laravel',
  'nginx'
];

export const meta = {
  id: 'websocket-security',
  title: 'WebSocket Security & Cross-Site WebSocket Hijacking (CSWSH)',
  category: 'API & Transport Security',
  plainExplanation:
    'Safely probes discovered and common WebSocket endpoints with a forged cross-site Origin header to detect Cross-Site WebSocket Hijacking (CSWSH), cleartext ws:// mixed-content usage on HTTPS pages, and sensitive tokens embedded in WebSocket query strings.',
  whyItMatters:
    'If a WebSocket handshake fails to validate the Origin header, malicious third-party websites can open authenticated WebSocket connections on behalf of logged-in victims (CSWSH). Cleartext ws:// connections and query-string tokens expose credentials to interception and log leakage.',
  defaultFix:
    'Strictly validate the HTTP Origin header against an explicit allowlist before accepting WebSocket upgrades (101 Switching Protocols), always use encrypted wss:// over TLS on HTTPS sites, and pass session/auth credentials via HttpOnly cookies or short-lived post-handshake auth frames rather than URL query parameters.',
  cwe: 'CWE-1385',
  relatedCwes: ['CWE-346', 'CWE-319', 'CWE-598'],
  owasp: 'A07:2021-Identification and Authentication Failures',
  cvssScore: 8.1,
  cveIds: [],
  references: [
    'https://cwe.mitre.org/data/definitions/1385.html',
    'https://cwe.mitre.org/data/definitions/346.html',
    'https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking'
  ]
};

const MAX_PROBE_PATHS = 6;
const FORGED_ORIGIN = 'https://untrusted-origin.invalid';
const COMMON_WS_PATHS = [
  '/ws',
  '/socket.io/?EIO=4&transport=websocket',
  '/cable',
  '/graphql',
  '/api/ws'
];

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'auth_token',
  'id_token',
  'refresh_token',
  'jwt',
  'api_key',
  'apikey',
  'secret',
  'password',
  'passwd',
  'session',
  'sid',
  'auth'
]);

const GOVERNANCE_ERROR_CODES = new Set([
  'SSRF_POLICY_BLOCKED',
  'TARGET_RULE_BLOCKED',
  'TARGET_OUT_OF_SCOPE',
  'DNS_REBIND_OR_PRIVATE_IP'
]);

function isGovernanceBlock(err) {
  if (!err) return false;
  if (err.isGovernanceBlock === true || GOVERNANCE_ERROR_CODES.has(err.code)) return true;
  const msg = String(err.message || '');
  return (
    msg.startsWith('Redirect blocked by SSRF policy') ||
    msg.startsWith('Request blocked by SSRF policy') ||
    msg.startsWith('[SECSCAN platform control')
  );
}

function getHeader(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (String(k).toLowerCase() === lower) return String(v ?? '');
  }
  return '';
}

function maskTokenValue(val) {
  const s = String(val || '');
  if (s.length <= 6) return '***';
  return `${s.slice(0, 4)}***(${s.length}chars)`;
}

function maskWsUrlTokens(rawUrl) {
  try {
    const u = new URL(rawUrl.replace(/^ws(s?):/i, 'http$1:'));
    for (const [k, v] of u.searchParams.entries()) {
      if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) || /^eyJ[A-Za-z0-9_-]{8,}/.test(v)) {
        u.searchParams.set(k, maskTokenValue(v));
      }
    }
    const scheme = rawUrl.toLowerCase().startsWith('wss:') ? 'wss:' : rawUrl.toLowerCase().startsWith('ws:') ? 'ws:' : u.protocol;
    return `${scheme}//${u.host}${u.pathname}${u.search}`;
  } catch {
    return String(rawUrl).replace(/([?&](?:token|access_token|auth_token|id_token|jwt|api_key|apikey|secret|password|sid|auth)=)([^&#\s]+)/gi, '$1***');
  }
}

function extractWsReferences(bodyText) {
  if (!bodyText || typeof bodyText !== 'string') return [];
  const matches = new Set();
  const wsUrlRegex = /\b(wss?:\/\/[^\s"'`<>()\\]{3,240})/gi;
  let m;
  while ((m = wsUrlRegex.exec(bodyText)) !== null) {
    matches.add(m[1].replace(/[),.;]+$/, ''));
    if (matches.size >= 25) break;
  }

  // Also capture relative new WebSocket('/path') or socket.io paths
  const relWsRegex = /new\s+WebSocket\(\s*['"`](\/[^'"`\s]{1,120})['"`]/gi;
  while ((m = relWsRegex.exec(bodyText)) !== null) {
    matches.add(m[1]);
    if (matches.size >= 30) break;
  }

  return Array.from(matches);
}

function detectSensitiveQueryParams(rawUrl, baseOrigin) {
  const leaks = [];
  let parsed;
  try {
    const normalized = rawUrl.startsWith('/')
      ? new URL(rawUrl, baseOrigin).href
      : rawUrl.replace(/^ws(s?):/i, 'http$1:');
    parsed = new URL(normalized);
  } catch {
    return leaks;
  }

  for (const [k, v] of parsed.searchParams.entries()) {
    const lowerKey = k.toLowerCase();
    const isSensitiveName = SENSITIVE_QUERY_KEYS.has(lowerKey);
    const isJwtValue = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(v);
    if ((isSensitiveName && v.length > 0) || isJwtValue) {
      leaks.push({
        param: k,
        maskedValue: maskTokenValue(v),
        isJwt: isJwtValue
      });
    }
  }
  return leaks;
}

export async function run(targetInput, fetchWithRetry, _options = {}) {
  const target = Array.isArray(targetInput) ? targetInput[0] : targetInput;
  if (!target || typeof target !== 'string') {
    return {
      name: meta.title,
      checkId: meta.id,
      target: String(target || ''),
      status: 'SAFE',
      severity: 'NONE',
      cwe: meta.cwe,
      remediation: meta.defaultFix,
      evidence: [],
      detail: 'No valid target URL provided.'
    };
  }

  let parsedTarget;
  try {
    const normalizedTarget = target.replace(/^ws(s?):/i, 'http$1:');
    parsedTarget = new URL(normalizedTarget);
  } catch {
    return {
      name: meta.title,
      checkId: meta.id,
      target,
      status: 'SAFE',
      severity: 'NONE',
      cwe: meta.cwe,
      remediation: meta.defaultFix,
      evidence: [],
      detail: 'Invalid target URL.'
    };
  }

  const baseHttpOrigin = `${parsedTarget.protocol}//${parsedTarget.host}`;
  let networkSuccess = false;
  let lastError = null;

  async function safeFetch(url, fetchOpts = {}) {
    try {
      const res = await fetchWithRetry(url, {
        followRedirects: false,
        retries: 0,
        ...fetchOpts
      });
      if (res?.isGovernanceBlock) {
        const err = new Error(res.reason || res.error || 'Target blocked by governance policy');
        err.isGovernanceBlock = true;
        throw err;
      }
      networkSuccess = true;
      return res;
    } catch (err) {
      if (isGovernanceBlock(err)) throw err;
      lastError = err;
      return null;
    }
  }

  const findings = [];
  const evidenceQuotes = [];
  const trafficIds = [];

  // 1. Inspect target response HTML/JS for embedded WebSocket URLs and query-string tokens
  let rootRes = null;
  try {
    rootRes = await safeFetch(parsedTarget.href);
  } catch (err) {
    throw err;
  }

  if (rootRes?.trafficId) trafficIds.push(rootRes.trafficId);

  const rootBody = String(rootRes?.text || '');
  const discoveredWsRefs = extractWsReferences(rootBody);
  const targetQueryLeaks = detectSensitiveQueryParams(target, baseHttpOrigin);
  if (targetQueryLeaks.length > 0) {
    const maskedUrl = maskWsUrlTokens(target);
    const quote = `Target URL query parameter leak: ${maskedUrl}`;
    evidenceQuotes.push(quote);
    findings.push({
      type: 'ws-query-token',
      severity: 'HIGH',
      cwe: 'CWE-598',
      url: maskedUrl,
      params: targetQueryLeaks,
      issue: `Sensitive credential parameter(s) (${targetQueryLeaks.map(l => l.param).join(', ')}) embedded in WebSocket/endpoint query string.`
    });
  }

  const sameOriginProbePaths = new Set();
  for (const ref of discoveredWsRefs) {
    const lowerRef = ref.toLowerCase();
    // Detect cleartext ws:// on HTTPS page
    if (parsedTarget.protocol === 'https:' && lowerRef.startsWith('ws://')) {
      const maskedRef = maskWsUrlTokens(ref);
      const quote = `Cleartext ws:// reference on HTTPS page: ${maskedRef}`;
      evidenceQuotes.push(quote);
      findings.push({
        type: 'ws-cleartext-mixed-content',
        severity: 'MEDIUM',
        cwe: 'CWE-319',
        url: maskedRef,
        issue: `HTTPS page embeds cleartext WebSocket URL (${maskedRef}), exposing WebSocket traffic and handshake cookies/tokens to passive network interception.`
      });
    }

    // Detect sensitive tokens in discovered WebSocket query strings
    const refLeaks = detectSensitiveQueryParams(ref, baseHttpOrigin);
    if (refLeaks.length > 0) {
      const maskedRef = maskWsUrlTokens(ref);
      const quote = `WebSocket query token exposure: ${maskedRef}`;
      evidenceQuotes.push(quote);
      findings.push({
        type: 'ws-query-token',
        severity: 'HIGH',
        cwe: 'CWE-598',
        url: maskedRef,
        params: refLeaks,
        issue: `WebSocket URL embeds sensitive token/key parameter(s) (${refLeaks.map(l => l.param).join(', ')}) in the query string.`
      });
    }

    // Queue same-origin discovered paths for CSWSH probing
    try {
      const resolved = ref.startsWith('/')
        ? new URL(ref, baseHttpOrigin)
        : new URL(ref.replace(/^ws(s?):/i, 'http$1:'));
      if (resolved.host.toLowerCase() === parsedTarget.host.toLowerCase()) {
        sameOriginProbePaths.add(`${resolved.pathname}${resolved.search}`);
      }
    } catch {
      // Ignore malformed discovered URLs
    }
  }

  // Build bounded list of max 6 probe paths (discovered same-origin paths first, then common defaults)
  const probePathQueue = [];
  for (const p of sameOriginProbePaths) {
    if (probePathQueue.length >= MAX_PROBE_PATHS) break;
    if (!probePathQueue.includes(p)) probePathQueue.push(p);
  }
  for (const p of COMMON_WS_PATHS) {
    if (probePathQueue.length >= MAX_PROBE_PATHS) break;
    if (!probePathQueue.includes(p)) probePathQueue.push(p);
  }

  // 2. Safely probe WebSocket endpoints for CSWSH (forged cross-site Origin)
  for (const probePath of probePathQueue) {
    let probeUrl;
    try {
      probeUrl = new URL(probePath, baseHttpOrigin).href;
    } catch {
      continue;
    }

    const wsKey = crypto.randomBytes(16).toString('base64');
    const res = await safeFetch(probeUrl, {
      method: 'GET',
      headers: {
        'Upgrade': 'websocket',
        'Connection': 'Upgrade',
        'Sec-WebSocket-Key': wsKey,
        'Sec-WebSocket-Version': '13',
        'Origin': FORGED_ORIGIN
      },
      followRedirects: false,
      retries: 0
    });

    if (!res) continue;
    if (res.trafficId) trafficIds.push(res.trafficId);

    const upgradeHdr = getHeader(res.headers, 'upgrade').toLowerCase();
    const wsAcceptHdr = getHeader(res.headers, 'sec-websocket-accept');
    const acaoHdr = getHeader(res.headers, 'access-control-allow-origin');

    const acceptedUpgrade =
      res.status === 101 ||
      ((res.status >= 100 && res.status < 300) && (upgradeHdr.includes('websocket') || Boolean(wsAcceptHdr)));

    if (acceptedUpgrade) {
      const maskedProbe = maskWsUrlTokens(probeUrl);
      const quote = `HTTP ${res.status} Upgrade accepted for Origin: ${FORGED_ORIGIN} on ${maskedProbe}`;
      evidenceQuotes.push(quote);
      findings.push({
        type: 'cswsh',
        severity: 'HIGH',
        cwe: 'CWE-1385',
        url: maskedProbe,
        status: res.status,
        forgedOrigin: FORGED_ORIGIN,
        secWebSocketAccept: wsAcceptHdr || null,
        issue: `Cross-Site WebSocket Hijacking (CSWSH): ${maskedProbe} returned HTTP ${res.status}${upgradeHdr ? ` (Upgrade: ${upgradeHdr})` : ''} when probed with forged cross-site Origin "${FORGED_ORIGIN}".`
      });
    } else if (
      probePath.includes('socket.io') &&
      res.status === 200 &&
      (acaoHdr === '*' || acaoHdr === FORGED_ORIGIN) &&
      /"sid"\s*:/.test(String(res.text || ''))
    ) {
      const maskedProbe = maskWsUrlTokens(probeUrl);
      const quote = `Socket.IO handshake accepted cross-origin (${acaoHdr}) on ${maskedProbe}`;
      evidenceQuotes.push(quote);
      findings.push({
        type: 'cswsh-socketio',
        severity: 'HIGH',
        cwe: 'CWE-346',
        url: maskedProbe,
        status: res.status,
        forgedOrigin: FORGED_ORIGIN,
        issue: `Socket.IO endpoint ${maskedProbe} accepted a cross-origin handshake with Access-Control-Allow-Origin: ${acaoHdr} for forged Origin "${FORGED_ORIGIN}".`
      });
    }
  }

  if (!networkSuccess && findings.length === 0) {
    return {
      name: meta.title,
      checkId: meta.id,
      target,
      status: 'ERROR',
      severity: 'LOW',
      cwe: meta.cwe,
      remediation: meta.defaultFix,
      evidence: [],
      detail: `Target unreachable during WebSocket probe: ${lastError?.message || 'connection failed'}`,
      reason: lastError?.message || 'connection failed'
    };
  }

  if (findings.length === 0) {
    return {
      name: meta.title,
      checkId: meta.id,
      target,
      status: 'SAFE',
      severity: 'NONE',
      cwe: meta.cwe,
      remediation: meta.defaultFix,
      evidence: [],
      detail: `Probed ${probePathQueue.length} WebSocket path(s); no CSWSH upgrade acceptance, cleartext ws:// mixed content, or query-string token leakage detected.`
    };
  }

  const hasHigh = findings.some(f => f.severity === 'HIGH');
  return {
    name: meta.title,
    checkId: meta.id,
    target,
    url: target,
    status: 'VULNERABLE',
    severity: hasHigh ? 'HIGH' : 'MEDIUM',
    cwe: findings.some(f => f.type === 'cswsh') ? 'CWE-1385' : findings[0].cwe || meta.cwe,
    remediation: meta.defaultFix,
    fix: meta.defaultFix,
    findings,
    evidence: findings,
    evidenceQuotes,
    poeLevel: 3,
    ...(trafficIds.length ? { trafficId: trafficIds[0] } : {}),
    detail: findings.map(f => f.issue).join(' | ')
  };
}

export default run;
