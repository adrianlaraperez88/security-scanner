import crypto from 'node:crypto';
import { URL } from 'node:url';

export const tags = [
  'all',
  'api',
  'node',
  'nextjs',
  'python',
  'django',
  'spring',
  'laravel',
  'php'
];

export const meta = {
  id: 'race-condition',
  title: 'Race Condition, Concurrency & Token Isolation (TOCTOU)',
  category: 'Business Logic & Concurrency',
  plainExplanation:
    'Dispatches a strictly bounded parallel burst (max 5 synchronized requests) against safe idempotent or token-issuing endpoints to detect duplicate one-time CSRF/nonce tokens, colliding session cookies, missing idempotency controls on active probes, and server 500 concurrency crashes.',
  whyItMatters:
    'Time-of-Check to Time-of-Use (TOCTOU) race conditions allow attackers sending concurrent parallel requests to bypass one-time limits (e.g., coupon redemptions, balance transfers, MFA retries), receive collided session IDs, or trigger unhandled database deadlocks and 500 crashes.',
  defaultFix:
    'Use atomic database transactions with row-level locking or optimistic concurrency control (version/CAS checks), enforce Idempotency-Key deduplication on state-changing endpoints, generate per-request cryptographic nonces/CSRF tokens from a CSPRNG, and apply per-user concurrency locks/rate limits.',
  cwe: 'CWE-362',
  owasp: 'A04:2021-Insecure Design',
  cvssScore: 7.5,
  cveIds: [],
  references: [
    'https://cwe.mitre.org/data/definitions/362.html',
    'https://portswigger.net/web-security/race-conditions'
  ]
};

const HARD_MAX_BURST = 5;
const CANDIDATE_SAFE_TOKEN_PATHS = [
  '/api/csrf',
  '/api/csrf-token',
  '/api/token',
  '/api/auth/csrf',
  '/sanctum/csrf-cookie'
];

const TOKEN_FIELD_KEYS = new Set([
  'nonce',
  'csrftoken',
  'csrf_token',
  'xsrftoken',
  'xsrf_token',
  '_token',
  'token',
  'state',
  'challenge',
  'onetimetoken',
  'one_time_token',
  'requestid',
  'request_id'
]);

const SESSION_COOKIE_NAME_RE = /(?:sess(?:ion)?|sid|phpsessid|jsessionid|connect\.sid|laravel_session|aspsessionid|auth_token|token)/i;

const CONCURRENCY_ERROR_RE =
  /(deadlock\s+found|lock\s+wait\s+timeout|SQLITE_BUSY|database\s+is\s+locked|could\s+not\s+serialize\s+access|ConcurrentModificationException|OptimisticLock(?:ing)?(?:Failure)?Exception|serialization\s+failure|concurrent\s+update|race\s+condition)/i;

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

function maskSecretValue(val) {
  const s = String(val || '');
  const hash = crypto.createHash('sha256').update(s).digest('hex').slice(0, 8);
  const prefix = s.length > 4 ? s.slice(0, 4) : s.slice(0, 2);
  return `${prefix}***(len=${s.length},sha256:${hash})`;
}

function extractTokensFromResponse(res) {
  const found = [];
  if (!res) return found;

  // Check response headers
  for (const hdrName of ['x-csrf-token', 'x-xsrf-token', 'x-nonce', 'x-one-time-token']) {
    const val = getHeader(res.headers, hdrName).trim();
    if (val && val.length >= 6) {
      found.push({ source: `header:${hdrName}`, raw: val });
    }
  }

  const body = String(res.text || '');
  if (!body) return found;

  // Check JSON body if parseable
  const trimmed = body.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      const visit = (node, depth = 0) => {
        if (!node || typeof node !== 'object' || depth > 3) return;
        if (Array.isArray(node)) {
          for (const item of node.slice(0, 10)) visit(item, depth + 1);
          return;
        }
        for (const [k, v] of Object.entries(node)) {
          if (typeof v === 'string' && v.trim().length >= 6 && TOKEN_FIELD_KEYS.has(k.toLowerCase())) {
            found.push({ source: `json:${k}`, raw: v.trim() });
          } else if (v && typeof v === 'object') {
            visit(v, depth + 1);
          }
        }
      };
      visit(parsed);
    } catch {
      // Non-JSON body
    }
  }

  // Check HTML meta/hidden csrf inputs
  const metaMatch = body.match(/<meta\s+[^>]*name=["'](?:csrf-token|xsrf-token|_csrf|nonce)["'][^>]*content=["']([^"']{6,256})["']/i);
  if (metaMatch) {
    found.push({ source: 'html:meta-csrf', raw: metaMatch[1] });
  }
  const inputMatch = body.match(/<input\s+[^>]*name=["'](?:_token|csrf_token|_csrf|nonce)["'][^>]*value=["']([^"']{6,256})["']/i);
  if (inputMatch) {
    found.push({ source: 'html:input-csrf', raw: inputMatch[1] });
  }

  return found;
}

function extractSessionCookies(res) {
  const cookies = [];
  const rawSetCookie = getHeader(res?.headers, 'set-cookie');
  if (!rawSetCookie) return cookies;

  // Handle comma-joined or newline-joined Set-Cookie headers safely
  const parts = rawSetCookie.split(/,(?=\s*[A-Za-z0-9_.-]+=)/);
  for (const part of parts) {
    const kv = part.split(';')[0]?.trim();
    if (!kv) continue;
    const eqIdx = kv.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = kv.slice(0, eqIdx).trim();
    const val = kv.slice(eqIdx + 1).trim();
    if (val && val.length >= 6 && SESSION_COOKIE_NAME_RE.test(name)) {
      cookies.push({ name, raw: val });
    }
  }
  return cookies;
}

function analyzeBurstResponses(endpointUrl, method, responses, { isActiveProbe = false } = {}) {
  const findings = [];
  const evidenceQuotes = [];
  const valid = responses.filter(Boolean);
  if (valid.length < 2) return { findings, evidenceQuotes };

  // 1. Check for duplicate one-time CSRF / nonce tokens across parallel requests
  const tokensBySource = new Map();
  for (const r of valid) {
    const tokens = extractTokensFromResponse(r);
    const seenInResponse = new Set();
    for (const t of tokens) {
      if (seenInResponse.has(t.source)) continue;
      seenInResponse.add(t.source);
      if (!tokensBySource.has(t.source)) tokensBySource.set(t.source, []);
      tokensBySource.get(t.source).push(t.raw);
    }
  }

  for (const [source, values] of tokensBySource.entries()) {
    if (values.length >= 2) {
      const counts = new Map();
      for (const v of values) {
        counts.set(v, (counts.get(v) || 0) + 1);
      }
      for (const [dupVal, dupCount] of counts.entries()) {
        if (dupCount >= 2) {
          const masked = maskSecretValue(dupVal);
          const quote = `Duplicate ${source} token (${masked}) returned ${dupCount}/${valid.length} times on ${endpointUrl}`;
          evidenceQuotes.push(quote);
          findings.push({
            type: 'duplicate-nonce-token',
            severity: 'MEDIUM',
            cwe: 'CWE-362',
            url: endpointUrl,
            method,
            tokenSource: source,
            duplicateCount: dupCount,
            burstSize: valid.length,
            maskedToken: masked,
            issue: `Concurrent requests to ${endpointUrl} returned identical ${source} value (${masked}) ${dupCount}/${valid.length} times, indicating missing per-request token isolation or non-atomic nonce generation.`
          });
          break;
        }
      }
    }
  }

  // 2. Check for Set-Cookie session ID collisions across parallel unauthenticated calls
  const cookiesByName = new Map();
  for (const r of valid) {
    const cookies = extractSessionCookies(r);
    for (const c of cookies) {
      if (!cookiesByName.has(c.name)) cookiesByName.set(c.name, []);
      cookiesByName.get(c.name).push(c.raw);
    }
  }

  for (const [cookieName, values] of cookiesByName.entries()) {
    if (values.length >= 2) {
      const counts = new Map();
      for (const v of values) {
        counts.set(v, (counts.get(v) || 0) + 1);
      }
      for (const [dupVal, dupCount] of counts.entries()) {
        if (dupCount >= 2) {
          const masked = maskSecretValue(dupVal);
          const quote = `Colliding Set-Cookie ${cookieName}=${masked} across ${dupCount}/${valid.length} parallel unauthenticated calls`;
          evidenceQuotes.push(quote);
          findings.push({
            type: 'session-cookie-collision',
            severity: 'HIGH',
            cwe: 'CWE-362',
            url: endpointUrl,
            method,
            cookieName,
            duplicateCount: dupCount,
            burstSize: valid.length,
            maskedValue: masked,
            issue: `Parallel unauthenticated requests to ${endpointUrl} received colliding Set-Cookie session identifier "${cookieName}" (${masked}) ${dupCount}/${valid.length} times.`
          });
          break;
        }
      }
    }
  }

  // 3. Check for server 500+ concurrency crashes / deadlock stack traces
  const server500s = valid.filter(r => Number(r.status) >= 500);
  const concurrencyTrace = valid.find(r => CONCURRENCY_ERROR_RE.test(String(r.text || '')));
  if (concurrencyTrace) {
    const matched = String(concurrencyTrace.text || '').match(CONCURRENCY_ERROR_RE)?.[0] || 'concurrency error';
    const quote = `Concurrency error signal "${matched}" (HTTP ${concurrencyTrace.status}) on ${endpointUrl}`;
    evidenceQuotes.push(quote);
    findings.push({
      type: 'concurrency-exception-trace',
      severity: 'HIGH',
      cwe: 'CWE-362',
      url: endpointUrl,
      method,
      status: concurrencyTrace.status,
      matchedSignal: matched,
      issue: `Parallel burst triggered explicit concurrency/locking error ("${matched}", HTTP ${concurrencyTrace.status}) on ${endpointUrl}.`
    });
  } else if (server500s.length > 0 && valid.some(r => r.status >= 200 && r.status < 400)) {
    const quote = `Mixed 2xx/5xx under parallel burst (${server500s.length}/${valid.length} HTTP ${server500s[0].status}) on ${endpointUrl}`;
    evidenceQuotes.push(quote);
    findings.push({
      type: 'burst-5xx-inconsistency',
      severity: 'MEDIUM',
      cwe: 'CWE-362',
      url: endpointUrl,
      method,
      failedCount: server500s.length,
      burstSize: valid.length,
      issue: `Parallel burst of ${valid.length} requests against ${endpointUrl} produced ${server500s.length} HTTP 5xx server error(s) alongside successful responses, indicating a potential race condition or resource contention flaw.`
    });
  }

  // 4. Active mutation probe (only when options.allowActiveRaceProbes === true)
  if (isActiveProbe) {
    const successResponses = valid.filter(r => r.status >= 200 && r.status < 300);
    const has429Or409 = valid.some(r => r.status === 429 || r.status === 409);
    const hasIdempotencySignal = valid.some(r =>
      Boolean(getHeader(r.headers, 'idempotency-key') || getHeader(r.headers, 'x-idempotency-key'))
    );
    if (successResponses.length >= 2 && !has429Or409 && !hasIdempotencySignal) {
      const quote = `Active ${method} burst accepted ${successResponses.length}/${valid.length} parallel calls without 409/429 or Idempotency-Key enforcement on ${endpointUrl}`;
      evidenceQuotes.push(quote);
      findings.push({
        type: 'missing-idempotency-under-burst',
        severity: 'MEDIUM',
        cwe: 'CWE-362',
        url: endpointUrl,
        method,
        successCount: successResponses.length,
        burstSize: valid.length,
        issue: `${method} endpoint ${endpointUrl} accepted ${successResponses.length}/${valid.length} concurrent calls with no 409 Conflict, 429 rate limit, or Idempotency-Key enforcement.`
      });
    }
  }

  return { findings, evidenceQuotes };
}

export async function run(targetInput, fetchWithRetry, options = {}) {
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
    parsedTarget = new URL(target);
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

  const rawBurst = Number(options?.burstSize);
  const burstSize = Number.isFinite(rawBurst) && rawBurst >= 2
    ? Math.min(HARD_MAX_BURST, Math.floor(rawBurst))
    : HARD_MAX_BURST;

  const allowActiveRaceProbes = options?.allowActiveRaceProbes === true;
  const baseOrigin = `${parsedTarget.protocol}//${parsedTarget.host}`;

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

  // Build strictly safe probe targets: always target root, plus discovered reachable safe token endpoints (max 2)
  const probeTargets = [{ url: parsedTarget.href, method: 'GET', isActiveProbe: false }];

  const customSafe = Array.isArray(options?.raceEndpoints) ? options.raceEndpoints.slice(0, 2) : [];
  for (const ep of customSafe) {
    try {
      const resolved = new URL(String(ep), baseOrigin);
      if (resolved.host.toLowerCase() === parsedTarget.host.toLowerCase() && resolved.href !== parsedTarget.href) {
        probeTargets.push({ url: resolved.href, method: 'GET', isActiveProbe: false });
      }
    } catch {
      // Ignore invalid endpoint
    }
  }

  // Probe common token/CSRF endpoints once first (only add to burst if reachable & non-404 and distinct from generic 404)
  let discoveredCount = 0;
  for (const p of CANDIDATE_SAFE_TOKEN_PATHS) {
    if (discoveredCount >= 2 || probeTargets.length >= 4) break;
    let candidateUrl;
    try {
      candidateUrl = new URL(p, baseOrigin).href;
    } catch {
      continue;
    }
    if (probeTargets.some(t => t.url === candidateUrl)) continue;
    const probeRes = await safeFetch(candidateUrl, { method: 'GET' });
    if (!probeRes) continue;
    if (probeRes.status >= 200 && probeRes.status < 300) {
      const hasTokensOrCookies =
        extractTokensFromResponse(probeRes).length > 0 ||
        extractSessionCookies(probeRes).length > 0;
      if (hasTokensOrCookies) {
        probeTargets.push({ url: candidateUrl, method: 'GET', isActiveProbe: false });
        discoveredCount++;
      }
    }
  }

  // Only allow non-GET (never DELETE) when explicitly opted in via options.allowActiveRaceProbes === true
  if (allowActiveRaceProbes && Array.isArray(options?.activeProbeEndpoints)) {
    for (const item of options.activeProbeEndpoints.slice(0, 2)) {
      const rawUrl = typeof item === 'string' ? item : item?.url;
      const requestedMethod = String(typeof item === 'object' ? (item?.method || 'POST') : 'POST').toUpperCase();
      if (requestedMethod === 'DELETE') continue; // Never send destructive DELETE mutations
      const safeMethod = requestedMethod === 'POST' || requestedMethod === 'PUT' || requestedMethod === 'PATCH'
        ? requestedMethod
        : 'GET';
      try {
        const resolved = new URL(String(rawUrl), baseOrigin);
        if (resolved.host.toLowerCase() === parsedTarget.host.toLowerCase()) {
          probeTargets.push({
            url: resolved.href,
            method: safeMethod,
            body: typeof item === 'object' && item?.body !== undefined ? item.body : '{}',
            headers: typeof item === 'object' && item?.headers ? item.headers : { 'Content-Type': 'application/json' },
            isActiveProbe: safeMethod !== 'GET'
          });
        }
      } catch {
        // Ignore invalid endpoint
      }
    }
  }

  const allFindings = [];
  const allQuotes = [];
  const trafficIds = [];

  for (const pt of probeTargets) {
    const burstPromises = Array.from({ length: burstSize }, () =>
      safeFetch(pt.url, {
        method: pt.method,
        ...(pt.headers ? { headers: pt.headers } : {}),
        ...(pt.body !== undefined ? { body: pt.body } : {})
      })
    );
    const responses = await Promise.all(burstPromises);
    for (const r of responses) {
      if (r?.trafficId) trafficIds.push(r.trafficId);
    }

    const { findings, evidenceQuotes } = analyzeBurstResponses(pt.url, pt.method, responses, {
      isActiveProbe: pt.isActiveProbe
    });
    allFindings.push(...findings);
    allQuotes.push(...evidenceQuotes);
  }

  if (!networkSuccess && allFindings.length === 0) {
    return {
      name: meta.title,
      checkId: meta.id,
      target,
      status: 'ERROR',
      severity: 'LOW',
      cwe: meta.cwe,
      remediation: meta.defaultFix,
      evidence: [],
      detail: `Target unreachable during concurrency probe: ${lastError?.message || 'connection failed'}`,
      reason: lastError?.message || 'connection failed'
    };
  }

  if (allFindings.length === 0) {
    return {
      name: meta.title,
      checkId: meta.id,
      target,
      status: 'SAFE',
      severity: 'NONE',
      cwe: meta.cwe,
      remediation: meta.defaultFix,
      evidence: [],
      detail: `Executed synchronized ${burstSize}-request burst across ${probeTargets.length} endpoint(s); responses were consistent and isolated with no concurrency errors or token/session collisions.`
    };
  }

  const hasHigh = allFindings.some(f => f.severity === 'HIGH');
  return {
    name: meta.title,
    checkId: meta.id,
    target,
    url: target,
    status: hasHigh ? 'VULNERABLE' : 'SUSPICIOUS',
    severity: hasHigh ? 'HIGH' : 'MEDIUM',
    cwe: meta.cwe,
    remediation: meta.defaultFix,
    fix: meta.defaultFix,
    findings: allFindings,
    evidence: allFindings,
    evidenceQuotes: allQuotes,
    poeLevel: 3,
    ...(trafficIds.length ? { trafficId: trafficIds[0] } : {}),
    detail: allFindings.map(f => f.issue).join(' | ')
  };
}

export default run;
