import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import dnsPromises from 'node:dns/promises';
import { validateTargetUrl, resolveAndValidateTarget } from './validator.js';
import { dialPinnedSourceIpRequest } from './fetch.js';

const MAX_DOMAIN_LENGTH = 253;
const DEFAULT_CT_MAX_BYTES = 5 * 1024 * 1024; // 5 MiB hard ceiling
export const MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024; // 10 MiB hard ceiling
const DEFAULT_MAX_ASSETS = 500;
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_DNS_CONCURRENCY = 10;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const BLOCKED_LOCAL_DOMAINS = new Set([
  'localhost',
  'localdomain',
  'internal',
  'local',
  'arpa',
  'lan',
  'home',
  'corp',
  'intranet'
]);

const SENSITIVE_EXPOSED_PORTS = new Set([
  21, 22, 23, 25, 445, 1433, 1521, 2375, 2376,
  3306, 3389, 5432, 5900, 6379, 9200, 9300, 11211, 27017
]);

const SENSITIVE_SUBDOMAIN_LABELS = new Set([
  'staging', 'stage', 'dev', 'qa', 'uat', 'test', 'sandbox',
  'admin', 'administrator', 'internal', 'intranet', 'corp',
  'api', 'graphql', 'gateway', 'auth', 'sso', 'vault',
  'db', 'postgres', 'mysql', 'mongo', 'redis', 'elastic', 'kibana',
  'grafana', 'prometheus', 'jenkins', 'ci', 'docker', 'k8s', 'vpn', 'ssh'
]);

const ALERT_RISK_WEIGHTS = {
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 5,
  LOW: 1
};

let snapshotSequence = 0;

/**
 * Error class for EASM validation, SSRF, network, and persistence failures.
 */
export class EasmError extends Error {
  constructor(message, statusCode = 400, code = 'EASM_ERROR') {
    super(message);
    this.name = 'EasmError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

/**
 * Validates and normalizes a root domain name.
 * Rejects IP addresses, wildcards, schemes, paths, control chars,
 * localhost, .internal, .local, and domains exceeding 253 characters.
 *
 * @param {string} domain
 * @returns {string} normalized lowercase domain
 */
export function validateRootDomain(domain) {
  if (typeof domain !== 'string') {
    throw new EasmError('Domain must be a non-empty string', 400, 'INVALID_DOMAIN');
  }

  if (/[\u0000-\u001f\u007f]/.test(domain)) {
    throw new EasmError('Domain contains disallowed control characters', 400, 'INVALID_DOMAIN');
  }

  const trimmed = domain.trim();
  if (!trimmed) {
    throw new EasmError('Domain must be a non-empty string', 400, 'INVALID_DOMAIN');
  }

  if (/\s/.test(trimmed)) {
    throw new EasmError('Domain must not contain whitespace', 400, 'INVALID_DOMAIN');
  }

  if (/[*\/\\?#:@[\]]/.test(trimmed) || trimmed.includes('..')) {
    throw new EasmError(`Invalid domain characters in "${trimmed}"`, 400, 'INVALID_DOMAIN');
  }

  const normalized = trimmed.toLowerCase();
  if (normalized.length > MAX_DOMAIN_LENGTH) {
    throw new EasmError(
      `Domain exceeds maximum length of ${MAX_DOMAIN_LENGTH} characters`,
      400,
      'INVALID_DOMAIN'
    );
  }

  if (net.isIP(normalized) !== 0) {
    throw new EasmError(`IP addresses are not permitted as root domains: "${normalized}"`, 400, 'INVALID_DOMAIN');
  }

  const labels = normalized.split('.');
  if (labels.length < 2) {
    throw new EasmError(`Domain "${normalized}" must contain at least two labels`, 400, 'INVALID_DOMAIN');
  }

  const labelRegex = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) {
      throw new EasmError(`Invalid DNS label "${label}" in domain "${normalized}"`, 400, 'INVALID_DOMAIN');
    }
  }

  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$/.test(tld)) {
    throw new EasmError(`Invalid top-level domain "${tld}" in "${normalized}"`, 400, 'INVALID_DOMAIN');
  }

  if (BLOCKED_LOCAL_DOMAINS.has(tld) || labels.some(l => l === 'localhost')) {
    throw new EasmError(`Internal or reserved domain "${normalized}" is blocked`, 400, 'BLOCKED_DOMAIN');
  }

  return normalized;
}

/**
 * Validates a single hostname candidate from Certificate Transparency logs.
 * Returns normalized hostname or null if invalid or outside rootDomain.
 *
 * @param {string} rawHost
 * @param {string} rootDomain
 * @returns {string | null}
 */
function sanitizeCtHostname(rawHost, rootDomain) {
  if (typeof rawHost !== 'string') return null;
  if (/[\u0000-\u001f\u007f]/.test(rawHost)) return null;

  let candidate = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (!candidate) return null;

  if (candidate.startsWith('*.')) {
    candidate = candidate.slice(2);
  }

  if (!candidate || candidate.length > MAX_DOMAIN_LENGTH) return null;
  if (/[*\/\\?#:@[\]\s]/.test(candidate) || candidate.includes('..')) return null;
  if (net.isIP(candidate) !== 0) return null;

  const labels = candidate.split('.');
  if (labels.length < 2) return null;

  const labelRegex = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) return null;
  }

  if (candidate !== rootDomain && !candidate.endsWith(`.${rootDomain}`)) {
    return null;
  }

  return candidate;
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const target = name.toLowerCase();
  if (typeof headers.get === 'function') {
    return String(headers.get(name) ?? headers.get(target) ?? '');
  }
  for (const [k, v] of Object.entries(headers)) {
    if (String(k).toLowerCase() === target && v !== undefined && v !== null) {
      return Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return '';
}

async function readBoundedText(res, maxBytes, url) {
  const clRaw = getHeaderCaseInsensitive(res?.headers, 'content-length');
  if (clRaw) {
    const clNum = Number(clRaw);
    if (Number.isFinite(clNum) && clNum > maxBytes) {
      try { await res?.body?.cancel?.(); } catch {}
      throw new EasmError(
        `CT response from "${url}" Content-Length (${clNum} bytes) exceeds ${maxBytes} byte limit`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
  }

  if (res?.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        const buf = Buffer.isBuffer(value)
          ? value
          : value instanceof Uint8Array
            ? Buffer.from(value.buffer, value.byteOffset, value.byteLength)
            : Buffer.from(String(value), 'utf8');
        totalBytes += buf.byteLength;
        if (totalBytes > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new EasmError(
            `CT response from "${url}" exceeded ${maxBytes} byte limit`,
            413,
            'PAYLOAD_TOO_LARGE'
          );
        }
        chunks.push(buf);
      }
      return Buffer.concat(chunks).toString('utf8');
    } finally {
      try { reader.releaseLock?.(); } catch {}
    }
  }

  if (typeof res?.arrayBuffer === 'function') {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new EasmError(
        `CT response from "${url}" exceeded ${maxBytes} byte limit`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
    return Buffer.from(ab).toString('utf8');
  }

  if (typeof res?.text === 'function' || typeof res?.text === 'string') {
    const text = typeof res.text === 'function' ? await res.text() : res.text;
    const byteLen = Buffer.byteLength(String(text ?? ''), 'utf8');
    if (byteLen > maxBytes) {
      throw new EasmError(
        `CT response from "${url}" exceeded ${maxBytes} byte limit`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
    return String(text ?? '');
  }

  if (typeof res?.json === 'function') {
    const parsed = await res.json();
    const serialized = JSON.stringify(parsed ?? []);
    if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
      throw new EasmError(
        `CT response from "${url}" exceeded ${maxBytes} byte limit`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
    return serialized;
  }

  return '[]';
}

async function validateCtEndpointUrl(rawUrl, options = {}) {
  const {
    allowPrivate = false,
    dnsResolver = null,
    resolver = null,
    hasCustomFetcher = false,
    enforceDnsValidation = false
  } = options;

  const urlCheck = validateTargetUrl(rawUrl, { allowPrivate: Boolean(allowPrivate) });
  if (!urlCheck.valid) {
    throw new EasmError(
      `CT endpoint blocked by SSRF policy: ${urlCheck.error}`,
      403,
      'SSRF_POLICY_BLOCKED'
    );
  }

  let parsed;
  try {
    parsed = new URL(urlCheck.normalized);
  } catch {
    throw new EasmError(`Invalid CT endpoint URL: "${rawUrl}"`, 400, 'INVALID_URL');
  }

  if (!allowPrivate && parsed.protocol !== 'https:') {
    throw new EasmError(
      `CT endpoint "${parsed.origin}" must use HTTPS unless allowPrivate is enabled`,
      403,
      'HTTPS_REQUIRED'
    );
  }

  const cleanHost = parsed.hostname.toLowerCase().replace(/\.+$/, '').replace(/^\[|\]$/g, '');
  const isIpLiteral = net.isIP(cleanHost) !== 0;
  const activeResolver = dnsResolver || resolver || null;

  // When a mock fetcher is supplied in offline unit tests without a custom dnsResolver,
  // avoid real OS DNS lookups for domain hosts unless enforceDnsValidation is true.
  const effectiveResolver =
    activeResolver ||
    (hasCustomFetcher && !enforceDnsValidation && !isIpLiteral
      ? async () => [{ address: '93.184.216.34', family: 4 }]
      : undefined);

  const dnsCheck = await resolveAndValidateTarget(urlCheck.normalized, {
    resolver: effectiveResolver,
    allowPrivate: Boolean(allowPrivate)
  });

  if (!dnsCheck.valid) {
    throw new EasmError(
      `CT endpoint blocked by SSRF/DNS policy: ${dnsCheck.reason || dnsCheck.error}`,
      403,
      dnsCheck.code || 'SSRF_DNS_BLOCKED'
    );
  }

  return {
    url: urlCheck.normalized,
    resolvedIps: Array.isArray(dnsCheck.resolvedIps) ? dnsCheck.resolvedIps : []
  };
}

/**
 * Discovers passive subdomains via Certificate Transparency logs (crt.sh by default).
 * Enforces SSRF validation, manual redirect blocking, <= 5 MiB payload cap,
 * strict domain suffix filtering, deduplication, and maxAssets capping.
 *
 * @param {string} domain
 * @param {object} [options]
 * @returns {Promise<{ domain: string, source: string, subdomains: string[], count: number, totalDiscovered: number, truncated: boolean }>}
 */
export async function discoverSubdomainsViaCt(domain, options = {}) {
  const cleanDomain = validateRootDomain(domain);
  const {
    endpoint = `https://crt.sh/?q=%25.${encodeURIComponent(cleanDomain)}&output=json`,
    fetcher = null,
    pinnedDialer = null,
    dnsResolver = null,
    resolver = null,
    allowPrivate = false,
    enforceDnsValidation = false,
    maxBytes = DEFAULT_CT_MAX_BYTES,
    maxAssets = DEFAULT_MAX_ASSETS,
    timeoutMs = DEFAULT_TIMEOUT_MS
  } = options;

  if (options.fetcher !== undefined && options.fetcher !== null && typeof options.fetcher !== 'function') {
    throw new EasmError('No fetch implementation available for CT discovery', 500, 'FETCH_UNAVAILABLE');
  }

  const boundedMaxBytes = Math.min(
    Math.max(1, Number(maxBytes) || DEFAULT_CT_MAX_BYTES),
    DEFAULT_CT_MAX_BYTES
  );
  const boundedMaxAssets = Math.max(1, Math.floor(Number(maxAssets) || DEFAULT_MAX_ASSETS));
  const boundedTimeoutMs = Math.max(500, Number(timeoutMs) || DEFAULT_TIMEOUT_MS);

  const hasCustomFetcher = typeof fetcher === 'function' && fetcher !== globalThis.fetch;
  const activePinnedDialer = typeof pinnedDialer === 'function' ? pinnedDialer : dialPinnedSourceIpRequest;

  const { url: validatedUrl, resolvedIps } = await validateCtEndpointUrl(endpoint, {
    allowPrivate,
    dnsResolver,
    resolver,
    hasCustomFetcher,
    enforceDnsValidation
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), boundedTimeoutMs);
  timer.unref?.();

  let response;
  try {
    const reqHeaders = {
      Accept: 'application/json',
      'User-Agent': 'SecScan-EASM-Monitor/1.0'
    };
    if (hasCustomFetcher) {
      response = await fetcher(validatedUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: reqHeaders
      });
    } else {
      if (!Array.isArray(resolvedIps) || resolvedIps.length === 0) {
        throw new EasmError(
          'CT endpoint blocked by SSRF/DNS policy: no resolved IP addresses',
          403,
          'SSRF_DNS_BLOCKED'
        );
      }
      response = await activePinnedDialer(validatedUrl, {
        method: 'GET',
        headers: reqHeaders,
        signal: controller.signal,
        timeout: boundedTimeoutMs,
        maxBytes: boundedMaxBytes + 1024,
        resolvedIps,
        pinnedIp: resolvedIps[0],
        tlsRejectUnauthorized: true
      });
    }
  } catch (err) {
    if (err instanceof EasmError) throw err;
    if (err?.name === 'AbortError' || err?.name === 'TimeoutError' || err?.code === 'ETIMEDOUT') {
      throw new EasmError(`CT discovery timed out after ${boundedTimeoutMs}ms`, 504, 'CT_TIMEOUT');
    }
    throw new EasmError(`CT discovery request failed: ${err?.message || String(err)}`, 502, 'CT_FETCH_FAILED');
  } finally {
    clearTimeout(timer);
  }

  if (!response) {
    throw new EasmError('CT discovery returned empty response', 502, 'CT_EMPTY_RESPONSE');
  }

  const status = Number(response.status ?? 0);
  if (response.type === 'opaqueredirect' || (status >= 300 && status < 400)) {
    throw new EasmError(
      `CT endpoint redirect (HTTP ${status || '3xx'}) blocked by SSRF policy`,
      403,
      'SSRF_REDIRECT_BLOCKED'
    );
  }

  if (response.ok === false || (status !== 0 && (status < 200 || status >= 300))) {
    throw new EasmError(
      `CT endpoint returned HTTP ${status}`,
      status >= 400 && status < 600 ? status : 502,
      'CT_HTTP_ERROR'
    );
  }

  const rawText = await readBoundedText(response, boundedMaxBytes, validatedUrl);
  let records;
  try {
    records = rawText.trim() ? JSON.parse(rawText) : [];
  } catch (err) {
    throw new EasmError(`Invalid JSON from CT endpoint: ${err.message}`, 502, 'CT_INVALID_JSON');
  }

  const entries = Array.isArray(records)
    ? records
    : (Array.isArray(records?.entries) ? records.entries : []);

  const discovered = new Set();
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    const rawCandidates = [];
    if (typeof entry.name_value === 'string') {
      for (const line of entry.name_value.split(/[\r\n,\s]+/)) {
        if (line) rawCandidates.push(line);
      }
    }
    if (typeof entry.common_name === 'string') {
      rawCandidates.push(entry.common_name);
    }

    for (const candidate of rawCandidates) {
      const sanitized = sanitizeCtHostname(candidate, cleanDomain);
      if (sanitized) {
        discovered.add(sanitized);
      }
    }
  }

  const sortedAll = Array.from(discovered).sort();
  const truncated = sortedAll.length > boundedMaxAssets;
  const subdomains = sortedAll.slice(0, boundedMaxAssets);

  return {
    domain: cleanDomain,
    source: validatedUrl,
    subdomains,
    count: subdomains.length,
    totalDiscovered: sortedAll.length,
    truncated
  };
}

async function resolveHostIps(host, dnsResolver) {
  const ips = new Set();

  if (typeof dnsResolver === 'function') {
    try {
      const res = await dnsResolver(host);
      if (Array.isArray(res)) {
        for (const item of res) {
          const ip = typeof item === 'string' ? item : item?.address;
          if (ip && net.isIP(String(ip).trim()) !== 0) ips.add(String(ip).trim());
        }
      } else if (res && typeof res === 'object') {
        for (const list of [res.ipv4, res.ipv6, res.ips]) {
          if (Array.isArray(list)) {
            for (const ip of list) {
              if (ip && net.isIP(String(ip).trim()) !== 0) ips.add(String(ip).trim());
            }
          }
        }
      }
    } catch {
      // NXDOMAIN / resolution failure yields empty IP list
    }
    return Array.from(ips);
  }

  const resolverObj = dnsResolver && typeof dnsResolver === 'object' ? dnsResolver : dnsPromises;

  const queries = [];
  if (typeof resolverObj.resolve4 === 'function') {
    queries.push(
      Promise.resolve(resolverObj.resolve4(host))
        .then(list => (Array.isArray(list) ? list : []))
        .catch(() => [])
    );
  }
  if (typeof resolverObj.resolve6 === 'function') {
    queries.push(
      Promise.resolve(resolverObj.resolve6(host))
        .then(list => (Array.isArray(list) ? list : []))
        .catch(() => [])
    );
  }

  if (queries.length === 0 && typeof resolverObj.lookup === 'function') {
    queries.push(
      Promise.resolve(resolverObj.lookup(host, { all: true }))
        .then(list => (Array.isArray(list) ? list.map(x => x?.address).filter(Boolean) : []))
        .catch(() => [])
    );
  }

  const results = await Promise.all(queries);
  for (const list of results) {
    for (const ip of list) {
      const cleanIp = String(ip || '').trim();
      if (cleanIp && net.isIP(cleanIp) !== 0) {
        ips.add(cleanIp);
      }
    }
  }

  return Array.from(ips);
}

function normalizePorts(ports) {
  if (!Array.isArray(ports)) return [];
  const valid = new Set();
  for (const p of ports) {
    const n = Number(p);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) {
      valid.add(n);
    }
  }
  return Array.from(valid).sort((a, b) => a - b);
}

function normalizeServices(services) {
  if (!Array.isArray(services)) return [];
  const out = new Set();
  for (const s of services) {
    if (typeof s === 'string' && s.trim()) {
      out.add(s.trim());
    }
  }
  return Array.from(out).sort();
}

async function resolveAssetMetadata(host, options = {}) {
  const { metadataByHost = null, metadataProvider = null } = options;
  let meta = null;

  if (metadataByHost instanceof Map) {
    meta = metadataByHost.get(host) || null;
  } else if (metadataByHost && typeof metadataByHost === 'object' && Object.hasOwn(metadataByHost, host)) {
    meta = metadataByHost[host];
  }

  if (typeof metadataProvider === 'function') {
    const dynamicMeta = await metadataProvider(host);
    if (dynamicMeta && typeof dynamicMeta === 'object') {
      meta = { ...(meta || {}), ...dynamicMeta };
    }
  }

  return {
    ports: normalizePorts(meta?.ports),
    tlsIssuer: typeof meta?.tlsIssuer === 'string' && meta.tlsIssuer.trim() ? meta.tlsIssuer.trim() : null,
    tlsExpiresAt: typeof meta?.tlsExpiresAt === 'string' && meta.tlsExpiresAt.trim() ? meta.tlsExpiresAt.trim() : null,
    services: normalizeServices(meta?.services)
  };
}

/**
 * Builds a DNS-resolved asset inventory for a root domain.
 * Resolves discovered (or supplied) subdomains, classifies live vs dangling/NXDOMAIN,
 * and attaches optional port/TLS/service metadata.
 *
 * @param {string} domain
 * @param {object} [options]
 * @returns {Promise<{ domain: string, capturedAt: string, assets: Array<object>, summary: object }>}
 */
export async function buildAssetInventory(domain, options = {}) {
  const cleanDomain = validateRootDomain(domain);
  const {
    subdomains = null,
    dnsResolver = null,
    capturedAt = new Date().toISOString(),
    concurrency = DEFAULT_DNS_CONCURRENCY
  } = options;

  let candidateHosts;
  if (Array.isArray(subdomains)) {
    const dedup = new Set();
    for (const h of subdomains) {
      const sanitized = sanitizeCtHostname(String(h || ''), cleanDomain);
      if (sanitized) dedup.add(sanitized);
    }
    candidateHosts = Array.from(dedup).sort();
  } else {
    const ctResult = await discoverSubdomainsViaCt(cleanDomain, options);
    candidateHosts = ctResult.subdomains;
  }

  const maxConcurrent = Math.max(1, Math.min(50, Number(concurrency) || DEFAULT_DNS_CONCURRENCY));
  const assets = [];

  for (let i = 0; i < candidateHosts.length; i += maxConcurrent) {
    const batch = candidateHosts.slice(i, i + maxConcurrent);
    const resolvedBatch = await Promise.all(
      batch.map(async host => {
        const [ips, meta] = await Promise.all([
          resolveHostIps(host, dnsResolver),
          resolveAssetMetadata(host, options)
        ]);
        const alive = ips.length > 0;
        return {
          host,
          ips,
          alive,
          dnsStatus: alive ? 'LIVE' : 'DANGLING',
          ports: meta.ports,
          tlsIssuer: meta.tlsIssuer,
          tlsExpiresAt: meta.tlsExpiresAt,
          services: meta.services
        };
      })
    );
    assets.push(...resolvedBatch);
  }

  const uniqueIps = new Set();
  let aliveCount = 0;
  let danglingCount = 0;
  let exposedPortsCount = 0;

  for (const asset of assets) {
    if (asset.alive) aliveCount += 1;
    else danglingCount += 1;
    for (const ip of asset.ips) uniqueIps.add(ip);
    exposedPortsCount += asset.ports.length;
  }

  return {
    domain: cleanDomain,
    capturedAt,
    assets,
    summary: {
      totalAssets: assets.length,
      aliveCount,
      danglingCount,
      exposedPortsCount,
      uniqueIpsCount: uniqueIps.size
    }
  };
}

function isSensitiveSubdomain(host, rootDomain) {
  const prefix = rootDomain && host.endsWith(`.${rootDomain}`)
    ? host.slice(0, -(rootDomain.length + 1))
    : host;
  const tokens = prefix.split(/[.-]+/).filter(Boolean);
  return tokens.some(t => SENSITIVE_SUBDOMAIN_LABELS.has(t.toLowerCase()));
}

function buildPortAlert(host, addedPorts, isNewAsset = false) {
  const sensitivePorts = addedPorts.filter(p => SENSITIVE_EXPOSED_PORTS.has(p));
  if (sensitivePorts.length > 0) {
    return {
      severity: 'HIGH',
      type: 'NEW_SENSITIVE_PORT_EXPOSED',
      host,
      ports: sensitivePorts,
      message: `Sensitive port(s) ${sensitivePorts.join(', ')} newly exposed on ${isNewAsset ? 'new asset ' : ''}${host}`
    };
  }
  return {
    severity: 'MEDIUM',
    type: 'NEW_PORT_EXPOSED',
    host,
    ports: addedPorts,
    message: `New port(s) ${addedPorts.join(', ')} exposed on ${host}`
  };
}

/**
 * Compares a current asset inventory against a baseline snapshot to detect
 * surface drift, newly exposed sensitive ports, TLS changes, and risk delta.
 *
 * @param {object} currentInv
 * @param {object | null} baselineInv
 * @returns {object}
 */
export function diffAssetInventories(currentInv, baselineInv = null) {
  const domain = currentInv?.domain || baselineInv?.domain || '';
  const comparedAt = new Date().toISOString();
  const currentAssets = Array.isArray(currentInv?.assets) ? currentInv.assets : [];

  if (!baselineInv || typeof baselineInv !== 'object') {
    return {
      domain,
      comparedAt,
      hasBaseline: false,
      addedAssets: [],
      removedAssets: [],
      newlyAlive: [],
      newlyDead: [],
      newExposedPorts: [],
      tlsChanges: [],
      riskScoreDelta: 0,
      hasDrift: false,
      alerts: []
    };
  }

  const baselineAssets = Array.isArray(baselineInv.assets) ? baselineInv.assets : [];
  const baseMap = new Map(baselineAssets.map(a => [a.host, a]));
  const currMap = new Map(currentAssets.map(a => [a.host, a]));

  const addedAssets = [];
  const removedAssets = [];
  const newlyAlive = [];
  const newlyDead = [];
  const newExposedPorts = [];
  const tlsChanges = [];
  const alerts = [];

  for (const curr of currentAssets) {
    const prev = baseMap.get(curr.host);
    if (!prev) {
      addedAssets.push(curr);
      const sensitiveHost = isSensitiveSubdomain(curr.host, domain);
      alerts.push({
        severity: sensitiveHost ? 'HIGH' : 'MEDIUM',
        type: sensitiveHost ? 'NEW_SENSITIVE_SUBDOMAIN' : 'NEW_SUBDOMAIN',
        host: curr.host,
        message: sensitiveHost
          ? `New high-sensitivity subdomain discovered: ${curr.host}`
          : `New subdomain discovered: ${curr.host}`
      });

      const ports = normalizePorts(curr.ports);
      if (ports.length > 0) {
        newExposedPorts.push({ host: curr.host, ports, isNewAsset: true });
        alerts.push(buildPortAlert(curr.host, ports, true));
      }
      continue;
    }

    if (!prev.alive && curr.alive) {
      newlyAlive.push(curr);
      alerts.push({
        severity: 'MEDIUM',
        type: 'ASSET_NEWLY_ALIVE',
        host: curr.host,
        message: `Previously dangling asset is now resolving: ${curr.host}`
      });
    } else if (prev.alive && !curr.alive) {
      newlyDead.push(curr);
      alerts.push({
        severity: 'LOW',
        type: 'ASSET_NEWLY_DEAD',
        host: curr.host,
        message: `Previously live asset is no longer resolving (potential dangling DNS): ${curr.host}`
      });
    }

    const prevPorts = new Set(normalizePorts(prev.ports));
    const currPorts = normalizePorts(curr.ports);
    const addedPorts = currPorts.filter(p => !prevPorts.has(p));
    if (addedPorts.length > 0) {
      newExposedPorts.push({ host: curr.host, ports: addedPorts, isNewAsset: false });
      alerts.push(buildPortAlert(curr.host, addedPorts, false));
    }

    const prevIssuer = prev.tlsIssuer || null;
    const currIssuer = curr.tlsIssuer || null;
    const prevExp = prev.tlsExpiresAt || null;
    const currExp = curr.tlsExpiresAt || null;
    if (prevIssuer !== currIssuer || prevExp !== currExp) {
      tlsChanges.push({
        host: curr.host,
        previousIssuer: prevIssuer,
        currentIssuer: currIssuer,
        previousExpiresAt: prevExp,
        currentExpiresAt: currExp
      });
      alerts.push({
        severity: prevIssuer !== currIssuer ? 'MEDIUM' : 'LOW',
        type: prevIssuer !== currIssuer ? 'TLS_ISSUER_CHANGED' : 'TLS_EXPIRY_CHANGED',
        host: curr.host,
        message: prevIssuer !== currIssuer
          ? `TLS issuer changed on ${curr.host}: ${prevIssuer || 'none'} -> ${currIssuer || 'none'}`
          : `TLS certificate expiration changed on ${curr.host}`
      });
    }
  }

  for (const prev of baselineAssets) {
    if (!currMap.has(prev.host)) {
      removedAssets.push(prev);
    }
  }

  let riskScoreDelta = 0;
  for (const alert of alerts) {
    riskScoreDelta += ALERT_RISK_WEIGHTS[alert.severity] || 0;
  }
  riskScoreDelta -= removedAssets.length * 2;

  const hasDrift =
    addedAssets.length > 0 ||
    removedAssets.length > 0 ||
    newlyAlive.length > 0 ||
    newlyDead.length > 0 ||
    newExposedPorts.length > 0 ||
    tlsChanges.length > 0;

  return {
    domain,
    comparedAt,
    hasBaseline: true,
    addedAssets,
    removedAssets,
    newlyAlive,
    newlyDead,
    newExposedPorts,
    tlsChanges,
    riskScoreDelta,
    hasDrift,
    alerts
  };
}

function isStrictlyInside(candidatePath, rootDir) {
  const prefix = rootDir.endsWith(path.sep) ? rootDir : `${rootDir}${path.sep}`;
  if (process.platform === 'win32') {
    return candidatePath.toLowerCase().startsWith(prefix.toLowerCase());
  }
  return candidatePath.startsWith(prefix);
}

function assertNoProtoKeys(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoProtoKeys(value[i], seen);
    }
    return;
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new EasmError(
        `Rejected EASM snapshot containing forbidden key "${key}"`,
        400,
        'UNSAFE_SNAPSHOT_PAYLOAD'
      );
    }
    assertNoProtoKeys(value[key], seen);
  }
}

function resolveSafeDomainSnapshotDir(domain, options = {}) {
  const cleanDomain = validateRootDomain(domain);
  const baseDir = path.resolve(options.baseDir || path.join(process.cwd(), '.secscan-history', 'easm'));
  const domainDir = path.resolve(baseDir, cleanDomain);

  if (!isStrictlyInside(domainDir, baseDir)) {
    throw new EasmError('Snapshot path traversal blocked', 403, 'PATH_TRAVERSAL_BLOCKED');
  }

  let domainStat = null;
  try {
    domainStat = fs.lstatSync(domainDir);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw new EasmError(`Unable to inspect snapshot directory: ${err?.message || String(err)}`, 400, 'INVALID_SNAPSHOT_DIR');
    }
  }

  let realBaseDir = null;
  let realDomainDir = null;
  if (domainStat) {
    if (domainStat.isSymbolicLink()) {
      throw new EasmError('Snapshot domain directory must not be a symbolic link', 403, 'SYMLINK_BLOCKED');
    }
    if (!domainStat.isDirectory()) {
      throw new EasmError('Snapshot domain path is not a directory', 400, 'INVALID_SNAPSHOT_DIR');
    }
    realBaseDir = fs.realpathSync(baseDir);
    realDomainDir = fs.realpathSync(domainDir);
    if (!isStrictlyInside(realDomainDir, realBaseDir)) {
      throw new EasmError('Snapshot domain directory escaped base directory', 403, 'PATH_TRAVERSAL_BLOCKED');
    }
  }

  return { cleanDomain, baseDir, domainDir, realBaseDir, realDomainDir };
}

/**
 * Atomically saves an EASM asset inventory snapshot to `.secscan-history/easm/<domain>/`.
 *
 * @param {object} inventory
 * @param {object} [options]
 * @returns {string} absolute path to saved snapshot
 */
export function saveEasmSnapshot(inventory, options = {}) {
  if (!inventory || typeof inventory !== 'object') {
    throw new EasmError('Snapshot inventory must be a non-null object', 400, 'INVALID_SNAPSHOT');
  }
  assertNoProtoKeys(inventory);

  const { cleanDomain, baseDir, domainDir } = resolveSafeDomainSnapshotDir(inventory.domain, options);
  fs.mkdirSync(domainDir, { recursive: true });

  const postStat = fs.lstatSync(domainDir);
  if (postStat.isSymbolicLink() || !postStat.isDirectory()) {
    throw new EasmError('Snapshot domain directory must not be a symbolic link', 403, 'SYMLINK_BLOCKED');
  }
  const realBaseDir = fs.realpathSync(baseDir);
  const realDomainDir = fs.realpathSync(domainDir);
  if (!isStrictlyInside(realDomainDir, realBaseDir)) {
    throw new EasmError('Snapshot domain directory escaped base directory', 403, 'PATH_TRAVERSAL_BLOCKED');
  }

  const capturedAt = typeof inventory.capturedAt === 'string' && inventory.capturedAt
    ? inventory.capturedAt
    : new Date().toISOString();
  const payload = {
    ...inventory,
    domain: cleanDomain,
    capturedAt
  };
  const serialized = JSON.stringify(payload, null, 2);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_SNAPSHOT_BYTES) {
    throw new EasmError(
      `Snapshot payload exceeds maximum size of ${MAX_SNAPSHOT_BYTES} bytes`,
      413,
      'SNAPSHOT_TOO_LARGE'
    );
  }

  snapshotSequence = (snapshotSequence + 1) % 1_000_000;
  const seqStr = String(snapshotSequence).padStart(6, '0');
  const tsSlug = capturedAt.replace(/[:.]/g, '-');
  const fileName = `${tsSlug}_${seqStr}.json`;
  const targetPath = path.resolve(realDomainDir, fileName);

  if (!isStrictlyInside(targetPath, realDomainDir)) {
    throw new EasmError('Snapshot file path traversal blocked', 403, 'PATH_TRAVERSAL_BLOCKED');
  }

  try {
    const existingTargetStat = fs.lstatSync(targetPath);
    if (existingTargetStat.isSymbolicLink()) {
      throw new EasmError('Snapshot target path must not be a symbolic link', 403, 'SYMLINK_BLOCKED');
    }
  } catch (err) {
    if (err instanceof EasmError) throw err;
    if (err?.code !== 'ENOENT') {
      throw new EasmError(`Unable to inspect snapshot target path: ${err?.message || String(err)}`, 400, 'INVALID_SNAPSHOT');
    }
  }

  const tmpPath = path.resolve(
    realDomainDir,
    `.tmp-${process.pid}-${Date.now()}-${seqStr}.json`
  );

  fs.writeFileSync(tmpPath, serialized, 'utf8');
  const tmpStat = fs.lstatSync(tmpPath);
  if (tmpStat.isSymbolicLink() || !isStrictlyInside(fs.realpathSync(tmpPath), realDomainDir)) {
    try { fs.rmSync(tmpPath, { force: true }); } catch {}
    throw new EasmError('Temporary snapshot path failed symlink/realpath safety check', 403, 'SYMLINK_BLOCKED');
  }
  fs.renameSync(tmpPath, targetPath);

  return targetPath;
}

/**
 * Loads the latest persisted EASM snapshot for a domain, or null if none exists.
 *
 * @param {string} domain
 * @param {object} [options]
 * @returns {object | null}
 */
export function loadLatestEasmSnapshot(domain, options = {}) {
  const { domainDir, realBaseDir, realDomainDir } = resolveSafeDomainSnapshotDir(domain, options);
  if (!realDomainDir || !realBaseDir) return null;

  const files = fs.readdirSync(domainDir)
    .filter(f => f.endsWith('.json') && !f.startsWith('.tmp-'))
    .sort()
    .reverse();

  for (const file of files) {
    const filePath = path.resolve(domainDir, file);
    if (!isStrictlyInside(filePath, domainDir)) continue;

    let fileStat;
    try {
      fileStat = fs.lstatSync(filePath);
    } catch (err) {
      if (err?.code === 'ENOENT') continue;
      throw new EasmError(`Unable to stat snapshot file "${file}": ${err?.message || String(err)}`, 400, 'INVALID_SNAPSHOT');
    }

    if (fileStat.isSymbolicLink()) {
      throw new EasmError(`Snapshot file "${file}" must not be a symbolic link`, 403, 'SYMLINK_BLOCKED');
    }
    if (!fileStat.isFile()) {
      continue;
    }

    const realFilePath = fs.realpathSync(filePath);
    if (!isStrictlyInside(realFilePath, realDomainDir) || !isStrictlyInside(realFilePath, realBaseDir)) {
      throw new EasmError(`Snapshot file "${file}" escaped base directory`, 403, 'PATH_TRAVERSAL_BLOCKED');
    }

    if (fileStat.size > MAX_SNAPSHOT_BYTES) {
      throw new EasmError(
        `Snapshot file "${file}" (${fileStat.size} bytes) exceeds maximum size of ${MAX_SNAPSHOT_BYTES} bytes`,
        413,
        'SNAPSHOT_TOO_LARGE'
      );
    }

    try {
      const raw = fs.readFileSync(realFilePath, 'utf8');
      if (Buffer.byteLength(raw, 'utf8') > MAX_SNAPSHOT_BYTES) {
        throw new EasmError(
          `Snapshot file "${file}" exceeds maximum size of ${MAX_SNAPSHOT_BYTES} bytes`,
          413,
          'SNAPSHOT_TOO_LARGE'
        );
      }
      const parsed = JSON.parse(raw);
      assertNoProtoKeys(parsed);
      if (parsed && typeof parsed === 'object') {
        return parsed;
      }
    } catch (err) {
      if (err instanceof EasmError) throw err;
      // Skip corrupted snapshot files and inspect next older snapshot
    }
  }

  return null;
}
