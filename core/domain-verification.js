import crypto from 'node:crypto';
import dnsPromises from 'node:dns/promises';
import net from 'node:net';
import { URL } from 'node:url';
import { validateTargetUrl, resolveAndValidateTarget, isForbiddenMetadataHost } from './validator.js';
import { dialPinnedSourceIpRequest } from './fetch.js';

const TENANT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export const VERIFICATION_METHODS = Object.freeze(['dns_txt', 'http_well_known']);
export const DEFAULT_VERIFICATION_TTL_MS = 30 * 86400_000;
export const MAX_WELL_KNOWN_BODY_BYTES = 16 * 1024; // 16 KiB
const DEFAULT_VERIFY_FETCH_TIMEOUT_MS = 8000;
const POSITIVE_CACHE_TTL_MS = 60_000;

/**
 * Error thrown by domain ownership verification operations.
 */
export class DomainVerificationError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=400]
   * @param {string} [code='DOMAIN_VERIFICATION_ERROR']
   */
  constructor(message, statusCode = 400, code = 'DOMAIN_VERIFICATION_ERROR') {
    super(String(message ?? 'Domain verification error'));
    this.name = 'DomainVerificationError';
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 600
        ? statusCode
        : 400;
    this.code = String(code || 'DOMAIN_VERIFICATION_ERROR');
  }
}

function validateTenantId(tenantId) {
  if (typeof tenantId !== 'string') {
    throw new DomainVerificationError('tenantId must be a non-empty string', 400, 'INVALID_TENANT_ID');
  }
  const trimmed = tenantId.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..' || FORBIDDEN_KEYS.has(trimmed) || !TENANT_ID_RE.test(trimmed)) {
    throw new DomainVerificationError('Invalid tenantId', 400, 'INVALID_TENANT_ID');
  }
  return trimmed;
}

function isObfuscatedOrNumericDomain(host) {
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return true;
  }
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4) {
    const allNumOrHex = parts.every(p => /^(?:0x[0-9a-f]+|\d+)$/i.test(p));
    if (allNumOrHex) {
      return true;
    }
  }
  return false;
}

function timingSafeTokenEqual(actual, expected) {
  if (typeof actual !== 'string' || typeof expected !== 'string') {
    return false;
  }
  const aBuf = Buffer.from(actual, 'utf8');
  const bBuf = Buffer.from(expected, 'utf8');
  if (aBuf.length === 0 || aBuf.length !== bBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function extractTxtCandidates(rawResult) {
  const candidates = [];
  const push = (val) => {
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed) candidates.push(trimmed);
    }
  };

  if (Array.isArray(rawResult)) {
    for (const item of rawResult) {
      if (Array.isArray(item)) {
        push(item.map(chunk => String(chunk ?? '')).join(''));
      } else if (typeof item === 'string') {
        push(item);
      } else if (item && typeof item === 'object') {
        if (typeof item.data === 'string') push(item.data);
        if (typeof item.txt === 'string') push(item.txt);
      }
    }
  } else if (rawResult && typeof rawResult === 'object' && Array.isArray(rawResult.Answer)) {
    for (const ans of rawResult.Answer) {
      if (typeof ans?.data === 'string') {
        push(ans.data.replace(/^"|"$/g, ''));
      }
    }
  }
  return candidates;
}

async function readResponseTextBounded(res, maxBytes = MAX_WELL_KNOWN_BODY_BYTES) {
  if (!res || typeof res !== 'object') {
    return '';
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
          total += buf.byteLength;
          if (total > maxBytes) {
            throw new DomainVerificationError(
              `Verification response exceeded ${maxBytes} byte limit`,
              400,
              'VERIFICATION_BODY_TOO_LARGE'
            );
          }
          chunks.push(buf);
        }
      }
    } finally {
      try {
        await reader.cancel();
      } catch {
        // Ignore reader cleanup errors
      }
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  if (typeof res.arrayBuffer === 'function') {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new DomainVerificationError(
        `Verification response exceeded ${maxBytes} byte limit`,
        400,
        'VERIFICATION_BODY_TOO_LARGE'
      );
    }
    return Buffer.from(ab).toString('utf8');
  }

  let text = '';
  if (typeof res.text === 'function') {
    text = String((await res.text()) ?? '');
  } else if (typeof res.text === 'string') {
    text = res.text;
  } else if (typeof res.body === 'string') {
    text = res.body;
  }

  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new DomainVerificationError(
      `Verification response exceeded ${maxBytes} byte limit`,
      400,
      'VERIFICATION_BODY_TOO_LARGE'
    );
  }
  return text;
}

/**
 * Manages per-tenant domain ownership verification via DNS TXT (`_secscan-verify.<domain>`)
 * or HTTPS well-known challenge (`https://<domain>/.well-known/secscan-verify.txt`).
 */
export class DomainVerificationService {
  #dbRepos;
  #cache;
  #dnsResolver;
  #txtResolver;
  #fetcher;
  #defaultTtlMs;
  #now;
  #records = new Map();

  /**
   * @param {object} [options={}]
   * @param {object|null} [options.dbRepos=null]
   * @param {object|null} [options.cache=null]
   * @param {Function|object|null} [options.dnsResolver=null]
   * @param {Function|null} [options.txtResolver=null]
   * @param {Function|null} [options.fetcher=null]
   * @param {number} [options.ttlMs=2592000000]
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.#dbRepos = opts.dbRepos || null;
    this.#cache = opts.cache || null;
    this.#dnsResolver = opts.dnsResolver || null;
    this.#txtResolver = typeof opts.txtResolver === 'function' ? opts.txtResolver : null;
    this.#fetcher = typeof opts.fetcher === 'function' ? opts.fetcher : null;
    const ttl = Number(opts.ttlMs ?? DEFAULT_VERIFICATION_TTL_MS);
    this.#defaultTtlMs = Number.isFinite(ttl) && ttl > 0 ? Math.floor(ttl) : DEFAULT_VERIFICATION_TTL_MS;
    this.#now = typeof opts.now === 'function' ? opts.now : () => Date.now();
  }

  /**
   * Attach persistence / cache layers after construction.
   *
   * @param {{ dbRepos?: object|null, cache?: object|null }} [layers={}]
   */
  attachPersistence({ dbRepos = undefined, cache = undefined } = {}) {
    if (dbRepos !== undefined) this.#dbRepos = dbRepos;
    if (cache !== undefined) this.#cache = cache;
  }

  /**
   * Normalizes and strictly validates a domain or URL into a canonical lowercase DNS hostname.
   * Strips scheme, port, and path; strips trailing dots; rejects IPs, wildcards,
   * control characters, userinfo, and invalid DNS labels.
   *
   * @param {string} input
   * @returns {string}
   */
  normalizeDomain(input) {
    if (typeof input !== 'string') {
      throw new DomainVerificationError('Domain must be a non-empty string', 400, 'INVALID_DOMAIN');
    }

    const trimmed = input.trim();
    if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || /\s/.test(trimmed) || trimmed.includes('\\')) {
      throw new DomainVerificationError('Invalid domain format', 400, 'INVALID_DOMAIN');
    }
    if (trimmed.includes('*') || trimmed.includes('@')) {
      throw new DomainVerificationError('Wildcards and userinfo are not allowed in domain', 400, 'INVALID_DOMAIN');
    }

    let rawHost;
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
      let parsed;
      try {
        parsed = new URL(trimmed);
      } catch {
        throw new DomainVerificationError('Invalid domain URL', 400, 'INVALID_DOMAIN');
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new DomainVerificationError('Domain URL must use http:// or https://', 400, 'INVALID_DOMAIN');
      }
      if (parsed.username || parsed.password) {
        throw new DomainVerificationError('Domain URL must not contain credentials', 400, 'INVALID_DOMAIN');
      }
      rawHost = parsed.hostname;
    } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^[^/:]+:\d+(?:[/?#]|$)/.test(trimmed)) {
      // Reject non-http(s) schemes like javascript:foo or bare IPv6 colons without port digits
      throw new DomainVerificationError('Invalid domain format', 400, 'INVALID_DOMAIN');
    } else {
      const authority = trimmed.split(/[/?#]/)[0];
      if (!authority || authority.includes('[') || authority.includes(']')) {
        throw new DomainVerificationError('IP literals are not allowed for domain verification', 400, 'INVALID_DOMAIN');
      }
      const colonParts = authority.split(':');
      if (colonParts.length > 2) {
        throw new DomainVerificationError('IP literals are not allowed for domain verification', 400, 'INVALID_DOMAIN');
      }
      if (colonParts.length === 2) {
        if (!/^\d{1,5}$/.test(colonParts[1])) {
          throw new DomainVerificationError('Invalid port in domain', 400, 'INVALID_DOMAIN');
        }
        const portNum = Number(colonParts[1]);
        if (portNum < 1 || portNum > 65535) {
          throw new DomainVerificationError('Invalid port in domain', 400, 'INVALID_DOMAIN');
        }
      }
      rawHost = colonParts[0];
    }

    const clean = String(rawHost || '').trim().toLowerCase().replace(/\.+$/, '');
    if (!clean || clean.length > 253 || clean.includes('..') || FORBIDDEN_KEYS.has(clean)) {
      throw new DomainVerificationError('Invalid domain', 400, 'INVALID_DOMAIN');
    }

    const unbracketed = clean.replace(/^\[|\]$/g, '');
    if (net.isIP(unbracketed) !== 0 || isObfuscatedOrNumericDomain(unbracketed)) {
      throw new DomainVerificationError('IP addresses cannot be registered as verified domains', 400, 'INVALID_DOMAIN');
    }

    if (
      isForbiddenMetadataHost(clean) ||
      clean === 'localhost' ||
      clean.endsWith('.localhost')
    ) {
      throw new DomainVerificationError('Internal or metadata hostnames are not allowed', 400, 'INVALID_DOMAIN');
    }

    const labels = clean.split('.');
    if (labels.length < 2) {
      throw new DomainVerificationError('Domain must be a fully qualified domain name (e.g. app.example.com)', 400, 'INVALID_DOMAIN');
    }

    for (const label of labels) {
      if (!DNS_LABEL_RE.test(label) || FORBIDDEN_KEYS.has(label)) {
        throw new DomainVerificationError(`Invalid DNS label "${label}" in domain`, 400, 'INVALID_DOMAIN');
      }
    }

    const tld = labels[labels.length - 1];
    if (/^\d+$/.test(tld)) {
      throw new DomainVerificationError('Invalid numeric top-level domain', 400, 'INVALID_DOMAIN');
    }

    return clean;
  }

  /**
   * Generates and stores a pending domain ownership verification challenge.
   *
   * @param {{
   *   tenantId: string,
   *   domain: string,
   *   method?: 'dns_txt'|'http_well_known',
   *   createdBy?: string|null,
   *   ttlMs?: number
   * }} params
   * @returns {Promise<object>}
   */
  async createChallenge({
    tenantId,
    domain,
    method = 'dns_txt',
    createdBy = null,
    ttlMs = this.#defaultTtlMs
  } = {}) {
    const cleanTenant = validateTenantId(tenantId);
    const cleanDomain = this.normalizeDomain(domain);
    const cleanMethod = String(method || 'dns_txt').trim().toLowerCase();
    if (!VERIFICATION_METHODS.includes(cleanMethod)) {
      throw new DomainVerificationError(
        `Invalid verification method "${cleanMethod}"; expected one of: ${VERIFICATION_METHODS.join(', ')}`,
        400,
        'INVALID_METHOD'
      );
    }

    const effectiveTtl = Number(ttlMs ?? this.#defaultTtlMs);
    if (!Number.isFinite(effectiveTtl) || effectiveTtl <= 0) {
      throw new DomainVerificationError('ttlMs must be a positive finite number', 400, 'INVALID_TTL');
    }

    const token = `secscan-verify=${crypto.randomBytes(16).toString('hex')}`;
    const nowMs = this.#now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + effectiveTtl).toISOString();
    const cleanCreatedBy = typeof createdBy === 'string' && createdBy.trim() ? createdBy.trim().slice(0, 128) : null;
    const id = `vt_${crypto.randomBytes(12).toString('hex')}`;

    let record = {
      id,
      tenantId: cleanTenant,
      domain: cleanDomain,
      method: cleanMethod,
      challengeToken: token,
      status: 'pending',
      verifiedAt: null,
      expiresAt,
      createdBy: cleanCreatedBy,
      createdAt: nowIso,
      updatedAt: nowIso
    };

    if (this.#dbRepos?.verifiedTargets) {
      if (this.#dbRepos.tenants?.getTenant && this.#dbRepos.tenants?.upsertTenant) {
        const existingTenant = await this.#dbRepos.tenants.getTenant(cleanTenant);
        if (!existingTenant) {
          await this.#dbRepos.tenants.upsertTenant({ tenantId: cleanTenant, name: cleanTenant });
        }
      }
      record = await this.#dbRepos.verifiedTargets.upsertChallenge({
        id,
        tenantId: cleanTenant,
        domain: cleanDomain,
        method: cleanMethod,
        challengeToken: token,
        expiresAt,
        createdBy: cleanCreatedBy
      });
    }

    this.#records.set(`${cleanTenant}\u0000${cleanDomain}`, { ...record });

    if (this.#cache && typeof this.#cache.invalidateTenantNamespace === 'function') {
      try {
        await this.#cache.invalidateTenantNamespace('domain_verify', cleanTenant);
      } catch {
        // Best-effort cache invalidation
      }
    }

    return {
      ...record,
      token,
      dnsRecordName: `_secscan-verify.${cleanDomain}`,
      dnsRecordType: 'TXT',
      dnsRecordValue: token,
      wellKnownUrl: `https://${cleanDomain}/.well-known/secscan-verify.txt`,
      wellKnownBody: token
    };
  }

  /**
   * Verifies an active domain challenge via DNS TXT or HTTPS `.well-known` probe.
   *
   * @param {{
   *   tenantId: string,
   *   domain: string,
   *   method?: 'dns_txt'|'http_well_known',
   *   dnsResolver?: Function|object|null,
   *   fetcher?: Function|null
   * }} params
   * @returns {Promise<object>}
   */
  async verifyChallenge({
    tenantId,
    domain,
    method = undefined,
    dnsResolver = undefined,
    fetcher = undefined
  } = {}) {
    const cleanTenant = validateTenantId(tenantId);
    const cleanDomain = this.normalizeDomain(domain);
    const mapKey = `${cleanTenant}\u0000${cleanDomain}`;

    let record = null;
    if (this.#dbRepos?.verifiedTargets) {
      record = await this.#dbRepos.verifiedTargets.getVerifiedTarget(cleanTenant, cleanDomain);
    }
    if (!record) {
      record = this.#records.get(mapKey) || null;
    }

    if (!record) {
      throw new DomainVerificationError(
        `No verification challenge found for domain "${cleanDomain}"`,
        404,
        'CHALLENGE_NOT_FOUND'
      );
    }

    const nowMs = this.#now();
    if (record.expiresAt && Date.parse(record.expiresAt) <= nowMs) {
      throw new DomainVerificationError(
        `Verification challenge for "${cleanDomain}" has expired; create a new challenge`,
        400,
        'CHALLENGE_EXPIRED'
      );
    }

    const effectiveMethod = String(method || record.method || 'dns_txt').trim().toLowerCase();
    if (!VERIFICATION_METHODS.includes(effectiveMethod)) {
      throw new DomainVerificationError(
        `Invalid verification method "${effectiveMethod}"`,
        400,
        'INVALID_METHOD'
      );
    }

    let matched = false;
    if (effectiveMethod === 'dns_txt') {
      const txtHost = `_secscan-verify.${cleanDomain}`;
      const fallbackDnsResolver =
        typeof this.#dnsResolver === 'function'
          ? this.#dnsResolver
          : (this.#dnsResolver && typeof this.#dnsResolver.resolveTxt === 'function'
              ? (h) => this.#dnsResolver.resolveTxt(h)
              : null);
      const resolverFn =
        typeof dnsResolver === 'function'
          ? dnsResolver
          : (dnsResolver && typeof dnsResolver.resolveTxt === 'function'
              ? (h) => dnsResolver.resolveTxt(h)
              : (this.#txtResolver || fallbackDnsResolver || ((h) => dnsPromises.resolveTxt(h))));

      let rawTxt;
      try {
        rawTxt = await resolverFn(txtHost);
      } catch (err) {
        throw new DomainVerificationError(
          `DNS TXT lookup failed for "${txtHost}": ${err.message}`,
          400,
          'VERIFICATION_FAILED'
        );
      }

      const candidates = extractTxtCandidates(rawTxt);
      for (const candidate of candidates) {
        if (timingSafeTokenEqual(candidate, record.challengeToken)) {
          matched = true;
          break;
        }
      }
    } else {
      const wellKnownUrl = `https://${cleanDomain}/.well-known/secscan-verify.txt`;
      const urlCheck = validateTargetUrl(wellKnownUrl, { allowPrivate: false });
      if (!urlCheck.valid) {
        throw new DomainVerificationError(urlCheck.error, 403, 'SSRF_BLOCKED');
      }

      const customFetcher = typeof fetcher === 'function' ? fetcher : this.#fetcher;
      const activeDnsResolver = dnsResolver || this.#dnsResolver || null;

      let res;
      if (customFetcher) {
        if (activeDnsResolver) {
          const dnsCheck = await resolveAndValidateTarget(wellKnownUrl, {
            resolver: activeDnsResolver,
            allowPrivate: false
          });
          if (!dnsCheck.valid) {
            throw new DomainVerificationError(dnsCheck.reason || 'SSRF validation failed', 403, 'SSRF_BLOCKED');
          }
        }
        try {
          res = await customFetcher(wellKnownUrl, {
            method: 'GET',
            redirect: 'manual',
            headers: {
              Accept: 'text/plain',
              'User-Agent': 'SecScan-DomainVerify/1.0'
            },
            signal: AbortSignal.timeout(DEFAULT_VERIFY_FETCH_TIMEOUT_MS)
          });
        } catch (err) {
          throw new DomainVerificationError(
            `HTTP verification request failed: ${err.message}`,
            400,
            'VERIFICATION_FAILED'
          );
        }
      } else {
        const dnsCheck = await resolveAndValidateTarget(wellKnownUrl, {
          resolver: activeDnsResolver || undefined,
          allowPrivate: false
        });
        if (!dnsCheck.valid) {
          throw new DomainVerificationError(dnsCheck.reason || 'Target blocked by SSRF policy', 403, 'SSRF_BLOCKED');
        }
        try {
          res = await dialPinnedSourceIpRequest(wellKnownUrl, {
            method: 'GET',
            headers: {
              Accept: 'text/plain',
              'User-Agent': 'SecScan-DomainVerify/1.0'
            },
            resolvedIps: dnsCheck.resolvedIps,
            followRedirects: false,
            maxBytes: MAX_WELL_KNOWN_BODY_BYTES,
            timeout: DEFAULT_VERIFY_FETCH_TIMEOUT_MS,
            tlsRejectUnauthorized: true
          });
        } catch (err) {
          throw new DomainVerificationError(
            `HTTP verification request failed: ${err.message}`,
            400,
            'VERIFICATION_FAILED'
          );
        }
      }

      const status = Number(res?.status ?? 0);
      if (status >= 300 && status < 400) {
        throw new DomainVerificationError(
          'HTTP verification endpoint returned a redirect, which is not permitted',
          400,
          'VERIFICATION_FAILED'
        );
      }
      if (status < 200 || status >= 300) {
        throw new DomainVerificationError(
          `HTTP verification endpoint returned status ${status}`,
          400,
          'VERIFICATION_FAILED'
        );
      }

      const bodyText = await readResponseTextBounded(res, MAX_WELL_KNOWN_BODY_BYTES);
      const lines = bodyText.split(/\r?\n/);
      for (const line of lines) {
        const candidate = line.trim();
        if (candidate && timingSafeTokenEqual(candidate, record.challengeToken)) {
          matched = true;
          break;
        }
      }
    }

    if (!matched) {
      throw new DomainVerificationError(
        `Domain verification failed for "${cleanDomain}": matching challenge token not found`,
        400,
        'VERIFICATION_FAILED'
      );
    }

    const verifiedAt = new Date(nowMs).toISOString();
    const expiresAt = record.expiresAt || new Date(nowMs + this.#defaultTtlMs).toISOString();

    let updated = {
      ...record,
      method: effectiveMethod,
      status: 'verified',
      verifiedAt,
      expiresAt,
      updatedAt: verifiedAt
    };

    if (this.#dbRepos?.verifiedTargets) {
      const dbUpdated = await this.#dbRepos.verifiedTargets.markVerified({
        tenantId: cleanTenant,
        domain: cleanDomain,
        verifiedAt,
        expiresAt
      });
      if (dbUpdated) {
        updated = dbUpdated;
      }
    }

    this.#records.set(mapKey, { ...updated });

    if (this.#cache && typeof this.#cache.set === 'function') {
      const expMs = updated.expiresAt ? Date.parse(updated.expiresAt) : nowMs + POSITIVE_CACHE_TTL_MS;
      const remaining = Math.max(0, expMs - nowMs);
      if (remaining > 0) {
        try {
          await this.#cache.set(
            'domain_verify',
            cleanTenant,
            cleanDomain,
            { verified: true, expiresAtMs: expMs },
            Math.min(POSITIVE_CACHE_TTL_MS, remaining)
          );
        } catch {
          // Best-effort cache write
        }
      }
    }

    return {
      ...updated,
      verified: true
    };
  }

  /**
   * Returns true if `targetUrlOrDomain` or any verified apex parent domain for `tenantId`
   * is currently verified and unexpired.
   *
   * @param {string} tenantId
   * @param {string} targetUrlOrDomain
   * @returns {Promise<boolean>}
   */
  async isDomainVerified(tenantId, targetUrlOrDomain) {
    const cleanTenant = validateTenantId(tenantId);
    let cleanDomain;
    try {
      cleanDomain = this.normalizeDomain(targetUrlOrDomain);
    } catch {
      return false;
    }

    const labels = cleanDomain.split('.');
    const candidates = [];
    for (let i = 0; i <= labels.length - 2; i += 1) {
      candidates.push(labels.slice(i).join('.'));
    }

    const nowMs = this.#now();

    for (const candidate of candidates) {
      if (this.#cache && typeof this.#cache.get === 'function') {
        try {
          const cached = await this.#cache.get('domain_verify', cleanTenant, candidate);
          if (cached && cached.verified === true) {
            if (!Number.isFinite(cached.expiresAtMs) || cached.expiresAtMs > nowMs) {
              return true;
            }
          }
        } catch {
          // Fail open to DB / memory lookup on cache error
        }
      }

      let verified = false;
      let expiresAtMs = nowMs + POSITIVE_CACHE_TTL_MS;

      if (this.#dbRepos?.verifiedTargets) {
        const isVer = await this.#dbRepos.verifiedTargets.isDomainVerified(cleanTenant, candidate, {
          now: new Date(nowMs)
        });
        if (isVer) {
          verified = true;
          try {
            const row = await this.#dbRepos.verifiedTargets.getVerifiedTarget(cleanTenant, candidate);
            if (row?.expiresAt) {
              const parsedExp = Date.parse(row.expiresAt);
              if (Number.isFinite(parsedExp)) expiresAtMs = parsedExp;
            }
          } catch {
            // Keep default cache TTL
          }
        }
      } else {
        const localRec = this.#records.get(`${cleanTenant}\u0000${candidate}`);
        if (
          localRec &&
          localRec.status === 'verified' &&
          (!localRec.expiresAt || Date.parse(localRec.expiresAt) > nowMs)
        ) {
          verified = true;
          if (localRec.expiresAt) {
            const parsedExp = Date.parse(localRec.expiresAt);
            if (Number.isFinite(parsedExp)) expiresAtMs = parsedExp;
          }
        }
      }

      if (verified) {
        const remaining = expiresAtMs - nowMs;
        if (remaining > 0 && this.#cache && typeof this.#cache.set === 'function') {
          try {
            await this.#cache.set(
              'domain_verify',
              cleanTenant,
              candidate,
              { verified: true, expiresAtMs },
              Math.min(POSITIVE_CACHE_TTL_MS, remaining)
            );
          } catch {
            // Best-effort cache write
          }
        }
        return true;
      }
    }

    return false;
  }

  /**
   * Lists domain verification records scoped to `tenantId`.
   *
   * @param {string} tenantId
   * @param {object} [options={}]
   * @returns {Promise<object[]>}
   */
  async listTargets(tenantId, options = {}) {
    const cleanTenant = validateTenantId(tenantId);
    if (this.#dbRepos?.verifiedTargets) {
      return await this.#dbRepos.verifiedTargets.listVerifiedTargets(cleanTenant, options);
    }

    const statusFilter = typeof options?.status === 'string' && options.status.trim()
      ? options.status.trim()
      : null;

    const out = [];
    for (const rec of this.#records.values()) {
      if (rec.tenantId !== cleanTenant) continue;
      if (statusFilter && rec.status !== statusFilter) continue;
      out.push({ ...rec });
    }
    out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return out;
  }

  /**
   * Deletes a domain verification record for `tenantId`.
   *
   * @param {string} tenantId
   * @param {string} domain
   * @returns {Promise<boolean>}
   */
  async deleteTarget(tenantId, domain) {
    const cleanTenant = validateTenantId(tenantId);
    const cleanDomain = this.normalizeDomain(domain);

    if (this.#cache && typeof this.#cache.invalidateTenantNamespace === 'function') {
      try {
        await this.#cache.invalidateTenantNamespace('domain_verify', cleanTenant);
      } catch {
        // Best-effort cache invalidation
      }
    }

    const deletedLocal = this.#records.delete(`${cleanTenant}\u0000${cleanDomain}`);
    if (this.#dbRepos?.verifiedTargets) {
      return await this.#dbRepos.verifiedTargets.deleteVerifiedTarget(cleanTenant, cleanDomain);
    }
    return deletedLocal;
  }
}
