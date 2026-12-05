import crypto from 'node:crypto';
import { BoundedLruCache } from './lru-cache.js';
import {
  RedisCacheAdapter,
  redactRedisCredentials,
  SLIDING_WINDOW_LUA,
  AUTH_FAILURE_LUA
} from './redis-cache.js';
import {
  DistributedRateLimiter,
  RATE_LIMIT_PRESETS,
  buildRateLimitHeaders
} from './rate-limiter.js';

export class RevocationStoreUnavailableError extends Error {
  constructor(message = 'Revocation store unavailable') {
    super(message);
    this.name = 'RevocationStoreUnavailableError';
    this.statusCode = 503;
    this.code = 'REVOCATION_STORE_UNAVAILABLE';
  }
}

export {
  BoundedLruCache,
  RedisCacheAdapter,
  DistributedRateLimiter,
  RATE_LIMIT_PRESETS,
  buildRateLimitHeaders,
  redactRedisCredentials,
  SLIDING_WINDOW_LUA,
  AUTH_FAILURE_LUA
};

const NAMESPACE_RE = /^[A-Za-z0-9._-]{1,64}$/;
const TENANT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const JTI_RE = /^[A-Za-z0-9._-]{1,256}$/;
const FORBIDDEN_SEGMENTS = new Set(['.', '..', '__proto__', 'constructor', 'prototype']);
const FORBIDDEN_SECRET_NAMESPACES = new Set([
  'secret',
  'secrets',
  'vault_plaintext',
  'plaintext_secrets',
  'password',
  'passwords',
  'auth_headers',
  'credentials'
]);
const RAW_AUTH_HEADER_RE = /^(?:authorization\s*:|(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{8,}=*)/i;
const SENSITIVE_PROP_KEYS = new Set([
  'authorization',
  'proxy-authorization',
  'x-secscan-api-key',
  'plaintextsecret',
  'vaultkey',
  'tokensecret',
  'token_secret',
  'privatekey',
  'private_key',
  'password',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token'
]);
const DEFAULT_L1_BACKFILL_TTL_MS = 30_000;
const DEFAULT_JTI_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_JTI_BACKFILL_TTL_MS = 5 * 60 * 1000;

/**
 * Validate a strict cache path segment (namespace or tenantId).
 * Disallows ':', '*', whitespace, path traversal, and prototype-pollution keys.
 *
 * @param {string} segment
 * @param {RegExp} pattern
 * @param {string} label
 * @returns {string}
 */
function assertSafeSegment(segment, pattern, label) {
  if (typeof segment !== 'string' || !pattern.test(segment) || FORBIDDEN_SEGMENTS.has(segment)) {
    throw new TypeError(
      `Invalid ${label}: must match ${pattern.source} and cannot contain ":" or reserved names`
    );
  }
  return segment;
}

/**
 * Guardrail preventing plaintext secrets or raw Authorization headers from entering cache.
 *
 * @param {string} namespace
 * @param {string} rawKey
 * @param {unknown} value
 */
function assertNoPlaintextSecretCache(namespace, rawKey, value) {
  if (FORBIDDEN_SECRET_NAMESPACES.has(namespace.toLowerCase())) {
    throw new Error(`Refusing to cache sensitive namespace "${namespace}"`);
  }

  if (typeof rawKey === 'string' && RAW_AUTH_HEADER_RE.test(rawKey.trim())) {
    throw new Error('Refusing to use raw Authorization header or token as cache key');
  }

  if (value === undefined) return;

  if (typeof value === 'string') {
    if (RAW_AUTH_HEADER_RE.test(value.trim())) {
      throw new Error('Refusing to cache raw Authorization header or bearer/basic credential');
    }
    return;
  }

  if (!value || typeof value !== 'object') return;

  const visited = new WeakSet();
  const stack = [{ node: value, depth: 0 }];
  let inspected = 0;

  while (stack.length > 0 && inspected < 128) {
    const { node, depth } = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (visited.has(node)) continue;
    visited.add(node);

    if (depth > 4) continue;

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length && inspected < 128; i++) {
        inspected++;
        const item = node[i];
        if (typeof item === 'string' && RAW_AUTH_HEADER_RE.test(item.trim())) {
          throw new Error('Refusing to cache raw Authorization header in array');
        }
        if (item && typeof item === 'object') {
          stack.push({ node: item, depth: depth + 1 });
        }
      }
      continue;
    }

    for (const prop of Object.keys(node)) {
      inspected++;
      const propVal = node[prop];
      const lowerProp = prop.toLowerCase();
      if (SENSITIVE_PROP_KEYS.has(lowerProp) && typeof propVal === 'string') {
        const trimmed = propVal.trim();
        if (trimmed.length > 0 && trimmed !== '[REDACTED]' && !/^\*+$/.test(trimmed)) {
          throw new Error(`Refusing to cache plaintext sensitive field "${prop}"`);
        }
      }
      if (typeof propVal === 'string' && RAW_AUTH_HEADER_RE.test(propVal.trim())) {
        throw new Error(`Refusing to cache raw Authorization header in field "${prop}"`);
      }
      if (propVal && typeof propVal === 'object') {
        stack.push({ node: propVal, depth: depth + 1 });
      }
    }
  }
}

/**
 * Build a strictly tenant-isolated cache key with SHA-256 hashing of the raw key.
 * Output format: `<namespace>:<cleanTenantId>:<sha256>`.
 *
 * @param {string} namespace
 * @param {string} tenantId
 * @param {string} rawKey
 * @returns {string}
 */
export function buildScopedCacheKey(namespace, tenantId, rawKey) {
  const cleanNamespace = assertSafeSegment(namespace, NAMESPACE_RE, 'namespace');
  const cleanTenantId = assertSafeSegment(tenantId, TENANT_ID_RE, 'tenantId');
  if (typeof rawKey !== 'string' || rawKey.length === 0) {
    throw new TypeError('rawKey must be a non-empty string');
  }
  const hash = crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
  return `${cleanNamespace}:${cleanTenantId}:${hash}`;
}

/**
 * Two-tier cache manager coordinating L1 BoundedLruCache, optional L2 RedisCacheAdapter,
 * DistributedRateLimiter, stampede-protected read-through wrap(), and JTI revocation denylist.
 */
export class CacheManager {
  #inFlight = new Map();
  #dbRepos;
  #defaultTtlMs;
  #l1BackfillTtlMs;
  #jtiBackfillTtlMs;
  #now;

  /**
   * @param {object} [options={}]
   * @param {BoundedLruCache} [options.l1]
   * @param {object} [options.l1Options]
   * @param {RedisCacheAdapter|null} [options.l2=null]
   * @param {RedisCacheAdapter|null} [options.redis=null]
   * @param {DistributedRateLimiter} [options.rateLimiter]
   * @param {object|null} [options.dbRepos=null]
   * @param {number|null} [options.defaultTtlMs=null]
   * @param {number} [options.l1BackfillTtlMs=30000]
   * @param {number} [options.jtiBackfillTtlMs=300000]
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.#now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this.l1 =
      opts.l1 instanceof BoundedLruCache
        ? opts.l1
        : new BoundedLruCache({ ...(opts.l1Options || {}), now: this.#now });
    this.l2 = opts.l2 || opts.redis || null;
    this.rateLimiter =
      opts.rateLimiter instanceof DistributedRateLimiter
        ? opts.rateLimiter
        : new DistributedRateLimiter({
            redis: this.l2,
            ...(opts.rateLimiterOptions || {}),
            now: this.#now
          });
    this.#dbRepos = opts.dbRepos || null;
    this.#defaultTtlMs =
      opts.defaultTtlMs === undefined || opts.defaultTtlMs === null
        ? null
        : opts.defaultTtlMs;
    this.#l1BackfillTtlMs =
      typeof opts.l1BackfillTtlMs === 'number' &&
      Number.isFinite(opts.l1BackfillTtlMs) &&
      opts.l1BackfillTtlMs > 0
        ? Math.floor(opts.l1BackfillTtlMs)
        : DEFAULT_L1_BACKFILL_TTL_MS;
    this.#jtiBackfillTtlMs =
      typeof opts.jtiBackfillTtlMs === 'number' &&
      Number.isFinite(opts.jtiBackfillTtlMs) &&
      opts.jtiBackfillTtlMs > 0
        ? Math.floor(opts.jtiBackfillTtlMs)
        : DEFAULT_JTI_BACKFILL_TTL_MS;
  }

  /**
   * Connect L2 Redis adapter if configured.
   *
   * @returns {Promise<boolean>}
   */
  async connect() {
    if (!this.l2 || !this.l2.isConfigured()) {
      return false;
    }
    return this.l2.connect();
  }

  /**
   * Retrieve a tenant-scoped cached value from L1, falling back to L2 (and backfilling L1).
   * Fails open on Redis errors.
   *
   * @param {string} namespace
   * @param {string} tenantId
   * @param {string} key
   * @returns {Promise<unknown>}
   */
  async get(namespace, tenantId, key) {
    const scopedKey = buildScopedCacheKey(namespace, tenantId, key);

    const l1Val = this.l1.get(scopedKey);
    if (l1Val !== undefined) {
      return l1Val;
    }

    if (this.l2 && this.l2.isHealthy()) {
      try {
        const l2Val = await this.l2.get(scopedKey);
        if (l2Val !== undefined) {
          this.l1.set(scopedKey, l2Val, this.#l1BackfillTtlMs);
          return l2Val;
        }
      } catch {
        // Fail open on Redis errors
      }
    }

    return undefined;
  }

  /**
   * Store a tenant-scoped value in L1 and best-effort in L2.
   * Rejects plaintext secrets and raw Authorization headers.
   *
   * @param {string} namespace
   * @param {string} tenantId
   * @param {string} key
   * @param {unknown} value
   * @param {number|null} [ttlMs=this.#defaultTtlMs]
   * @returns {Promise<boolean>}
   */
  async set(namespace, tenantId, key, value, ttlMs = this.#defaultTtlMs) {
    const cleanNamespace = assertSafeSegment(namespace, NAMESPACE_RE, 'namespace');
    assertNoPlaintextSecretCache(cleanNamespace, key, value);
    const scopedKey = buildScopedCacheKey(cleanNamespace, tenantId, key);

    const l1Ok = this.l1.set(scopedKey, value, ttlMs);
    let l2Ok = false;

    if (this.l2 && this.l2.isConfigured() && value !== undefined) {
      try {
        l2Ok = await this.l2.set(scopedKey, value, ttlMs);
      } catch {
        l2Ok = false;
      }
    }

    return l1Ok || l2Ok;
  }

  /**
   * Delete a single tenant-scoped entry from L1 and L2.
   *
   * @param {string} namespace
   * @param {string} tenantId
   * @param {string} key
   * @returns {Promise<boolean>}
   */
  async del(namespace, tenantId, key) {
    const scopedKey = buildScopedCacheKey(namespace, tenantId, key);
    const l1Deleted = this.l1.del(scopedKey);
    let l2Deleted = 0;

    if (this.l2 && this.l2.isConfigured()) {
      try {
        l2Deleted = await this.l2.del(scopedKey);
      } catch {
        l2Deleted = 0;
      }
    }

    return l1Deleted || l2Deleted > 0;
  }

  /**
   * Invalidate all entries belonging to a specific (namespace, tenantId) pair across L1 and L2.
   *
   * @param {string} namespace
   * @param {string} tenantId
   * @returns {Promise<{ l1Deleted: number, l2Deleted: number }>}
   */
  async invalidateTenantNamespace(namespace, tenantId) {
    const cleanNamespace = assertSafeSegment(namespace, NAMESPACE_RE, 'namespace');
    const cleanTenantId = assertSafeSegment(tenantId, TENANT_ID_RE, 'tenantId');
    const prefix = `${cleanNamespace}:${cleanTenantId}:`;

    const l1Deleted = this.l1.deleteByPrefix(prefix);
    let l2Deleted = 0;

    if (this.l2 && this.l2.isConfigured()) {
      try {
        l2Deleted = await this.l2.deleteByPrefix(prefix);
      } catch {
        l2Deleted = 0;
      }
    }

    return { l1Deleted, l2Deleted };
  }

  /**
   * Stampede-protected (single-flight Promise coalescing) read-through cache wrapper.
   *
   * @template T
   * @param {string} namespace
   * @param {string} tenantId
   * @param {string} key
   * @param {number|null} ttlMs
   * @param {() => Promise<T>|T} computeFn
   * @param {{ shouldCache?: (value: T) => boolean }} [options={}]
   * @returns {Promise<T>}
   */
  async wrap(namespace, tenantId, key, ttlMs, computeFn, { shouldCache } = {}) {
    if (typeof computeFn !== 'function') {
      throw new TypeError('computeFn must be a function');
    }

    const cleanNamespace = assertSafeSegment(namespace, NAMESPACE_RE, 'namespace');
    assertNoPlaintextSecretCache(cleanNamespace, key, undefined);
    const scopedKey = buildScopedCacheKey(cleanNamespace, tenantId, key);

    const cached = await this.get(cleanNamespace, tenantId, key);
    if (cached !== undefined) {
      return cached;
    }

    if (this.#inFlight.has(scopedKey)) {
      return this.#inFlight.get(scopedKey);
    }

    const promise = (async () => {
      const rechecked = this.l1.get(scopedKey);
      if (rechecked !== undefined) {
        return rechecked;
      }

      const value = await computeFn();
      const allowCache =
        value !== undefined &&
        (typeof shouldCache === 'function' ? Boolean(shouldCache(value)) : true);

      if (allowCache) {
        await this.set(cleanNamespace, tenantId, key, value, ttlMs);
      }
      return value;
    })();

    this.#inFlight.set(scopedKey, promise);
    try {
      return await promise;
    } finally {
      if (this.#inFlight.get(scopedKey) === promise) {
        this.#inFlight.delete(scopedKey);
      }
    }
  }

  /**
   * Add a JWT/session token JTI to the L1 and L2 revocation denylist.
   *
   * @param {string} jti
   * @param {number} [ttlMs=86400000]
   * @returns {Promise<boolean>}
   */
  async revokeJti(jti, ttlMs = DEFAULT_JTI_TTL_MS) {
    assertSafeSegment(jti, JTI_RE, 'jti');

    let effectiveTtl = ttlMs === undefined || ttlMs === null ? DEFAULT_JTI_TTL_MS : ttlMs;
    if (typeof effectiveTtl !== 'number' || !Number.isFinite(effectiveTtl)) {
      throw new RangeError('ttlMs must be a finite number');
    }
    if (effectiveTtl <= 0) {
      return false;
    }
    effectiveTtl = Math.ceil(effectiveTtl);

    const scopedKey = buildScopedCacheKey('revoked_jti', 'global', jti);
    const record = { revoked: true, revokedAtMs: this.#now() };

    const l1Ok = this.l1.set(scopedKey, record, effectiveTtl);
    let l2Ok = false;

    if (this.l2 && this.l2.isConfigured()) {
      try {
        l2Ok = await this.l2.set(scopedKey, record, effectiveTtl);
      } catch {
        l2Ok = false;
      }
    }

    return l1Ok || l2Ok;
  }

  #hasDbRevocationRepo() {
    const repo = this.#dbRepos?.revokedTokens || this.#dbRepos?.revoked_tokens || null;
    if (
      repo &&
      (typeof repo.isRevoked === 'function' ||
        typeof repo.isJtiRevoked === 'function' ||
        typeof repo.exists === 'function' ||
        typeof repo.findByJti === 'function' ||
        typeof repo.get === 'function')
    ) {
      return true;
    }
    return typeof this.#dbRepos?.sessions?.isTokenJtiRevoked === 'function';
  }

  async #queryDbRevokedJti(jti) {
    const repo = this.#dbRepos?.revokedTokens || this.#dbRepos?.revoked_tokens || null;
    const sessionCheck = this.#dbRepos?.sessions?.isTokenJtiRevoked;
    if (!repo && typeof sessionCheck !== 'function') {
      return { checked: false, revoked: false, ttlMs: this.#jtiBackfillTtlMs };
    }

    let result = null;
    if (repo && typeof repo.isRevoked === 'function') {
      result = await repo.isRevoked(jti);
    } else if (repo && typeof repo.isJtiRevoked === 'function') {
      result = await repo.isJtiRevoked(jti);
    } else if (repo && typeof repo.exists === 'function') {
      result = await repo.exists(jti);
    } else if (repo && typeof repo.findByJti === 'function') {
      result = await repo.findByJti(jti);
    } else if (repo && typeof repo.get === 'function') {
      result = await repo.get(jti);
    } else if (typeof sessionCheck === 'function') {
      result = await sessionCheck(jti);
    }

    if (result === true) {
      return { checked: true, revoked: true, ttlMs: this.#jtiBackfillTtlMs };
    }
    if (result && typeof result === 'object' && result.revoked !== false) {
      let ttlMs = this.#jtiBackfillTtlMs;
      const expRaw = result.expiresAt ?? result.expires_at ?? null;
      if (expRaw !== null && expRaw !== undefined) {
        const expMs = typeof expRaw === 'number' ? expRaw : Date.parse(String(expRaw));
        if (Number.isFinite(expMs)) {
          const remaining = expMs - this.#now();
          if (remaining <= 0) {
            return { checked: true, revoked: false, ttlMs: 0 };
          }
          ttlMs = remaining;
        }
      }
      return { checked: true, revoked: true, ttlMs };
    }

    return { checked: true, revoked: false, ttlMs: 0 };
  }

  /**
   * Check whether a JTI is revoked via L1 -> L2 -> optional PostgreSQL dbRepos fallback.
   * Fails closed (throws RevocationStoreUnavailableError with statusCode 503) when external
   * L2/DB revocation backends are configured and neither can confirm the token is non-revoked.
   *
   * @param {string} jti
   * @returns {Promise<boolean>}
   */
  async isJtiRevoked(jti) {
    assertSafeSegment(jti, JTI_RE, 'jti');
    const scopedKey = buildScopedCacheKey('revoked_jti', 'global', jti);

    const l1Hit = this.l1.get(scopedKey);
    if (l1Hit === true || (l1Hit && typeof l1Hit === 'object' && l1Hit.revoked === true)) {
      return true;
    }

    const hasExternalL2 = Boolean(
      this.l2 && (typeof this.l2.isConfigured !== 'function' || this.l2.isConfigured())
    );
    const hasDbRepo = this.#hasDbRevocationRepo();

    let l2ConfirmedNonRevoked = false;
    let dbConfirmedNonRevoked = false;

    if (hasExternalL2 && this.l2.isHealthy()) {
      try {
        const errorsBefore = typeof this.l2.stats === 'function' ? Number(this.l2.stats().errors || 0) : 0;
        const l2Hit = await this.l2.get(scopedKey);
        const errorsAfter = typeof this.l2.stats === 'function' ? Number(this.l2.stats().errors || 0) : 0;
        if (l2Hit === true || (l2Hit && typeof l2Hit === 'object' && l2Hit.revoked === true)) {
          this.l1.set(scopedKey, { revoked: true }, this.#jtiBackfillTtlMs);
          return true;
        }
        // Redis is an ephemeral cache; when PostgreSQL is configured, a Redis miss
        // cannot confirm non-revocation or bypass the authoritative DB check.
        if (!hasDbRepo && errorsAfter === errorsBefore) {
          l2ConfirmedNonRevoked = true;
        }
      } catch {
        // L2 failed; fall through to DB fallback if configured
      }
    }

    if (hasDbRepo) {
      try {
        const dbResult = await this.#queryDbRevokedJti(jti);
        if (dbResult.revoked) {
          const backfillTtl = Math.max(1, dbResult.ttlMs || this.#jtiBackfillTtlMs);
          const record = { revoked: true, revokedAtMs: this.#now() };
          this.l1.set(scopedKey, record, backfillTtl);
          if (hasExternalL2) {
            try {
              await this.l2.set(scopedKey, record, backfillTtl);
            } catch {
              // best-effort L2 backfill
            }
          }
          return true;
        }
        if (dbResult.checked) {
          dbConfirmedNonRevoked = true;
        }
      } catch {
        throw new RevocationStoreUnavailableError('Revocation store unavailable');
      }
    }

    if (!hasExternalL2 && !hasDbRepo) {
      return false;
    }

    if (dbConfirmedNonRevoked || (!hasDbRepo && l2ConfirmedNonRevoked)) {
      return false;
    }

    throw new RevocationStoreUnavailableError('Revocation store unavailable');
  }

  /**
   * Return health and telemetry across L1, L2, and rate limiter.
   *
   * @param {{ activePing?: boolean }} [options={}]
   * @returns {Promise<{
   *   ok: boolean,
   *   degraded: boolean,
   *   l1: ReturnType<BoundedLruCache['stats']>,
   *   l2: object,
   *   rateLimiter: ReturnType<DistributedRateLimiter['stats']>
   * }>}
   */
  async healthCheck({ activePing = true } = {}) {
    const l1Stats = this.l1.stats();
    const rateLimiterStats = this.rateLimiter.stats();

    if (!this.l2 || !this.l2.isConfigured()) {
      return {
        ok: true,
        degraded: false,
        l1: l1Stats,
        l2: {
          configured: false,
          connected: false,
          healthy: false,
          circuitState: 'closed'
        },
        rateLimiter: rateLimiterStats
      };
    }

    if (activePing && this.l2.isHealthy()) {
      try {
        await this.l2.ping();
      } catch {
        // Circuit breaker / stats capture failure
      }
    }

    const l2Stats = this.l2.stats();
    return {
      ok: Boolean(l2Stats.healthy),
      degraded: !l2Stats.healthy,
      l1: l1Stats,
      l2: l2Stats,
      rateLimiter: this.rateLimiter.stats()
    };
  }

  /**
   * Gracefully shut down L1 timers and L2 Redis connections.
   *
   * @returns {Promise<void>}
   */
  async close() {
    this.#inFlight.clear();
    this.l1.close();
    if (this.l2) {
      await this.l2.close();
    }
  }
}

/**
 * Factory helper creating a wired two-tier CacheManager + DistributedRateLimiter.
 *
 * @param {object} [options={}]
 * @returns {CacheManager}
 */
export function createCacheLayer(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const nowFn = typeof opts.now === 'function' ? opts.now : () => Date.now();

  const l1 =
    opts.l1 instanceof BoundedLruCache
      ? opts.l1
      : new BoundedLruCache({ ...(opts.l1Options || {}), now: nowFn });

  let l2 = null;
  if (opts.l2 instanceof RedisCacheAdapter || opts.redis instanceof RedisCacheAdapter) {
    l2 = opts.l2 || opts.redis;
  } else {
    const redisOpts = {
      ...(opts.redisOptions || {}),
      now: nowFn
    };
    if (opts.redisClient !== undefined) {
      redisOpts.client = opts.redisClient;
    }
    if (Object.prototype.hasOwnProperty.call(opts, 'redisUrl')) {
      redisOpts.redisUrl = opts.redisUrl;
    }
    const candidate = new RedisCacheAdapter(redisOpts);
    if (candidate.isConfigured()) {
      l2 = candidate;
    }
  }

  const rateLimiter =
    opts.rateLimiter instanceof DistributedRateLimiter
      ? opts.rateLimiter
      : new DistributedRateLimiter({
          redis: l2,
          ...(opts.rateLimiterOptions || {}),
          now: nowFn
        });

  return new CacheManager({
    l1,
    l2,
    rateLimiter,
    dbRepos: opts.dbRepos || null,
    defaultTtlMs: opts.defaultTtlMs ?? null,
    l1BackfillTtlMs: opts.l1BackfillTtlMs,
    jtiBackfillTtlMs: opts.jtiBackfillTtlMs,
    now: nowFn
  });
}
