import crypto from 'node:crypto';

const DEFAULT_MAX_BUCKETS = 10_000;
const DEFAULT_MAX_LOCKOUT_BUCKETS = 10_000;
const DEFAULT_LOCKOUT_MAX_ATTEMPTS = 5;
const DEFAULT_LOCKOUT_BASE_MS = 60_000;
const DEFAULT_LOCKOUT_MAX_MS = 15 * 60_000;
const DEFAULT_FAILURE_WINDOW_MS = 60 * 60_000;
const MAX_EXPONENT = 20;

export const RATE_LIMIT_PRESETS = Object.freeze({
  login: Object.freeze({ windowMs: 15 * 60_000, limit: 10, keyPrefix: 'rl:login' }),
  api: Object.freeze({ windowMs: 60_000, limit: 120, keyPrefix: 'rl:api' }),
  scan: Object.freeze({ windowMs: 60_000, limit: 10, keyPrefix: 'rl:scan' }),
  ai: Object.freeze({ windowMs: 60_000, limit: 20, keyPrefix: 'rl:ai' }),
  verifyDomain: Object.freeze({ windowMs: 10 * 60_000, limit: 15, keyPrefix: 'rl:domain' })
});

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function validateNonEmptyString(value, name) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new TypeError(`${name} must be a non-empty string`);
  }
  return value;
}

function validateInt(value, fallback, name, min = 0) {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < min) {
    throw new RangeError(`${name} must be a finite number >= ${min}`);
  }
  return Math.floor(value);
}

/**
 * Build standard HTTP rate-limit response headers from a consume() result.
 *
 * @param {{
 *   allowed: boolean,
 *   limit: number,
 *   remaining: number,
 *   resetAtMs: number,
 *   retryAfterSec?: number
 * }} result
 * @returns {Record<string, string>}
 */
export function buildRateLimitHeaders(result) {
  const limit = Math.max(0, Math.floor(Number(result?.limit) || 0));
  const remaining = Math.max(0, Math.floor(Number(result?.remaining) || 0));
  const resetAtMs = Number.isFinite(result?.resetAtMs) ? result.resetAtMs : Date.now();
  const resetEpochSec = Math.max(0, Math.ceil(resetAtMs / 1000));

  const headers = {
    'X-RateLimit-Limit': String(limit),
    'X-RateLimit-Remaining': String(remaining),
    'X-RateLimit-Reset': String(resetEpochSec)
  };

  if (!result?.allowed) {
    const fallbackSec = Math.max(1, Math.ceil((resetAtMs - Date.now()) / 1000));
    const retryAfterSec =
      Number.isFinite(result?.retryAfterSec) && result.retryAfterSec > 0
        ? Math.ceil(result.retryAfterSec)
        : fallbackSec;
    headers['Retry-After'] = String(Math.max(1, retryAfterSec));
  }

  return headers;
}

/**
 * Distributed sliding-window rate limiter & auth brute-force lockout manager.
 * Uses L2 Redis atomic Lua sliding-window when healthy and fails safe to bounded
 * in-memory L1 sliding-window buckets if Redis is unconfigured or unavailable.
 */
export class DistributedRateLimiter {
  #redis;
  #maxBuckets;
  #maxLockoutBuckets;
  #now;
  #memoryBuckets = new Map();
  #authLockouts = new Map();

  /**
   * @param {object} [options={}]
   * @param {import('./redis-cache.js').RedisCacheAdapter|null} [options.redis=null]
   * @param {import('./redis-cache.js').RedisCacheAdapter|null} [options.redisAdapter=null]
   * @param {number} [options.maxBuckets=10000]
   * @param {number} [options.maxLockoutBuckets=10000]
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.#redis = opts.redis || opts.redisAdapter || null;
    this.#maxBuckets = validateInt(opts.maxBuckets, DEFAULT_MAX_BUCKETS, 'maxBuckets', 1);
    this.#maxLockoutBuckets = validateInt(
      opts.maxLockoutBuckets,
      DEFAULT_MAX_LOCKOUT_BUCKETS,
      'maxLockoutBuckets',
      1
    );
    this.#now = typeof opts.now === 'function' ? opts.now : () => Date.now();
  }

  /**
   * Format standard HTTP rate-limit headers.
   *
   * @param {object} result
   * @returns {Record<string, string>}
   */
  buildRateLimitHeaders(result) {
    return buildRateLimitHeaders(result);
  }

  #resolveConsumePolicy(options) {
    if (typeof options === 'string') {
      const preset = RATE_LIMIT_PRESETS[options];
      if (!preset) {
        throw new RangeError(`Unknown rate limit preset "${options}"`);
      }
      return preset;
    }

    const opts = options && typeof options === 'object' ? options : {};
    const preset = typeof opts.preset === 'string' ? RATE_LIMIT_PRESETS[opts.preset] : null;
    if (typeof opts.preset === 'string' && !preset) {
      throw new RangeError(`Unknown rate limit preset "${opts.preset}"`);
    }

    const windowMs = validateInt(
      opts.windowMs ?? preset?.windowMs,
      RATE_LIMIT_PRESETS.api.windowMs,
      'windowMs',
      1
    );
    const limit = validateInt(
      opts.limit ?? preset?.limit,
      RATE_LIMIT_PRESETS.api.limit,
      'limit',
      0
    );
    const keyPrefix =
      typeof opts.keyPrefix === 'string' && opts.keyPrefix.trim()
        ? opts.keyPrefix.trim()
        : preset?.keyPrefix || 'rl:custom';

    return { windowMs, limit, keyPrefix };
  }

  #buildHashedKey(prefix, rawKey) {
    return `${prefix}:${sha256Hex(rawKey)}`;
  }

  #setBoundedMap(map, maxEntries, key, val) {
    if (map.has(key)) {
      map.delete(key);
    } else if (map.size >= maxEntries) {
      const oldestKey = map.keys().next().value;
      if (oldestKey !== undefined) {
        map.delete(oldestKey);
      }
    }
    map.set(key, val);
  }

  #consumeMemory(hashedKey, windowMs, limit, nowMs) {
    const cutoff = nowMs - windowMs;
    const existing = this.#memoryBuckets.get(hashedKey);
    const timestamps = existing ? existing.timestamps.filter((t) => t > cutoff) : [];

    if (timestamps.length < limit) {
      timestamps.push(nowMs);
      // Keep timestamps sorted if caller supplies non-monotonic clock in tests.
      if (timestamps.length > 1 && timestamps[timestamps.length - 1] < timestamps[timestamps.length - 2]) {
        timestamps.sort((a, b) => a - b);
      }
      this.#setBoundedMap(this.#memoryBuckets, this.#maxBuckets, hashedKey, {
        timestamps,
        expiresAtMs: nowMs + windowMs
      });

      const oldest = timestamps[0];
      const resetMs = Math.max(0, oldest + windowMs - nowMs);
      return {
        allowed: true,
        limit,
        remaining: Math.max(0, limit - timestamps.length),
        resetAtMs: nowMs + resetMs,
        retryAfterSec: 0,
        backend: 'memory'
      };
    }

    this.#setBoundedMap(this.#memoryBuckets, this.#maxBuckets, hashedKey, {
      timestamps,
      expiresAtMs: timestamps.length > 0 ? timestamps[timestamps.length - 1] + windowMs : nowMs + windowMs
    });

    const resetMs =
      timestamps.length > 0 ? Math.max(1, timestamps[0] + windowMs - nowMs) : windowMs;
    const retryAfterSec = Math.max(1, Math.ceil(resetMs / 1000));

    return {
      allowed: false,
      limit,
      remaining: 0,
      resetAtMs: nowMs + resetMs,
      retryAfterSec,
      backend: 'memory'
    };
  }

  /**
   * Consume 1 unit from the sliding-window bucket.
   * Uses L2 Redis when healthy; automatically fails safe to L1 memory buckets otherwise.
   *
   * @param {string} bucketKey
   * @param {{ windowMs?: number, limit?: number, keyPrefix?: string, preset?: string }|string} [options={}]
   * @returns {Promise<{
   *   allowed: boolean,
   *   limit: number,
   *   remaining: number,
   *   resetAtMs: number,
   *   retryAfterSec: number,
   *   backend: 'redis'|'memory'
   * }>}
   */
  async consume(bucketKey, options = {}) {
    validateNonEmptyString(bucketKey, 'bucketKey');
    const { windowMs, limit, keyPrefix } = this.#resolveConsumePolicy(options);
    const hashedKey = this.#buildHashedKey(keyPrefix, bucketKey);
    const nowMs = this.#now();

    if (this.#redis && this.#redis.isHealthy()) {
      const redisRes = await this.#redis.evalSlidingWindow(hashedKey, windowMs, limit, nowMs);
      if (redisRes !== null) {
        const retryAfterSec = redisRes.allowed
          ? 0
          : Math.max(1, Math.ceil(Math.max(1, redisRes.resetMs) / 1000));
        return {
          allowed: redisRes.allowed,
          limit: redisRes.limit,
          remaining: redisRes.remaining,
          resetAtMs: redisRes.resetAtMs,
          retryAfterSec,
          backend: 'redis'
        };
      }
    }

    return this.#consumeMemory(hashedKey, windowMs, limit, nowMs);
  }

  #normalizeLockoutRecord(rec) {
    if (!rec || typeof rec !== 'object') return null;
    const failures = Math.max(0, Number(rec.failures) || 0);
    const lockedUntilMs =
      typeof rec.lockedUntilMs === 'number' && Number.isFinite(rec.lockedUntilMs)
        ? rec.lockedUntilMs
        : null;
    const lastFailureAtMs =
      typeof rec.lastFailureAtMs === 'number' && Number.isFinite(rec.lastFailureAtMs)
        ? rec.lastFailureAtMs
        : null;
    const recordTtlMs =
      typeof rec.recordTtlMs === 'number' && Number.isFinite(rec.recordTtlMs) && rec.recordTtlMs > 0
        ? rec.recordTtlMs
        : null;
    return { failures, lockedUntilMs, lastFailureAtMs, recordTtlMs };
  }

  #isLockoutRecordExpired(rec, nowMs, recordTtlMs) {
    const norm = this.#normalizeLockoutRecord(rec);
    if (!norm) return true;
    if (norm.lockedUntilMs !== null && nowMs < norm.lockedUntilMs) {
      return false;
    }
    if (norm.lastFailureAtMs !== null && nowMs - norm.lastFailureAtMs >= recordTtlMs) {
      return true;
    }
    return false;
  }

  #computeLockedUntilMs(failures, maxAttempts, lockoutBaseMs, maxLockoutMs, nowMs) {
    if (failures < maxAttempts) return null;
    const exponent = Math.min(MAX_EXPONENT, failures - maxAttempts);
    const lockoutDurationMs = Math.min(maxLockoutMs, lockoutBaseMs * 2 ** exponent);
    return nowMs + lockoutDurationMs;
  }

  #getUnexpiredLocalLockout(hashedKey, nowMs, explicitRecordTtlMs = null) {
    const raw = this.#authLockouts.get(hashedKey);
    if (!raw) return null;
    const norm = this.#normalizeLockoutRecord(raw);
    const effectiveTtlMs =
      explicitRecordTtlMs !== null
        ? explicitRecordTtlMs
        : (norm?.recordTtlMs ?? Math.max(DEFAULT_FAILURE_WINDOW_MS, DEFAULT_LOCKOUT_MAX_MS));
    if (!norm || this.#isLockoutRecordExpired(norm, nowMs, effectiveTtlMs)) {
      this.#authLockouts.delete(hashedKey);
      return null;
    }
    return { ...norm, recordTtlMs: norm.recordTtlMs ?? effectiveTtlMs };
  }

  async #backfillRedisLockout(hashedKey, record, ttlMs, nowMs) {
    if (!this.#redis || !this.#redis.isHealthy() || typeof this.#redis.set !== 'function') {
      return false;
    }
    const remainingLockMs = record.lockedUntilMs !== null ? Math.max(0, record.lockedUntilMs - nowMs) : 0;
    const remainingWindowMs =
      record.lastFailureAtMs !== null
        ? Math.max(1, record.lastFailureAtMs + ttlMs - nowMs)
        : ttlMs;
    const effectiveTtlMs = Math.max(1, Math.ceil(Math.max(remainingLockMs, remainingWindowMs)));
    try {
      return await this.#redis.set(
        hashedKey,
        {
          failures: record.failures,
          lockedUntilMs: record.lockedUntilMs,
          lastFailureAtMs: record.lastFailureAtMs
        },
        effectiveTtlMs
      );
    } catch {
      return false;
    }
  }

  /**
   * Record a failed authentication attempt with exponential-backoff lockout.
   *
   * @param {string} identityKey
   * @param {object} [options={}]
   * @param {number} [options.maxAttempts=5]
   * @param {number} [options.lockoutBaseMs=60000]
   * @param {number} [options.maxLockoutMs=900000]
   * @param {number} [options.failureWindowMs=3600000]
   * @returns {Promise<{
   *   failures: number,
   *   maxAttempts: number,
   *   attemptsRemaining: number,
   *   locked: boolean,
   *   lockedUntilMs: number|null,
   *   retryAfterSec: number,
   *   backend: 'redis'|'memory'
   * }>}
   */
  async recordAuthFailure(identityKey, options = {}) {
    validateNonEmptyString(identityKey, 'identityKey');
    const opts = options && typeof options === 'object' ? options : {};
    const maxAttempts = validateInt(
      opts.maxAttempts,
      DEFAULT_LOCKOUT_MAX_ATTEMPTS,
      'maxAttempts',
      1
    );
    const lockoutBaseMs = validateInt(
      opts.lockoutBaseMs,
      DEFAULT_LOCKOUT_BASE_MS,
      'lockoutBaseMs',
      1
    );
    const maxLockoutMs = validateInt(
      opts.maxLockoutMs,
      DEFAULT_LOCKOUT_MAX_MS,
      'maxLockoutMs',
      lockoutBaseMs
    );
    const failureWindowMs = validateInt(
      opts.failureWindowMs,
      DEFAULT_FAILURE_WINDOW_MS,
      'failureWindowMs',
      1
    );

    const hashedKey = this.#buildHashedKey('auth:lockout', identityKey);
    const nowMs = this.#now();
    const recordTtlMs = Math.max(failureWindowMs, maxLockoutMs);
    const existingLocal = this.#getUnexpiredLocalLockout(hashedKey, nowMs, recordTtlMs);

    if (this.#redis && this.#redis.isHealthy() && typeof this.#redis.evalAuthFailure === 'function') {
      const redisRes = await this.#redis.evalAuthFailure(hashedKey, {
        maxAttempts,
        lockoutBaseMs,
        maxLockoutMs,
        failureWindowMs,
        nowMs
      });
      if (redisRes !== null) {
        if (existingLocal && existingLocal.failures >= redisRes.failures) {
          const failures = existingLocal.failures + 1;
          let lockedUntilMs = this.#computeLockedUntilMs(
            failures,
            maxAttempts,
            lockoutBaseMs,
            maxLockoutMs,
            nowMs
          );
          if (
            existingLocal.lockedUntilMs !== null &&
            existingLocal.lockedUntilMs > (lockedUntilMs ?? 0)
          ) {
            lockedUntilMs = existingLocal.lockedUntilMs;
          }
          const mergedRecord = {
            failures,
            lockedUntilMs,
            lastFailureAtMs: nowMs,
            recordTtlMs
          };
          this.#setBoundedMap(this.#authLockouts, this.#maxLockoutBuckets, hashedKey, mergedRecord);
          await this.#backfillRedisLockout(hashedKey, mergedRecord, recordTtlMs, nowMs);

          const locked = lockedUntilMs !== null && nowMs < lockedUntilMs;
          const retryAfterSec = locked
            ? Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000))
            : 0;
          return {
            failures,
            maxAttempts,
            attemptsRemaining: Math.max(0, maxAttempts - failures),
            locked,
            lockedUntilMs,
            retryAfterSec,
            backend: 'redis'
          };
        }

        let effectiveLockedUntilMs = redisRes.lockedUntilMs;
        if (
          existingLocal &&
          existingLocal.lockedUntilMs !== null &&
          existingLocal.lockedUntilMs > (effectiveLockedUntilMs ?? 0)
        ) {
          effectiveLockedUntilMs = existingLocal.lockedUntilMs;
        }
        const syncedRecord = {
          failures: redisRes.failures,
          lockedUntilMs: effectiveLockedUntilMs,
          lastFailureAtMs: nowMs,
          recordTtlMs
        };
        this.#setBoundedMap(this.#authLockouts, this.#maxLockoutBuckets, hashedKey, syncedRecord);
        if (effectiveLockedUntilMs !== redisRes.lockedUntilMs) {
          await this.#backfillRedisLockout(hashedKey, syncedRecord, recordTtlMs, nowMs);
        }
        const locked = effectiveLockedUntilMs !== null && nowMs < effectiveLockedUntilMs;
        const retryAfterSec = locked
          ? Math.max(1, Math.ceil((effectiveLockedUntilMs - nowMs) / 1000))
          : 0;
        return {
          failures: redisRes.failures,
          maxAttempts,
          attemptsRemaining: Math.max(0, maxAttempts - redisRes.failures),
          locked,
          lockedUntilMs: effectiveLockedUntilMs,
          retryAfterSec,
          backend: 'redis'
        };
      }
    }

    const prevFailures = existingLocal ? existingLocal.failures : 0;
    const failures = prevFailures + 1;
    let lockedUntilMs = this.#computeLockedUntilMs(
      failures,
      maxAttempts,
      lockoutBaseMs,
      maxLockoutMs,
      nowMs
    );
    if (
      existingLocal &&
      existingLocal.lockedUntilMs !== null &&
      existingLocal.lockedUntilMs > (lockedUntilMs ?? 0)
    ) {
      lockedUntilMs = existingLocal.lockedUntilMs;
    }

    const nextRecord = {
      failures,
      lockedUntilMs,
      lastFailureAtMs: nowMs,
      recordTtlMs
    };

    this.#setBoundedMap(this.#authLockouts, this.#maxLockoutBuckets, hashedKey, nextRecord);

    const locked = lockedUntilMs !== null && nowMs < lockedUntilMs;
    const retryAfterSec = locked
      ? Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000))
      : 0;

    return {
      failures,
      maxAttempts,
      attemptsRemaining: Math.max(0, maxAttempts - failures),
      locked,
      lockedUntilMs,
      retryAfterSec,
      backend: 'memory'
    };
  }

  /**
   * Check whether an identity is currently locked out due to failed authentication attempts.
   *
   * @param {string} identityKey
   * @param {object} [options={}]
   * @param {number} [options.failureWindowMs=3600000]
   * @param {number} [options.maxLockoutMs=900000]
   * @returns {Promise<{
   *   locked: boolean,
   *   failures: number,
   *   lockedUntilMs: number|null,
   *   retryAfterSec: number,
   *   backend: 'redis'|'memory'
   * }>}
   */
  async checkAuthLockout(identityKey, options = {}) {
    validateNonEmptyString(identityKey, 'identityKey');
    const opts = options && typeof options === 'object' ? options : {};
    const hasExplicitTtl =
      (opts.failureWindowMs !== undefined && opts.failureWindowMs !== null) ||
      (opts.maxLockoutMs !== undefined && opts.maxLockoutMs !== null);
    const failureWindowMs = validateInt(
      opts.failureWindowMs,
      DEFAULT_FAILURE_WINDOW_MS,
      'failureWindowMs',
      1
    );
    const maxLockoutMs = validateInt(
      opts.maxLockoutMs,
      DEFAULT_LOCKOUT_MAX_MS,
      'maxLockoutMs',
      1
    );
    const explicitTtlMs = hasExplicitTtl ? Math.max(failureWindowMs, maxLockoutMs) : null;
    const defaultTtlMs = Math.max(failureWindowMs, maxLockoutMs);

    const hashedKey = this.#buildHashedKey('auth:lockout', identityKey);
    const nowMs = this.#now();

    let backend = 'memory';
    let redisRecord = null;

    if (this.#redis && this.#redis.isHealthy()) {
      const errorsBefore = this.#redis.stats().errors;
      const fromRedis = await this.#redis.get(hashedKey);
      const errorsAfter = this.#redis.stats().errors;
      if (errorsAfter === errorsBefore) {
        backend = 'redis';
        redisRecord = this.#normalizeLockoutRecord(fromRedis);
      }
    }

    const localRecord = this.#getUnexpiredLocalLockout(hashedKey, nowMs, explicitTtlMs);
    let record = backend === 'redis' ? redisRecord : localRecord;

    if (backend === 'redis' && localRecord) {
      const localLocked = localRecord.lockedUntilMs !== null && nowMs < localRecord.lockedUntilMs;
      const redisLocked =
        redisRecord !== null &&
        redisRecord.lockedUntilMs !== null &&
        nowMs < redisRecord.lockedUntilMs;
      const localHasMoreFailures =
        !redisRecord || localRecord.failures > redisRecord.failures;
      const localHasLongerLock =
        localLocked &&
        (!redisLocked ||
          localRecord.lockedUntilMs > (redisRecord?.lockedUntilMs ?? 0));

      if (localHasMoreFailures || localHasLongerLock) {
        const mergedRecord = {
          failures: Math.max(redisRecord?.failures ?? 0, localRecord.failures),
          lockedUntilMs:
            redisRecord?.lockedUntilMs !== null && redisRecord?.lockedUntilMs !== undefined
              ? (localRecord.lockedUntilMs !== null
                  ? Math.max(redisRecord.lockedUntilMs, localRecord.lockedUntilMs)
                  : redisRecord.lockedUntilMs)
              : localRecord.lockedUntilMs,
          lastFailureAtMs:
            redisRecord?.lastFailureAtMs !== null && redisRecord?.lastFailureAtMs !== undefined
              ? (localRecord.lastFailureAtMs !== null
                  ? Math.max(redisRecord.lastFailureAtMs, localRecord.lastFailureAtMs)
                  : redisRecord.lastFailureAtMs)
              : (localRecord.lastFailureAtMs ?? nowMs),
          recordTtlMs: localRecord.recordTtlMs ?? defaultTtlMs
        };
        record = mergedRecord;
        this.#setBoundedMap(this.#authLockouts, this.#maxLockoutBuckets, hashedKey, mergedRecord);
        await this.#backfillRedisLockout(
          hashedKey,
          mergedRecord,
          mergedRecord.recordTtlMs,
          nowMs
        );
      }
    }

    if (!record) {
      return {
        locked: false,
        failures: 0,
        lockedUntilMs: null,
        retryAfterSec: 0,
        backend
      };
    }

    const failures = Math.max(0, Number(record.failures) || 0);
    const lockedUntilMs =
      typeof record.lockedUntilMs === 'number' && Number.isFinite(record.lockedUntilMs)
        ? record.lockedUntilMs
        : null;

    if (lockedUntilMs !== null && nowMs < lockedUntilMs) {
      return {
        locked: true,
        failures,
        lockedUntilMs,
        retryAfterSec: Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000)),
        backend
      };
    }

    return {
      locked: false,
      failures,
      lockedUntilMs: null,
      retryAfterSec: 0,
      backend
    };
  }

  /**
   * Clear recorded auth failures and lockout state for an identity (e.g. after valid login).
   *
   * @param {string} identityKey
   * @returns {Promise<boolean>}
   */
  async clearAuthFailures(identityKey) {
    validateNonEmptyString(identityKey, 'identityKey');
    const hashedKey = this.#buildHashedKey('auth:lockout', identityKey);

    this.#authLockouts.delete(hashedKey);
    if (this.#redis && this.#redis.isConfigured()) {
      await this.#redis.del(hashedKey);
    }
    return true;
  }

  /**
   * Telemetry snapshot of in-memory fallback buckets.
   *
   * @returns {{ memoryBuckets: number, authLockouts: number, maxBuckets: number, redisHealthy: boolean }}
   */
  stats() {
    return {
      memoryBuckets: this.#memoryBuckets.size,
      authLockouts: this.#authLockouts.size,
      maxBuckets: this.#maxBuckets,
      redisHealthy: Boolean(this.#redis && this.#redis.isHealthy())
    };
  }
}
