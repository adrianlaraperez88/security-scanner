import crypto from 'node:crypto';
import { URL } from 'node:url';

const DEFAULT_KEY_PREFIX = 'secscan:v1:';
const DEFAULT_CONNECT_TIMEOUT_MS = 3000;
const DEFAULT_COMMAND_TIMEOUT_MS = 2000;
const DEFAULT_FAILURE_THRESHOLD = 3;
const DEFAULT_COOLDOWN_MS = 30_000;
const DEFAULT_SCAN_COUNT = 100;
const DEFAULT_MAX_SCAN_ITERATIONS = 1000;
const DELETE_BATCH_SIZE = 100;

/**
 * Atomic sliding-window rate limiter implemented with a Redis sorted set.
 * Returns { allowed (0|1), remaining, resetMs, count }.
 */
export const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)

if count < limit then
  redis.call('ZADD', key, now, member)
  redis.call('PEXPIRE', key, window)
  count = count + 1
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local resetMs = window
  if oldest[2] ~= nil then
    resetMs = math.max(0, (tonumber(oldest[2]) + window) - now)
  end
  return { 1, math.max(0, limit - count), resetMs, count }
else
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local resetMs = window
  if oldest[2] ~= nil then
    resetMs = math.max(0, (tonumber(oldest[2]) + window) - now)
  end
  redis.call('PEXPIRE', key, math.max(1, resetMs))
  return { 0, 0, resetMs, count }
end
`.trim();

/**
 * Atomic auth-failure counter & exponential lockout script executed via Redis EVAL.
 * Reads existing JSON record, increments failure count (resetting if failureWindow expired
 * and not actively locked), computes exponential lockout if failures >= maxAttempts,
 * persists updated JSON with PEXPIRE, and returns tagged array:
 * { 'AUTH_LOCKOUT_V1', failures, lockedUntilMsOrNeg1, locked (0|1), retryAfterSec }.
 */
export const AUTH_FAILURE_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local maxAttempts = tonumber(ARGV[2])
local lockoutBaseMs = tonumber(ARGV[3])
local maxLockoutMs = tonumber(ARGV[4])
local recordTtlMs = tonumber(ARGV[5])

local raw = redis.call('GET', key)
local prevFailures = 0
local prevLockedUntil = nil
local lastFailureAtMs = nil

if raw and raw ~= '' then
  local ok, decoded = pcall(cjson.decode, raw)
  if ok and type(decoded) == 'table' then
    prevFailures = tonumber(decoded.failures) or 0
    if decoded.lockedUntilMs ~= nil and decoded.lockedUntilMs ~= cjson.null then
      prevLockedUntil = tonumber(decoded.lockedUntilMs)
    end
    if decoded.lastFailureAtMs ~= nil and decoded.lastFailureAtMs ~= cjson.null then
      lastFailureAtMs = tonumber(decoded.lastFailureAtMs)
    end
  end
end

if lastFailureAtMs ~= nil and (now - lastFailureAtMs) >= recordTtlMs and (prevLockedUntil == nil or now >= prevLockedUntil) then
  prevFailures = 0
end

local failures = prevFailures + 1
local lockedUntilMs = nil
if failures >= maxAttempts then
  local exponent = math.min(20, failures - maxAttempts)
  local lockoutDurationMs = math.min(maxLockoutMs, lockoutBaseMs * (2 ^ exponent))
  lockedUntilMs = now + lockoutDurationMs
end

local payload = {
  failures = failures,
  lastFailureAtMs = now
}
if lockedUntilMs ~= nil then
  payload.lockedUntilMs = lockedUntilMs
else
  payload.lockedUntilMs = cjson.null
end

redis.call('SET', key, cjson.encode(payload))
redis.call('PEXPIRE', key, recordTtlMs)

local locked = 0
local retryAfterSec = 0
if lockedUntilMs ~= nil and now < lockedUntilMs then
  locked = 1
  retryAfterSec = math.max(1, math.ceil((lockedUntilMs - now) / 1000))
end

return { 'AUTH_LOCKOUT_V1', failures, lockedUntilMs or -1, locked, retryAfterSec }
`.trim();

/**
 * Redact embedded userinfo/passwords from Redis URLs and error messages.
 *
 * @param {string} text
 * @param {string[]} [secretsToMask=[]]
 * @returns {string}
 */
export function redactRedisCredentials(text, secretsToMask = []) {
  let out = String(text ?? '');
  out = out.replace(/((?:redis|rediss):\/\/)([^\s/@]+)@/gi, '$1[REDACTED]@');
  out = out.replace(/(password[=:\s]+)([^\s,;]+)/gi, '$1[REDACTED]');
  for (const secret of secretsToMask) {
    if (typeof secret === 'string' && secret.length >= 3) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  return out;
}

function escapeRedisGlob(value) {
  return value.replace(/([*?[\]\\])/g, '\\$1');
}

function validatePositiveInt(value, fallback, name, min = 1) {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < min) {
    throw new RangeError(`${name} must be a finite number >= ${min}`);
  }
  return Math.floor(value);
}

function validateAndParseRedisUrl(rawUrl) {
  if (rawUrl === undefined || rawUrl === null) return null;
  if (typeof rawUrl !== 'string') {
    throw new TypeError('redisUrl must be a string or null');
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid Redis URL: ${redactRedisCredentials(trimmed)}`);
  }

  if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
    throw new Error(
      `Unsupported Redis URL protocol "${parsed.protocol}"; expected redis: or rediss:`
    );
  }

  const secrets = [];
  if (parsed.password) {
    secrets.push(parsed.password);
    try {
      const decoded = decodeURIComponent(parsed.password);
      if (decoded !== parsed.password) secrets.push(decoded);
    } catch {
      // ignore malformed percent encoding
    }
  }
  if (parsed.username) {
    secrets.push(parsed.username);
  }

  return {
    rawUrl: trimmed,
    redactedUrl: redactRedisCredentials(trimmed, secrets),
    isTls: parsed.protocol === 'rediss:',
    hostname: parsed.hostname,
    secrets
  };
}

/**
 * L2 Redis cache and atomic Lua execution adapter with built-in circuit breaker,
 * strict credential redaction, rediss:// TLS auto-detection, and non-blocking SCAN.
 */
export class RedisCacheAdapter {
  #client = null;
  #injectedClient = false;
  #redisModuleLoader;
  #redisUrlInfo = null;
  #keyPrefix;
  #connectTimeoutMs;
  #commandTimeoutMs;
  #failureThreshold;
  #cooldownMs;
  #scanCount;
  #maxScanIterations;
  #tlsOption;
  #now;
  #logger;

  #connected = false;
  #closed = false;
  #connectingPromise = null;

  #circuitState = 'closed';
  #consecutiveFailures = 0;
  #openedAt = null;
  #halfOpenProbeInFlight = false;

  #hits = 0;
  #misses = 0;
  #errors = 0;
  #lastError = null;
  #keyMutexes = new Map();
  #supportsAuthFailureLua = null;

  /**
   * @param {object} [options={}]
   * @param {object|null} [options.client=null] Optional pre-constructed/mock Redis client
   * @param {() => Promise<unknown>} [options.redisModuleLoader] Optional dynamic loader for ioredis
   * @param {string|null} [options.redisUrl] Redis connection string (defaults to process.env.REDIS_URL)
   * @param {string} [options.keyPrefix='secscan:v1:']
   * @param {number} [options.connectTimeoutMs=3000]
   * @param {number} [options.commandTimeoutMs=2000]
   * @param {number} [options.failureThreshold=3]
   * @param {number} [options.cooldownMs=30000]
   * @param {number} [options.scanCount=100]
   * @param {number} [options.maxScanIterations=1000]
   * @param {object} [options.tls]
   * @param {() => number} [options.now]
   * @param {{ warn?: Function, error?: Function }} [options.logger]
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};

    const hasExplicitUrl = Object.prototype.hasOwnProperty.call(opts, 'redisUrl');
    if (opts.client) {
      this.#client = opts.client;
      this.#injectedClient = true;
      this.#connected =
        opts.client.status === undefined ||
        opts.client.status === 'ready' ||
        opts.client.status === 'connect';
      this.#attachClientListeners(this.#client);
    } else {
      const rawUrl = hasExplicitUrl ? opts.redisUrl : (process.env.REDIS_URL || null);
      this.#redisUrlInfo = validateAndParseRedisUrl(rawUrl);
    }

    this.#redisModuleLoader =
      typeof opts.redisModuleLoader === 'function'
        ? opts.redisModuleLoader
        : () => import('ioredis');

    if (opts.keyPrefix !== undefined && typeof opts.keyPrefix !== 'string') {
      throw new TypeError('keyPrefix must be a string');
    }
    const prefix = opts.keyPrefix ?? DEFAULT_KEY_PREFIX;
    if (/[\u0000-\u001f\u007f]/.test(prefix) || prefix.length > 128) {
      throw new RangeError('keyPrefix contains invalid characters or exceeds 128 chars');
    }
    this.#keyPrefix = prefix;

    this.#connectTimeoutMs = validatePositiveInt(
      opts.connectTimeoutMs,
      DEFAULT_CONNECT_TIMEOUT_MS,
      'connectTimeoutMs',
      1
    );
    this.#commandTimeoutMs = validatePositiveInt(
      opts.commandTimeoutMs,
      DEFAULT_COMMAND_TIMEOUT_MS,
      'commandTimeoutMs',
      1
    );
    this.#failureThreshold = validatePositiveInt(
      opts.failureThreshold,
      DEFAULT_FAILURE_THRESHOLD,
      'failureThreshold',
      1
    );
    this.#cooldownMs = validatePositiveInt(
      opts.cooldownMs,
      DEFAULT_COOLDOWN_MS,
      'cooldownMs',
      1
    );
    this.#scanCount = validatePositiveInt(opts.scanCount, DEFAULT_SCAN_COUNT, 'scanCount', 1);
    this.#maxScanIterations = validatePositiveInt(
      opts.maxScanIterations,
      DEFAULT_MAX_SCAN_ITERATIONS,
      'maxScanIterations',
      1
    );

    this.#tlsOption = opts.tls && typeof opts.tls === 'object' ? { ...opts.tls } : null;
    this.#now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this.#logger = opts.logger && typeof opts.logger === 'object' ? opts.logger : null;
  }

  /**
   * @returns {boolean}
   */
  isConfigured() {
    return Boolean(this.#injectedClient || this.#redisUrlInfo);
  }

  #sanitizeErrorMessage(err) {
    const raw = err instanceof Error ? err.message : String(err ?? 'Unknown Redis error');
    return redactRedisCredentials(raw, this.#redisUrlInfo?.secrets || []);
  }

  #attachClientListeners(client) {
    if (!client || typeof client.on !== 'function') return;
    client.on('error', (err) => {
      this.#recordFailure(err, false);
    });
    client.on('ready', () => {
      this.#connected = true;
    });
    client.on('end', () => {
      this.#connected = false;
    });
    client.on('close', () => {
      this.#connected = false;
    });
  }

  #getEffectiveCircuitState() {
    if (this.#circuitState === 'open') {
      if (this.#openedAt !== null && this.#now() - this.#openedAt >= this.#cooldownMs) {
        this.#circuitState = 'half-open';
        return 'half-open';
      }
      return 'open';
    }
    return this.#circuitState;
  }

  #recordSuccess() {
    this.#consecutiveFailures = 0;
    this.#circuitState = 'closed';
    this.#openedAt = null;
    this.#halfOpenProbeInFlight = false;
  }

  #recordFailure(err, countTowardThreshold = true) {
    const safeMsg = this.#sanitizeErrorMessage(err);
    this.#errors++;
    this.#lastError = safeMsg;
    this.#halfOpenProbeInFlight = false;

    if (this.#logger && typeof this.#logger.warn === 'function') {
      this.#logger.warn(`[RedisCacheAdapter] ${safeMsg}`);
    }

    if (!countTowardThreshold) return;

    if (this.#circuitState === 'half-open') {
      this.#consecutiveFailures++;
      this.#circuitState = 'open';
      this.#openedAt = this.#now();
      return;
    }

    this.#consecutiveFailures++;
    if (this.#consecutiveFailures >= this.#failureThreshold) {
      this.#circuitState = 'open';
      this.#openedAt = this.#now();
    }
  }

  #withTimeout(promise, timeoutMs, label = 'Redis command') {
    let timer = null;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`${label} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }
    });

    const guarded = Promise.resolve(promise);
    // Prevent unhandled rejections if timeout wins first.
    guarded.catch(() => {});

    return Promise.race([guarded, timeoutPromise]).finally(() => {
      if (timer) {
        clearTimeout(timer);
      }
    });
  }

  #prefixKey(key) {
    return `${this.#keyPrefix}${key}`;
  }

  /**
   * Lazily instantiate and connect the Redis client (or connect an injected client).
   *
   * @param {{ resetCircuitOnConnect?: boolean }} [options={}]
   * @returns {Promise<boolean>} True if connected and ready
   */
  async connect({ resetCircuitOnConnect = true } = {}) {
    if (this.#closed || !this.isConfigured()) {
      return false;
    }

    if (this.#connectingPromise) {
      return this.#connectingPromise;
    }

    this.#connectingPromise = (async () => {
      try {
        if (
          !this.#injectedClient &&
          this.#client &&
          (this.#client.status === 'end' || this.#client.status === 'close')
        ) {
          this.#client = null;
        }

        if (!this.#client && this.#redisUrlInfo) {
          const mod = await this.#redisModuleLoader();
          const RedisCtor = mod?.default?.default || mod?.default || mod?.Redis || mod;
          if (typeof RedisCtor !== 'function') {
            throw new Error('Failed to resolve ioredis constructor');
          }

          const redisOpts = {
            connectTimeout: this.#connectTimeoutMs,
            commandTimeout: this.#commandTimeoutMs,
            lazyConnect: true,
            maxRetriesPerRequest: 1,
            enableOfflineQueue: false,
            retryStrategy: null
          };

          if (this.#redisUrlInfo.isTls) {
            redisOpts.tls = this.#tlsOption
              ? { ...this.#tlsOption }
              : {
                  servername: this.#redisUrlInfo.hostname,
                  minVersion: 'TLSv1.2'
                };
          } else if (this.#tlsOption) {
            redisOpts.tls = { ...this.#tlsOption };
          }

          this.#client = new RedisCtor(this.#redisUrlInfo.rawUrl, redisOpts);
          this.#attachClientListeners(this.#client);
        }

        if (this.#client && typeof this.#client.connect === 'function') {
          const status = this.#client.status;
          if (status !== 'ready' && status !== 'connect') {
            await this.#withTimeout(
              this.#client.connect(),
              this.#connectTimeoutMs,
              'Redis connect'
            );
          }
        }

        this.#connected = true;
        if (resetCircuitOnConnect) {
          this.#recordSuccess();
        }
        return true;
      } catch (err) {
        this.#connected = false;
        this.#recordFailure(err);
        return false;
      } finally {
        this.#connectingPromise = null;
      }
    })();

    return this.#connectingPromise;
  }

  /**
   * Check whether Redis is configured, connected, and circuit is not open.
   * Returns true in 'half-open' (when no probe is already active) so recovery probes can proceed.
   *
   * @returns {boolean}
   */
  isHealthy() {
    if (this.#closed || !this.isConfigured()) {
      return false;
    }

    const state = this.#getEffectiveCircuitState();
    if (state === 'open') {
      return false;
    }
    if (state === 'half-open') {
      return !this.#halfOpenProbeInFlight;
    }

    if (this.#injectedClient) {
      if (this.#client?.status !== undefined) {
        return this.#client.status === 'ready' || this.#client.status === 'connect';
      }
      return this.#connected;
    }

    return Boolean(this.#connected && this.#client?.status === 'ready');
  }

  async #exec(opFn, { allowReconnect = true } = {}) {
    if (this.#closed || !this.isConfigured()) {
      return { ok: false, value: undefined };
    }

    const state = this.#getEffectiveCircuitState();
    if (state === 'open') {
      return { ok: false, value: undefined };
    }

    let acquiredHalfOpen = false;
    if (state === 'half-open') {
      if (this.#halfOpenProbeInFlight) {
        return { ok: false, value: undefined };
      }
      this.#halfOpenProbeInFlight = true;
      acquiredHalfOpen = true;
    }

    try {
      if (!this.#client || (!this.#injectedClient && this.#client.status !== 'ready')) {
        if (!allowReconnect) {
          if (acquiredHalfOpen) this.#halfOpenProbeInFlight = false;
          return { ok: false, value: undefined };
        }
        const ok = await this.connect({ resetCircuitOnConnect: !acquiredHalfOpen });
        if (!ok || !this.#client) {
          return { ok: false, value: undefined };
        }
      }

      const value = await this.#withTimeout(opFn(this.#client), this.#commandTimeoutMs);
      this.#recordSuccess();
      return { ok: true, value };
    } catch (err) {
      this.#recordFailure(err);
      return { ok: false, value: undefined };
    } finally {
      if (acquiredHalfOpen) {
        this.#halfOpenProbeInFlight = false;
      }
    }
  }

  /**
   * Retrieve and JSON-parse a cached value from Redis.
   * Fails open (returns undefined) on miss, error, or open circuit.
   *
   * @param {string} key
   * @returns {Promise<unknown>}
   */
  async get(key) {
    if (typeof key !== 'string' || key.length === 0) {
      this.#misses++;
      return undefined;
    }

    const fullKey = this.#prefixKey(key);
    const res = await this.#exec((client) => client.get(fullKey));
    if (!res.ok || res.value === null || res.value === undefined) {
      this.#misses++;
      return undefined;
    }

    try {
      const parsed = typeof res.value === 'string' ? JSON.parse(res.value) : res.value;
      this.#hits++;
      return parsed;
    } catch (err) {
      this.#misses++;
      this.#recordFailure(err, false);
      return undefined;
    }
  }

  /**
   * JSON-serialize and store a value in Redis with optional millisecond TTL.
   *
   * @param {string} key
   * @param {unknown} value
   * @param {number|null} [ttlMs=null]
   * @returns {Promise<boolean>}
   */
  async set(key, value, ttlMs = null) {
    if (typeof key !== 'string' || key.length === 0 || value === undefined) {
      return false;
    }

    let serialized;
    try {
      serialized = JSON.stringify(value);
    } catch (err) {
      this.#recordFailure(err, false);
      return false;
    }
    if (typeof serialized !== 'string') {
      return false;
    }

    let pxMs = null;
    if (ttlMs !== null && ttlMs !== undefined) {
      if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs)) {
        throw new RangeError('ttlMs must be a finite number or null');
      }
      if (ttlMs <= 0) {
        await this.del(key);
        return false;
      }
      pxMs = Math.ceil(ttlMs);
    }

    const fullKey = this.#prefixKey(key);
    const res = await this.#exec((client) =>
      pxMs !== null ? client.set(fullKey, serialized, 'PX', pxMs) : client.set(fullKey, serialized)
    );
    return res.ok;
  }

  /**
   * Delete a single key from Redis.
   *
   * @param {string} key
   * @returns {Promise<number>}
   */
  async del(key) {
    if (typeof key !== 'string' || key.length === 0) {
      return 0;
    }
    const fullKey = this.#prefixKey(key);
    const res = await this.#exec((client) => client.del(fullKey));
    return res.ok ? Number(res.value) || 0 : 0;
  }

  /**
   * Delete all keys matching prefix using non-blocking cursor SCAN (never KEYS *).
   *
   * @param {string} prefix
   * @returns {Promise<number>}
   */
  async deleteByPrefix(prefix) {
    if (typeof prefix !== 'string' || prefix.length === 0) {
      return 0;
    }
    if (this.#closed || !this.isConfigured()) {
      return 0;
    }

    const pattern = `${escapeRedisGlob(this.#prefixKey(prefix))}*`;
    let cursor = '0';
    let deleted = 0;
    let iterations = 0;

    do {
      if (++iterations > this.#maxScanIterations) {
        break;
      }

      const scanRes = await this.#exec((client) =>
        client.scan(cursor, 'MATCH', pattern, 'COUNT', this.#scanCount)
      );
      if (!scanRes.ok || !Array.isArray(scanRes.value) || scanRes.value.length < 2) {
        break;
      }

      cursor = String(scanRes.value[0]);
      const keys = Array.isArray(scanRes.value[1]) ? scanRes.value[1] : [];

      for (let i = 0; i < keys.length; i += DELETE_BATCH_SIZE) {
        const batch = keys.slice(i, i + DELETE_BATCH_SIZE);
        if (batch.length === 0) continue;
        const delRes = await this.#exec((client) =>
          typeof client.unlink === 'function' ? client.unlink(...batch) : client.del(...batch)
        );
        if (!delRes.ok) {
          return deleted;
        }
        deleted += Number(delRes.value) || 0;
      }
    } while (cursor !== '0');

    return deleted;
  }

  /**
   * Execute the atomic Lua sliding-window rate-limit script on Redis.
   * Returns null if Redis is unconfigured, unhealthy, or circuit-open so caller can fail safe to L1.
   *
   * @param {string} key
   * @param {number} windowMs
   * @param {number} limit
   * @param {number} [nowMs=this.#now()]
   * @returns {Promise<{
   *   allowed: boolean,
   *   limit: number,
   *   remaining: number,
   *   resetMs: number,
   *   resetAtMs: number,
   *   count: number
   * }|null>}
   */
  async evalSlidingWindow(key, windowMs, limit, nowMs = this.#now()) {
    if (typeof key !== 'string' || key.length === 0) {
      throw new TypeError('Rate limit key must be a non-empty string');
    }
    if (typeof windowMs !== 'number' || !Number.isFinite(windowMs) || windowMs <= 0) {
      throw new RangeError('windowMs must be a positive finite number');
    }
    if (typeof limit !== 'number' || !Number.isFinite(limit) || limit < 0) {
      throw new RangeError('limit must be a non-negative finite number');
    }
    if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
      throw new RangeError('nowMs must be a finite number');
    }

    const win = Math.floor(windowMs);
    const lim = Math.floor(limit);
    const now = Math.floor(nowMs);
    const fullKey = this.#prefixKey(key);
    const member = `${now}:${crypto.randomBytes(6).toString('hex')}`;

    const res = await this.#exec((client) => {
      if (typeof client.eval !== 'function') {
        throw new Error('Redis client does not support eval()');
      }
      return client.eval(
        SLIDING_WINDOW_LUA,
        1,
        fullKey,
        String(now),
        String(win),
        String(lim),
        member
      );
    });

    if (!res.ok || !Array.isArray(res.value) || res.value.length < 3) {
      return null;
    }

    const allowedNum = Number(res.value[0]);
    const remainingNum = Math.max(0, Number(res.value[1]) || 0);
    const resetMsNum = Math.max(0, Number(res.value[2]) || 0);
    const countNum = Math.max(0, Number(res.value[3]) || 0);

    return {
      allowed: allowedNum === 1,
      limit: lim,
      remaining: remainingNum,
      resetMs: resetMsNum,
      resetAtMs: now + resetMsNum,
      count: countNum
    };
  }

  async #withKeyMutex(key, fn) {
    const prev = this.#keyMutexes.get(key) || Promise.resolve();
    let release;
    const next = new Promise((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => next, () => next);
    this.#keyMutexes.set(key, tail);
    try {
      await prev;
      return await fn();
    } finally {
      release();
      if (this.#keyMutexes.get(key) === tail) {
        this.#keyMutexes.delete(key);
      }
    }
  }

  /**
   * Atomically increment auth failure count and compute exponential-backoff lockout.
   * Uses atomic Lua EVAL on Redis (or safe per-key async mutex fallback if mock client
   * lacks EVAL or only stubs sliding-window EVAL).
   * Returns null if Redis is unconfigured, unhealthy, or fails so caller can fall back to L1.
   *
   * @param {string} key
   * @param {object} [options={}]
   * @param {number} [options.maxAttempts=5]
   * @param {number} [options.lockoutBaseMs=60000]
   * @param {number} [options.maxLockoutMs=900000]
   * @param {number} [options.failureWindowMs=3600000]
   * @param {number} [options.nowMs=this.#now()]
   * @returns {Promise<{
   *   failures: number,
   *   lockedUntilMs: number|null,
   *   locked: boolean,
   *   retryAfterSec: number
   * }|null>}
   */
  async evalAuthFailure(key, options = {}) {
    if (typeof key !== 'string' || key.length === 0) {
      throw new TypeError('Auth lockout key must be a non-empty string');
    }
    const opts = options && typeof options === 'object' ? options : {};
    const maxAttempts = validatePositiveInt(opts.maxAttempts, 5, 'maxAttempts', 1);
    const lockoutBaseMs = validatePositiveInt(opts.lockoutBaseMs, 60_000, 'lockoutBaseMs', 1);
    const maxLockoutMs = validatePositiveInt(
      opts.maxLockoutMs,
      Math.max(lockoutBaseMs, 15 * 60_000),
      'maxLockoutMs',
      lockoutBaseMs
    );
    const failureWindowMs = validatePositiveInt(opts.failureWindowMs, 60 * 60_000, 'failureWindowMs', 1);
    const nowRaw = opts.nowMs === undefined ? this.#now() : opts.nowMs;
    if (typeof nowRaw !== 'number' || !Number.isFinite(nowRaw)) {
      throw new RangeError('nowMs must be a finite number');
    }
    const now = Math.floor(nowRaw);
    const recordTtlMs = Math.max(failureWindowMs, maxLockoutMs);
    const fullKey = this.#prefixKey(key);

    if (this.#supportsAuthFailureLua !== false) {
      const evalRes = await this.#exec((client) => {
        if (typeof client.eval !== 'function') {
          return { __authFailureFallback: 'no_eval' };
        }
        return client.eval(
          AUTH_FAILURE_LUA,
          1,
          fullKey,
          String(now),
          String(maxAttempts),
          String(lockoutBaseMs),
          String(maxLockoutMs),
          String(recordTtlMs)
        );
      });

      if (!evalRes.ok) {
        return null;
      }

      const val = evalRes.value;
      if (val && typeof val === 'object' && val.__authFailureFallback === 'no_eval') {
        this.#supportsAuthFailureLua = false;
      } else if (Array.isArray(val) && val[0] === 'AUTH_LOCKOUT_V1') {
        this.#supportsAuthFailureLua = true;
        const failures = Math.max(1, Number(val[1]) || 1);
        const rawLockedUntil = Number(val[2]);
        const lockedUntilMs = Number.isFinite(rawLockedUntil) && rawLockedUntil > 0 ? rawLockedUntil : null;
        const locked = Number(val[3]) === 1 || (lockedUntilMs !== null && now < lockedUntilMs);
        const retryAfterSec = locked
          ? Math.max(1, Number(val[4]) || Math.ceil((lockedUntilMs - now) / 1000))
          : 0;
        return { failures, lockedUntilMs, locked, retryAfterSec };
      } else if (val && !Array.isArray(val) && typeof val === 'object' && Number.isFinite(Number(val.failures))) {
        this.#supportsAuthFailureLua = true;
        const failures = Math.max(1, Number(val.failures));
        const lockedUntilMs =
          typeof val.lockedUntilMs === 'number' && Number.isFinite(val.lockedUntilMs)
            ? val.lockedUntilMs
            : null;
        const locked = Boolean(val.locked) || (lockedUntilMs !== null && now < lockedUntilMs);
        const retryAfterSec = locked
          ? Math.max(1, Number(val.retryAfterSec) || Math.ceil((lockedUntilMs - now) / 1000))
          : 0;
        return { failures, lockedUntilMs, locked, retryAfterSec };
      } else {
        this.#supportsAuthFailureLua = false;
      }
    }

    return this.#withKeyMutex(fullKey, async () => {
      const getRes = await this.#exec((client) => client.get(fullKey));
      if (!getRes.ok) {
        return null;
      }

      let current = null;
      if (getRes.value !== null && getRes.value !== undefined) {
        try {
          current = typeof getRes.value === 'string' ? JSON.parse(getRes.value) : getRes.value;
        } catch {
          current = null;
        }
      }

      let prevFailures = Number(current?.failures) || 0;
      const prevLockedUntil =
        typeof current?.lockedUntilMs === 'number' && Number.isFinite(current.lockedUntilMs)
          ? current.lockedUntilMs
          : null;
      const lastFailureAtMs =
        typeof current?.lastFailureAtMs === 'number' && Number.isFinite(current.lastFailureAtMs)
          ? current.lastFailureAtMs
          : null;

      if (
        lastFailureAtMs !== null &&
        now - lastFailureAtMs >= recordTtlMs &&
        (prevLockedUntil === null || now >= prevLockedUntil)
      ) {
        prevFailures = 0;
      }

      const failures = prevFailures + 1;
      let lockedUntilMs = null;
      if (failures >= maxAttempts) {
        const exponent = Math.min(20, failures - maxAttempts);
        const lockoutDurationMs = Math.min(maxLockoutMs, lockoutBaseMs * 2 ** exponent);
        lockedUntilMs = now + lockoutDurationMs;
      }

      const nextRecord = {
        failures,
        lockedUntilMs,
        lastFailureAtMs: now
      };
      const serialized = JSON.stringify(nextRecord);
      const setRes = await this.#exec((client) => client.set(fullKey, serialized, 'PX', recordTtlMs));
      if (!setRes.ok) {
        return null;
      }

      const locked = lockedUntilMs !== null && now < lockedUntilMs;
      const retryAfterSec = locked
        ? Math.max(1, Math.ceil((lockedUntilMs - now) / 1000))
        : 0;
      return { failures, lockedUntilMs, locked, retryAfterSec };
    });
  }

  /**
   * Ping Redis through the circuit breaker.
   *
   * @returns {Promise<boolean>}
   */
  async ping() {
    const res = await this.#exec((client) => client.ping());
    if (!res.ok) return false;
    if (typeof res.value === 'string') {
      return res.value.toUpperCase() === 'PONG' || res.value.toUpperCase() === 'OK';
    }
    return Boolean(res.value);
  }

  /**
   * Return sanitized adapter telemetry and circuit breaker state.
   *
   * @returns {{
   *   configured: boolean,
   *   connected: boolean,
   *   healthy: boolean,
   *   circuitState: 'closed'|'open'|'half-open',
   *   consecutiveFailures: number,
   *   failureThreshold: number,
   *   cooldownMs: number,
   *   hits: number,
   *   misses: number,
   *   errors: number,
   *   lastError: string|null,
   *   tls: boolean
   * }}
   */
  stats() {
    const circuitState = this.#getEffectiveCircuitState();
    return {
      configured: this.isConfigured(),
      connected: this.#connected,
      healthy: this.isHealthy(),
      circuitState,
      consecutiveFailures: this.#consecutiveFailures,
      failureThreshold: this.#failureThreshold,
      cooldownMs: this.#cooldownMs,
      hits: this.#hits,
      misses: this.#misses,
      errors: this.#errors,
      lastError: this.#lastError,
      tls: Boolean(this.#redisUrlInfo?.isTls || this.#tlsOption)
    };
  }

  /**
   * Gracefully close the underlying Redis connection.
   *
   * @returns {Promise<void>}
   */
  async close() {
    this.#closed = true;
    this.#connected = false;
    this.#halfOpenProbeInFlight = false;
    this.#keyMutexes.clear();
    this.#supportsAuthFailureLua = null;

    const client = this.#client;
    if (!client) return;

    try {
      if (typeof client.quit === 'function') {
        await this.#withTimeout(client.quit(), Math.min(this.#connectTimeoutMs, 1500), 'Redis quit');
      } else if (typeof client.disconnect === 'function') {
        client.disconnect();
      }
    } catch {
      if (typeof client.disconnect === 'function') {
        try {
          client.disconnect();
        } catch {
          // ignore disconnect errors on shutdown
        }
      }
    } finally {
      if (!this.#injectedClient) {
        this.#client = null;
      }
    }
  }
}
