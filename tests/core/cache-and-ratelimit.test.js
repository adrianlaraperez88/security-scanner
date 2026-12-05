import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BoundedLruCache,
  RedisCacheAdapter,
  DistributedRateLimiter,
  CacheManager,
  buildScopedCacheKey,
  buildRateLimitHeaders,
  redactRedisCredentials,
  createCacheLayer
} from '../../core/cache/index.js';

function createMockRedisClient({ initial = {}, failOps = false } = {}) {
  const store = new Map(Object.entries(initial));
  const sortedSets = new Map();
  const scanSnapshots = new Map();
  let nextScanId = 1;
  let evalCount = 0;
  let scanCalls = 0;

  return {
    status: 'ready',
    store,
    getEvalCount: () => evalCount,
    getScanCalls: () => scanCalls,
    setFailOps(val) {
      failOps = val;
    },
    async ping() {
      if (failOps) throw new Error('ECONNREFUSED rediss://default:TopSecretRedisPass@redis.internal:6379');
      return 'PONG';
    },
    async get(k) {
      if (failOps) throw new Error('READONLY rediss://user:RedisSecret123@redis.internal:6379');
      return store.has(k) ? store.get(k) : null;
    },
    async set(k, v, ..._args) {
      if (failOps) throw new Error('SET failed password=InlineSecret99');
      store.set(k, v);
      return 'OK';
    },
    async del(...keys) {
      if (failOps) throw new Error('DEL failed');
      let count = 0;
      for (const k of keys) {
        if (store.delete(k)) count += 1;
      }
      return count;
    },
    async unlink(...keys) {
      return this.del(...keys);
    },
    async scan(cursor, _matchKw, pattern, _countKw, count) {
      if (failOps) throw new Error('SCAN failed');
      scanCalls += 1;
      const batchSize = Math.max(1, Number(count) || 100);
      let state;
      if (cursor === '0') {
        const prefix = String(pattern).replace(/\*$/, '').replace(/\\([*?[\]\\])/g, '$1');
        const allKeys = Array.from(store.keys()).filter(k => k.startsWith(prefix));
        const id = String(nextScanId++);
        state = { keys: allKeys, idx: 0, id };
        scanSnapshots.set(id, state);
      } else {
        state = scanSnapshots.get(String(cursor)) || { keys: [], idx: 0, id: null };
      }
      const slice = state.keys.slice(state.idx, state.idx + batchSize).filter(k => store.has(k));
      state.idx += batchSize;
      const done = state.idx >= state.keys.length;
      if (done && state.id) {
        scanSnapshots.delete(state.id);
      }
      return [done ? '0' : state.id, slice];
    },
    async eval(_script, _numKeys, key, nowStr, windowStr, limitStr, member) {
      if (failOps) throw new Error('EVAL failed');
      evalCount += 1;
      const now = Number(nowStr);
      const windowMs = Number(windowStr);
      const limit = Number(limitStr);
      const cutoff = now - windowMs;
      const entries = (sortedSets.get(key) || []).filter(e => e.score > cutoff);
      if (entries.length < limit) {
        entries.push({ score: now, member });
        sortedSets.set(key, entries);
        const oldest = entries[0].score;
        const resetMs = Math.max(0, oldest + windowMs - now);
        return [1, Math.max(0, limit - entries.length), resetMs, entries.length];
      }
      sortedSets.set(key, entries);
      const oldest = entries[0]?.score ?? now;
      const resetMs = Math.max(0, oldest + windowMs - now);
      return [0, 0, resetMs, entries.length];
    },
    async quit() {
      this.status = 'end';
      return 'OK';
    }
  };
}

test('cache/lru: BoundedLruCache handles maxEntries, maxBytes, maxEntryBytes giant rejection, TTL, and deleteByPrefix', () => {
  let nowMs = 1_000_000;
  const cache = new BoundedLruCache({
    maxEntries: 3,
    maxBytes: 100,
    maxEntryBytes: 40,
    now: () => nowMs
  });

  // maxEntries eviction (LRU recency order)
  assert.equal(cache.set('k1', 'v1'), true);
  assert.equal(cache.set('k2', 'v2'), true);
  assert.equal(cache.set('k3', 'v3'), true);
  // Touch k1 so k2 becomes least-recently used
  assert.equal(cache.get('k1'), 'v1');
  assert.equal(cache.set('k4', 'v4'), true);
  assert.equal(cache.get('k2'), undefined);
  assert.equal(cache.get('k1'), 'v1');
  assert.equal(cache.get('k3'), 'v3');
  assert.equal(cache.get('k4'), 'v4');

  // maxEntryBytes giant-item rejection WITHOUT flushing existing items
  const giant = 'x'.repeat(200);
  assert.equal(cache.set('giant', giant), false);
  assert.equal(cache.get('giant'), undefined);
  assert.equal(cache.get('k1'), 'v1');
  assert.equal(cache.get('k3'), 'v3');
  assert.equal(cache.get('k4'), 'v4');
  assert.equal(cache.stats().rejections, 1);

  // maxBytes eviction
  const byteCache = new BoundedLruCache({
    maxEntries: 10,
    maxBytes: 60,
    maxEntryBytes: 40,
    now: () => nowMs
  });
  assert.equal(byteCache.set('a', '12345678901234567890'), true); // ~21 bytes
  assert.equal(byteCache.set('b', '12345678901234567890'), true); // ~42 bytes
  assert.equal(byteCache.set('c', '12345678901234567890'), true); // >60 -> evicts 'a'
  assert.equal(byteCache.get('a'), undefined);
  assert.equal(byteCache.get('b'), '12345678901234567890');
  assert.equal(byteCache.get('c'), '12345678901234567890');

  // TTL expiration
  assert.equal(byteCache.set('ttlKey', 'ephemeral', 500), true);
  assert.equal(byteCache.get('ttlKey'), 'ephemeral');
  nowMs += 500;
  assert.equal(byteCache.get('ttlKey'), undefined);
  assert.equal(byteCache.has('ttlKey'), false);

  // deleteByPrefix
  const pCache = new BoundedLruCache({ maxEntries: 20, maxBytes: 1024 });
  pCache.set('ns:t1:a', 1);
  pCache.set('ns:t1:b', 2);
  pCache.set('ns:t2:a', 3);
  assert.equal(pCache.deleteByPrefix('ns:t1:'), 2);
  assert.equal(pCache.get('ns:t1:a'), undefined);
  assert.equal(pCache.get('ns:t1:b'), undefined);
  assert.equal(pCache.get('ns:t2:a'), 3);
});

test('cache/redis: RedisCacheAdapter supports get/set/del/SCAN deleteByPrefix, rediss:// TLS, redaction, and circuit breaker', async () => {
  let nowMs = 5_000_000;
  const mockClient = createMockRedisClient();
  const warnings = [];

  const adapter = new RedisCacheAdapter({
    client: mockClient,
    keyPrefix: 'secscan:test:',
    failureThreshold: 2,
    cooldownMs: 10_000,
    scanCount: 2,
    now: () => nowMs,
    logger: { warn: (msg) => warnings.push(msg) }
  });

  // get/set/del
  assert.equal(await adapter.set('t1:k1', { hello: 'world' }, 5000), true);
  assert.deepEqual(await adapter.get('t1:k1'), { hello: 'world' });
  assert.equal(await adapter.del('t1:k1'), 1);
  assert.equal(await adapter.get('t1:k1'), undefined);

  // non-blocking SCAN deleteByPrefix across multiple batches (scanCount=2)
  await adapter.set('ns:tenantA:1', 'a');
  await adapter.set('ns:tenantA:2', 'b');
  await adapter.set('ns:tenantA:3', 'c');
  await adapter.set('ns:tenantB:1', 'd');
  const deletedCount = await adapter.deleteByPrefix('ns:tenantA:');
  assert.equal(deletedCount, 3);
  assert.ok(mockClient.getScanCalls() >= 2);
  assert.equal(await adapter.get('ns:tenantA:1'), undefined);
  assert.equal(await adapter.get('ns:tenantB:1'), 'd');

  // Circuit breaker: open after 2 failures, redact credentials in lastError/logs, half-open after cooldown, close on recovery
  mockClient.setFailOps(true);
  assert.equal(await adapter.get('ns:tenantB:1'), undefined);
  assert.equal(adapter.stats().circuitState, 'closed');
  assert.equal(await adapter.get('ns:tenantB:1'), undefined);
  const openStats = adapter.stats();
  assert.equal(openStats.circuitState, 'open');
  assert.equal(adapter.isHealthy(), false);
  assert.ok(!openStats.lastError.includes('RedisSecret123'));
  assert.ok(openStats.lastError.includes('[REDACTED]'));
  assert.ok(warnings.every(w => !w.includes('RedisSecret123')));

  // While open, requests fail open without hitting client
  assert.equal(await adapter.set('blocked', 1), false);

  // Advance past cooldown -> half-open -> recovery closes circuit
  nowMs += 10_000;
  assert.equal(adapter.stats().circuitState, 'half-open');
  assert.equal(adapter.isHealthy(), true);
  mockClient.setFailOps(false);
  assert.equal(await adapter.get('ns:tenantB:1'), 'd');
  assert.equal(adapter.stats().circuitState, 'closed');
  assert.equal(adapter.stats().consecutiveFailures, 0);

  // rediss:// TLS auto-detection + URL credential redaction
  let capturedUrl = null;
  let capturedOpts = null;
  class FakeIoRedis {
    constructor(url, opts) {
      capturedUrl = url;
      capturedOpts = opts;
      this.status = 'ready';
    }
    on() {}
    async connect() {
      this.status = 'ready';
    }
    async ping() {
      return 'PONG';
    }
    async quit() {
      this.status = 'end';
    }
  }

  const tlsAdapter = new RedisCacheAdapter({
    redisUrl: 'rediss://alice:UltraSecretRedisPass@redis.prod.example.com:6380/0',
    redisModuleLoader: async () => FakeIoRedis
  });
  assert.equal(tlsAdapter.stats().tls, true);
  assert.equal(await tlsAdapter.connect(), true);
  assert.equal(capturedUrl, 'rediss://alice:UltraSecretRedisPass@redis.prod.example.com:6380/0');
  assert.deepEqual(capturedOpts.tls, {
    servername: 'redis.prod.example.com',
    minVersion: 'TLSv1.2'
  });
  const redactedStr = redactRedisCredentials('failed rediss://alice:UltraSecretRedisPass@redis.prod.example.com:6380');
  assert.ok(!redactedStr.includes('UltraSecretRedisPass'));
  assert.ok(redactedStr.includes('[REDACTED]'));
  await tlsAdapter.close();
  await adapter.close();
});

test('cache/rate-limiter: Redis Lua sliding window, memory fallback, headers, and exponential auth lockout', async () => {
  let nowMs = 10_000_000;
  const mockClient = createMockRedisClient();
  const redisAdapter = new RedisCacheAdapter({
    client: mockClient,
    failureThreshold: 1,
    cooldownMs: 30_000,
    now: () => nowMs
  });
  const limiter = new DistributedRateLimiter({
    redis: redisAdapter,
    now: () => nowMs
  });

  // Redis Lua sliding-window path
  const r1 = await limiter.consume('ip:1.2.3.4', { windowMs: 10_000, limit: 2, keyPrefix: 'rl:test' });
  assert.equal(r1.allowed, true);
  assert.equal(r1.backend, 'redis');
  assert.equal(r1.remaining, 1);

  const r2 = await limiter.consume('ip:1.2.3.4', { windowMs: 10_000, limit: 2, keyPrefix: 'rl:test' });
  assert.equal(r2.allowed, true);
  assert.equal(r2.remaining, 0);

  const r3 = await limiter.consume('ip:1.2.3.4', { windowMs: 10_000, limit: 2, keyPrefix: 'rl:test' });
  assert.equal(r3.allowed, false);
  assert.equal(r3.backend, 'redis');
  assert.ok(r3.retryAfterSec >= 1);

  const hdrsAllowed = buildRateLimitHeaders(r1);
  assert.equal(hdrsAllowed['X-RateLimit-Limit'], '2');
  assert.equal(hdrsAllowed['X-RateLimit-Remaining'], '1');
  assert.equal(hdrsAllowed['Retry-After'], undefined);

  const hdrsBlocked = buildRateLimitHeaders(r3);
  assert.equal(hdrsBlocked['X-RateLimit-Remaining'], '0');
  assert.ok(Number(hdrsBlocked['Retry-After']) >= 1);

  // Fail-safe fallback to memory sliding window when Redis goes down
  mockClient.setFailOps(true);
  const f1 = await limiter.consume('ip:9.9.9.9', { windowMs: 5_000, limit: 2, keyPrefix: 'rl:fb' });
  assert.equal(f1.allowed, true);
  assert.equal(f1.backend, 'memory');

  const f2 = await limiter.consume('ip:9.9.9.9', { windowMs: 5_000, limit: 2, keyPrefix: 'rl:fb' });
  assert.equal(f2.allowed, true);

  const f3 = await limiter.consume('ip:9.9.9.9', { windowMs: 5_000, limit: 2, keyPrefix: 'rl:fb' });
  assert.equal(f3.allowed, false);
  assert.equal(f3.backend, 'memory');

  // Window slides forward after 5_000ms
  nowMs += 5_001;
  const f4 = await limiter.consume('ip:9.9.9.9', { windowMs: 5_000, limit: 2, keyPrefix: 'rl:fb' });
  assert.equal(f4.allowed, true);
  assert.equal(f4.backend, 'memory');

  // Exponential-backoff auth lockout
  const id = 'acct:acme:alice@example.com';
  const a1 = await limiter.recordAuthFailure(id, { maxAttempts: 3, lockoutBaseMs: 10_000, maxLockoutMs: 100_000 });
  assert.equal(a1.locked, false);
  assert.equal(a1.attemptsRemaining, 2);

  const a2 = await limiter.recordAuthFailure(id, { maxAttempts: 3, lockoutBaseMs: 10_000, maxLockoutMs: 100_000 });
  assert.equal(a2.locked, false);
  assert.equal(a2.attemptsRemaining, 1);

  // 3rd failure locks for 10_000ms (2^0 * 10s)
  const a3 = await limiter.recordAuthFailure(id, { maxAttempts: 3, lockoutBaseMs: 10_000, maxLockoutMs: 100_000 });
  assert.equal(a3.locked, true);
  assert.equal(a3.retryAfterSec, 10);

  // 4th failure doubles lockout to 20_000ms (2^1 * 10s)
  const a4 = await limiter.recordAuthFailure(id, { maxAttempts: 3, lockoutBaseMs: 10_000, maxLockoutMs: 100_000 });
  assert.equal(a4.locked, true);
  assert.equal(a4.retryAfterSec, 20);

  const checkLocked = await limiter.checkAuthLockout(id);
  assert.equal(checkLocked.locked, true);
  assert.equal(checkLocked.failures, 4);

  // Clearing auth failures resets lockout
  await limiter.clearAuthFailures(id);
  const checkCleared = await limiter.checkAuthLockout(id);
  assert.equal(checkCleared.locked, false);
  assert.equal(checkCleared.failures, 0);

  await redisAdapter.close();
});

test('cache/manager: tenant isolation, stampede coalescing, secret rejection, and JTI revocation across L1/L2/DB', async () => {
  const mockClient = createMockRedisClient();
  const dbRevoked = new Set(['db_revoked_jti']);
  const dbRepos = {
    revokedTokens: {
      async isRevoked(jti) {
        return dbRevoked.has(jti);
      }
    }
  };

  const cm = createCacheLayer({
    redisClient: mockClient,
    dbRepos,
    l1Options: { maxEntries: 50, maxBytes: 1024 * 1024 }
  });

  // Strict tenant isolation
  const kA = buildScopedCacheKey('advisor', 'tenant-a', 'same-raw-key');
  const kB = buildScopedCacheKey('advisor', 'tenant-b', 'same-raw-key');
  assert.notEqual(kA, kB);
  assert.throws(() => buildScopedCacheKey('bad:ns', 'tenant-a', 'k'), TypeError);
  assert.throws(() => buildScopedCacheKey('advisor', '__proto__', 'k'), TypeError);

  await cm.set('advisor', 'tenant-a', 'fix-1', { fix: 'A' }, 60_000);
  await cm.set('advisor', 'tenant-b', 'fix-1', { fix: 'B' }, 60_000);
  assert.deepEqual(await cm.get('advisor', 'tenant-a', 'fix-1'), { fix: 'A' });
  assert.deepEqual(await cm.get('advisor', 'tenant-b', 'fix-1'), { fix: 'B' });

  await cm.invalidateTenantNamespace('advisor', 'tenant-a');
  assert.equal(await cm.get('advisor', 'tenant-a', 'fix-1'), undefined);
  assert.deepEqual(await cm.get('advisor', 'tenant-b', 'fix-1'), { fix: 'B' });

  // Secret / Authorization header rejection
  await assert.rejects(
    () => cm.set('secrets', 'tenant-a', 'k', { val: 1 }),
    /sensitive namespace/i
  );
  await assert.rejects(
    () => cm.set('advisor', 'tenant-a', 'Bearer secret_token_123456', { ok: 1 }),
    /Authorization header/i
  );
  await assert.rejects(
    () => cm.set('advisor', 'tenant-a', 'hdr', { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.abcdef' }),
    /sensitive field|Authorization/i
  );
  await assert.rejects(
    () => cm.set('advisor', 'tenant-a', 'pwd', { password: 'MyPlaintextPassword' }),
    /sensitive field/i
  );

  // Stampede coalescing via wrap()
  let computeCount = 0;
  const results = await Promise.all(
    Array.from({ length: 10 }, () =>
      cm.wrap('advisor', 'tenant-a', 'expensive', 30_000, async () => {
        computeCount += 1;
        await new Promise(r => setTimeout(r, 15));
        return { computed: 42 };
      })
    )
  );
  assert.equal(computeCount, 1);
  for (const r of results) {
    assert.deepEqual(r, { computed: 42 });
  }

  // revokeJti / isJtiRevoked across L1, L2, and dbRepos.revokedTokens fallback
  assert.equal(await cm.isJtiRevoked('fresh_jti'), false);

  await cm.revokeJti('jti_l1_l2', 60_000);
  assert.equal(await cm.isJtiRevoked('jti_l1_l2'), true);

  // Evict from L1 only -> still found in L2 and backfilled into L1
  cm.l1.clear();
  assert.equal(await cm.isJtiRevoked('jti_l1_l2'), true);
  assert.ok(cm.l1.get(buildScopedCacheKey('revoked_jti', 'global', 'jti_l1_l2')));

  // Not in L1 or L2 -> falls back to dbRepos.revokedTokens and backfills L1/L2
  assert.equal(await cm.isJtiRevoked('db_revoked_jti'), true);
  assert.ok(cm.l1.get(buildScopedCacheKey('revoked_jti', 'global', 'db_revoked_jti')));

  await cm.close();
});
