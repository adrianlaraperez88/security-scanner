import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RedisCacheAdapter, DistributedRateLimiter, createCacheLayer } from '../../core/cache/index.js';
import { AuthRbacStore, createAuthMiddleware } from '../../core/auth-rbac.js';
import { createAppServer } from '../../core/server.js';

function createAsyncMockRedisClient({ delayMs = 5, failOps = false, supportEval = true } = {}) {
  const store = new Map();
  const sortedSets = new Map();

  const waitDelay = () => new Promise((resolve) => setTimeout(resolve, delayMs));

  const client = {
    status: 'ready',
    store,
    setFailOps(val) {
      failOps = Boolean(val);
    },
    async ping() {
      await waitDelay();
      if (failOps) throw new Error('ECONNREFUSED');
      return 'PONG';
    },
    async get(k) {
      await waitDelay();
      if (failOps) throw new Error('READONLY Redis failure');
      return store.has(k) ? store.get(k) : null;
    },
    async set(k, v) {
      await waitDelay();
      if (failOps) throw new Error('SET Redis failure');
      store.set(k, v);
      return 'OK';
    },
    async del(...keys) {
      await waitDelay();
      if (failOps) throw new Error('DEL Redis failure');
      let count = 0;
      for (const k of keys) {
        if (store.delete(k)) count += 1;
      }
      return count;
    },
    async quit() {
      this.status = 'end';
      return 'OK';
    }
  };

  if (supportEval) {
    client.eval = async (script, _numKeys, key, ...args) => {
      await waitDelay();
      if (failOps) throw new Error('EVAL Redis failure');

      if (String(script).includes('AUTH_LOCKOUT_V1')) {
        const now = Number(args[0]);
        const maxAttempts = Number(args[1]);
        const lockoutBaseMs = Number(args[2]);
        const maxLockoutMs = Number(args[3]);
        const recordTtlMs = Number(args[4]);

        let current = null;
        if (store.has(key)) {
          try {
            current = JSON.parse(store.get(key));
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
          lockedUntilMs = now + Math.min(maxLockoutMs, lockoutBaseMs * 2 ** exponent);
        }

        store.set(key, JSON.stringify({ failures, lockedUntilMs, lastFailureAtMs: now }));
        const locked = lockedUntilMs !== null && now < lockedUntilMs ? 1 : 0;
        const retryAfterSec = locked ? Math.max(1, Math.ceil((lockedUntilMs - now) / 1000)) : 0;
        return ['AUTH_LOCKOUT_V1', failures, lockedUntilMs ?? -1, locked, retryAfterSec];
      }

      const [nowStr, windowStr, limitStr, member] = args;
      const now = Number(nowStr);
      const windowMs = Number(windowStr);
      const limit = Number(limitStr);
      const cutoff = now - windowMs;
      const entries = (sortedSets.get(key) || []).filter((e) => e.score > cutoff);
      if (entries.length < limit) {
        entries.push({ score: now, member });
        sortedSets.set(key, entries);
        const oldest = entries[0].score;
        return [1, Math.max(0, limit - entries.length), Math.max(0, oldest + windowMs - now), entries.length];
      }
      sortedSets.set(key, entries);
      const oldest = entries[0]?.score ?? now;
      return [0, 0, Math.max(0, oldest + windowMs - now), entries.length];
    };
  }

  return client;
}

function startLiveServer(options = {}) {
  const server = createAppServer({ inMemory: true, ...options });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((res) => {
            server.emit('close');
            server.closeAllConnections?.();
            server.close(() => res());
          })
      });
    });
  });
}

test('FINDING-5(a) FIXED: concurrent recordAuthFailure calls increment atomically via Redis Lua EVAL and per-key mutex fallback to reach failures=10 and locked=true', async (t) => {
  const mockClient = createAsyncMockRedisClient({ delayMs: 10, supportEval: true });
  const redisAdapter = new RedisCacheAdapter({
    client: mockClient,
    failureThreshold: 3
  });
  const limiter = new DistributedRateLimiter({ redis: redisAdapter });
  t.after(() => redisAdapter.close());

  const identity = 'acct:acme:victim@acme.test';
  const results = await Promise.all(
    Array.from({ length: 10 }, () =>
      limiter.recordAuthFailure(identity, { maxAttempts: 5 })
    )
  );

  const finalState = await limiter.checkAuthLockout(identity);

  assert.equal(finalState.backend, 'redis');
  assert.equal(finalState.failures, 10);
  assert.equal(finalState.locked, true);
  assert.equal(Math.max(...results.map((r) => r.failures)), 10);
  assert.equal(results.filter((r) => r.locked).length, 6);

  // Also verify per-key async mutex fallback when mock client lacks eval()
  const noEvalClient = createAsyncMockRedisClient({ delayMs: 5, supportEval: false });
  const noEvalAdapter = new RedisCacheAdapter({ client: noEvalClient, failureThreshold: 3 });
  const noEvalLimiter = new DistributedRateLimiter({ redis: noEvalAdapter });
  t.after(() => noEvalAdapter.close());

  const fallbackResults = await Promise.all(
    Array.from({ length: 10 }, () =>
      noEvalLimiter.recordAuthFailure('acct:acme:fallback@acme.test', { maxAttempts: 5 })
    )
  );
  const fallbackState = await noEvalLimiter.checkAuthLockout('acct:acme:fallback@acme.test');
  assert.equal(fallbackState.backend, 'redis');
  assert.equal(fallbackState.failures, 10);
  assert.equal(fallbackState.locked, true);
  assert.deepEqual(
    fallbackResults.map((r) => r.failures).sort((a, b) => a - b),
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
  );
});

test('FINDING-5(a) FIXED e2e: 10 concurrent failed POST /api/auth/login attempts atomically lock account and block 11th attempt with 429', async (t) => {
  const mockClient = createAsyncMockRedisClient({ delayMs: 15 });
  const cache = createCacheLayer({ redisClient: mockClient });
  const tokenSecret = 'test-secret-key-at-least-32-chars-long!!';
  const authStore = new AuthRbacStore({ tokenSecret, cache });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'victim_1',
    email: 'victim@acme.test',
    password: 'CorrectPassword!123',
    role: 'viewer'
  });

  const live = await startLiveServer({
    authEnabled: true,
    authStore,
    tokenSecret,
    cache
  });
  t.after(async () => {
    await live.close();
    await cache.close();
  });

  const responses = await Promise.all(
    Array.from({ length: 10 }, () =>
      fetch(`${live.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantId: 'acme',
          email: 'victim@acme.test',
          password: 'WrongPassword!'
        })
      })
    )
  );

  for (const r of responses) {
    assert.equal(r.status, 401);
  }

  const lockState = await cache.rateLimiter.checkAuthLockout('acct:acme:victim@acme.test');
  assert.equal(lockState.locked, true);
  assert.equal(lockState.failures, 10);

  // Even with the correct password, the 11th attempt is now blocked with HTTP 429
  const lockedRes = await fetch(`${live.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      tenantId: 'acme',
      email: 'victim@acme.test',
      password: 'CorrectPassword!123'
    })
  });
  assert.equal(lockedRes.status, 429);
});

test('FINDING-5(b) FIXED: isTokenRevokedAsync & createAuthMiddleware fail closed when Redis is unhealthy/error and PG rejects, while local mode works', async () => {
  const tokenSecret = 'test-secret-key-at-least-32-chars-long!!';

  const peerStore = new AuthRbacStore({ tokenSecret });
  peerStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  peerStore.createUser({
    tenantId: 'acme',
    userId: 'u_1',
    email: 'u1@acme.test',
    password: 'UserPassword!123',
    role: 'viewer'
  });
  const token = peerStore.signSessionToken({
    tenantId: 'acme',
    userId: 'u_1',
    role: 'viewer',
    ttlMs: 300_000
  });
  const verified = peerStore.verifySessionToken(token);
  const revokedJti = verified.jti;
  assert.ok(revokedJti);

  // Scenario 1: Redis circuit breaker is open (unhealthy) and PostgreSQL rejects -> MUST fail closed
  const failingRedisClient = createAsyncMockRedisClient({ delayMs: 1, failOps: true });
  const dbRepos = {
    revokedTokens: {
      async isRevoked() {
        throw new Error('ECONNREFUSED postgres 5432');
      }
    },
    sessions: {
      async isTokenJtiRevoked() {
        throw new Error('ECONNREFUSED postgres 5432');
      }
    }
  };
  const cache = createCacheLayer({
    redisClient: failingRedisClient,
    dbRepos,
    redisOptions: { failureThreshold: 1 }
  });
  await cache.l2.get('probe');
  assert.equal(cache.l2.isHealthy(), false);

  const localStore = new AuthRbacStore({ tokenSecret, cache, dbRepos });
  localStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  localStore.createUser({
    tenantId: 'acme',
    userId: 'u_1',
    email: 'u1@acme.test',
    password: 'UserPassword!123',
    role: 'viewer'
  });

  await assert.rejects(
    () => localStore.isTokenRevokedAsync(revokedJti),
    (err) => err?.statusCode === 503 && err?.code === 'REVOCATION_STORE_UNAVAILABLE'
  );

  const middleware = createAuthMiddleware(localStore, { enabled: true });
  const req = {
    method: 'GET',
    url: '/api/scans',
    headers: { authorization: `Bearer ${token}` }
  };
  const res = {
    headersSent: false,
    statusCode: 200,
    writeHead(code) {
      this.statusCode = code;
    },
    end(payload) {
      this.body = payload;
    }
  };

  const outcome = await middleware(req, res);
  assert.equal(outcome.allowed, false);
  assert.equal(res.statusCode, 503);

  // Scenario 2: Redis is still marked healthy on paper, returns an error while PG rejects -> MUST fail closed
  const transientFailingRedis = createAsyncMockRedisClient({ delayMs: 1, failOps: true });
  const cacheHealthyOnPaper = createCacheLayer({
    redisClient: transientFailingRedis,
    dbRepos,
    redisOptions: { failureThreshold: 5 }
  });
  assert.equal(cacheHealthyOnPaper.l2.isHealthy(), true);
  const store2 = new AuthRbacStore({ tokenSecret, cache: cacheHealthyOnPaper, dbRepos });
  await assert.rejects(
    () => store2.isTokenRevokedAsync(revokedJti),
    (err) => err?.statusCode === 503 && err?.code === 'REVOCATION_STORE_UNAVAILABLE'
  );

  const res2 = {
    headersSent: false,
    statusCode: 200,
    writeHead(code) {
      this.statusCode = code;
    },
    end(payload) {
      this.body = payload;
    }
  };
  const outcome2 = await createAuthMiddleware(store2, { enabled: true })(
    { method: 'GET', url: '/api/scans', headers: { authorization: `Bearer ${token}` } },
    res2
  );
  assert.equal(outcome2.allowed, false);
  assert.equal(res2.statusCode, 503);

  // Scenario 3: Pure local single-node mode (no L2, no dbRepos) still works normally
  const singleNodeCache = createCacheLayer();
  const singleNodeStore = new AuthRbacStore({ tokenSecret, cache: singleNodeCache });
  singleNodeStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  singleNodeStore.createUser({
    tenantId: 'acme',
    userId: 'u_1',
    email: 'u1@acme.test',
    password: 'UserPassword!123',
    role: 'viewer'
  });
  assert.equal(await singleNodeStore.isTokenRevokedAsync(revokedJti), false);
  const res3 = {
    headersSent: false,
    statusCode: 200,
    writeHead(code) {
      this.statusCode = code;
    },
    end(payload) {
      this.body = payload;
    }
  };
  const outcome3 = await createAuthMiddleware(singleNodeStore, { enabled: true })(
    { method: 'GET', url: '/api/scans', headers: { authorization: `Bearer ${token}` } },
    res3
  );
  assert.equal(outcome3.allowed, true);
  assert.equal(res3.statusCode, 200);

  await singleNodeCache.close();
  await cache.close();
  await cacheHealthyOnPaper.close();
});
