import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RedisCacheAdapter, DistributedRateLimiter, createCacheLayer } from '../../core/cache/index.js';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { createAppServer } from '../../core/server.js';

function createToggleableMockRedisClient() {
  const store = new Map();
  let failOps = false;

  return {
    status: 'ready',
    store,
    setHealthy(healthy) {
      failOps = !healthy;
      this.status = healthy ? 'ready' : 'end';
    },
    clearStore() {
      store.clear();
    },
    async ping() {
      if (failOps) throw new Error('ECONNREFUSED');
      return 'PONG';
    },
    async get(key) {
      if (failOps) throw new Error('ECONNREFUSED');
      return store.has(key) ? store.get(key) : null;
    },
    async set(key, val) {
      if (failOps) throw new Error('ECONNREFUSED');
      store.set(key, val);
      return 'OK';
    },
    async del(...keys) {
      if (failOps) throw new Error('ECONNREFUSED');
      let count = 0;
      for (const k of keys) {
        if (store.delete(k)) count += 1;
      }
      return count;
    },
    async eval(script, _numKeys, key, ...args) {
      if (failOps) throw new Error('ECONNREFUSED');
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
        const prevLockedUntil = typeof current?.lockedUntilMs === 'number' ? current.lockedUntilMs : null;
        const lastFailureAtMs = typeof current?.lastFailureAtMs === 'number' ? current.lastFailureAtMs : null;

        if (lastFailureAtMs !== null && now - lastFailureAtMs >= recordTtlMs && (prevLockedUntil === null || now >= prevLockedUntil)) {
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
      return [1, 10, 60000, 1];
    },
    async quit() {
      this.status = 'end';
      return 'OK';
    }
  };
}

test('C2-FINDING-4 FIXED: DistributedRateLimiter preserves and backfills active in-memory fallback lockouts once Redis recovers with empty store', async (t) => {
  let nowMs = 1_700_000_000_000;
  const mockClient = createToggleableMockRedisClient();
  const redisAdapter = new RedisCacheAdapter({
    client: mockClient,
    failureThreshold: 1,
    cooldownMs: 50,
    now: () => nowMs
  });
  const limiter = new DistributedRateLimiter({
    redis: redisAdapter,
    now: () => nowMs
  });
  t.after(() => redisAdapter.close());

  const identity = 'acct:acme:victim@acme.test';

  // 1) Toggle Redis unhealthy
  mockClient.setHealthy(false);
  assert.equal(redisAdapter.isHealthy(), false);

  // 2) Trigger recordAuthFailure maxAttempts (5) times in memory fallback
  let lastOutcome = null;
  for (let i = 0; i < 5; i += 1) {
    lastOutcome = await limiter.recordAuthFailure(identity, { maxAttempts: 5, lockoutBaseMs: 60_000 });
  }
  assert.equal(lastOutcome.backend, 'memory');
  assert.equal(lastOutcome.failures, 5);
  assert.equal(lastOutcome.locked, true);
  assert.equal((await limiter.checkAuthLockout(identity)).locked, true);

  // 3) Flip Redis healthy with an empty key store (e.g., Redis restarted/reconnected)
  mockClient.clearStore();
  mockClient.setHealthy(true);
  assert.equal(redisAdapter.isHealthy(), true);

  // 4) checkAuthLockout enforces the active #authLockouts entry and best-effort backfills Redis
  const postRecoveryLockout = await limiter.checkAuthLockout(identity);
  assert.equal(postRecoveryLockout.backend, 'redis');
  assert.equal(postRecoveryLockout.locked, true);
  assert.equal(postRecoveryLockout.failures, 5);
  assert.equal(postRecoveryLockout.lockedUntilMs, lastOutcome.lockedUntilMs);
  assert.ok(postRecoveryLockout.retryAfterSec >= 1);
  assert.equal(mockClient.store.size, 1);

  // 5) Subsequent recordAuthFailure continues from 5 -> 6 with exponential backoff
  const nextFailure = await limiter.recordAuthFailure(identity, { maxAttempts: 5, lockoutBaseMs: 60_000 });
  assert.equal(nextFailure.backend, 'redis');
  assert.equal(nextFailure.failures, 6);
  assert.equal(nextFailure.locked, true);
  assert.equal(nextFailure.retryAfterSec, 120);

  // 6) Direct recordAuthFailure upon Redis recovery (without checkAuthLockout first) MUST NOT reset count
  const directIdentity = 'acct:acme:direct-recover@acme.test';
  mockClient.setHealthy(false);
  for (let i = 0; i < 5; i += 1) {
    await limiter.recordAuthFailure(directIdentity, { maxAttempts: 5, lockoutBaseMs: 60_000 });
  }
  mockClient.clearStore();
  mockClient.setHealthy(true);
  assert.equal(mockClient.store.size, 0);

  const directPostRecoveryFailure = await limiter.recordAuthFailure(directIdentity, {
    maxAttempts: 5,
    lockoutBaseMs: 60_000
  });
  assert.equal(directPostRecoveryFailure.backend, 'redis');
  assert.equal(directPostRecoveryFailure.failures, 6);
  assert.equal(directPostRecoveryFailure.locked, true);
  assert.equal(directPostRecoveryFailure.retryAfterSec, 120);

  const directState = await limiter.checkAuthLockout(directIdentity);
  assert.equal(directState.locked, true);
  assert.equal(directState.failures, 6);

  // 7) Expired local fallback entries are pruned cleanly after failureWindowMs
  nowMs += 3_600_001;
  mockClient.clearStore();
  const expiredState = await limiter.checkAuthLockout(directIdentity);
  assert.equal(expiredState.locked, false);
  assert.equal(expiredState.failures, 0);
});

test('C2-FINDING-4 FIXED e2e: POST /api/auth/login remains blocked with 429 after Redis recovers with empty store', async (t) => {
  const mockClient = createToggleableMockRedisClient();
  const cache = createCacheLayer({
    redisClient: mockClient,
    redisOptions: { failureThreshold: 1, cooldownMs: 50 }
  });
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret, cache });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'victim_1',
    email: 'victim@acme.test',
    password: 'CorrectPassword!123',
    role: 'analyst'
  });

  const server = createAppServer({
    inMemory: true,
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    cache,
    enableScheduler: false
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  t.after(async () => {
    server.emit('close');
    server.closeAllConnections?.();
    await new Promise((res) => server.close(() => res()));
    await cache.close();
  });

  // Redis goes unhealthy; 5 wrong passwords trigger memory lockout
  mockClient.setHealthy(false);
  for (let i = 0; i < 5; i += 1) {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'acme', email: 'victim@acme.test', password: 'WrongPassword!' })
    });
    assert.equal(res.status, 401);
  }

  // While Redis is still unhealthy, 6th login attempt (even with valid password) is blocked with 429
  const blockedWhileDown = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tenantId: 'acme', email: 'victim@acme.test', password: 'CorrectPassword!123' })
  });
  assert.equal(blockedWhileDown.status, 429);

  // Redis recovers with empty store -> lockout MUST still block valid password with 429
  mockClient.clearStore();
  mockClient.setHealthy(true);
  const stillBlockedRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tenantId: 'acme', email: 'victim@acme.test', password: 'CorrectPassword!123' })
  });
  assert.equal(stillBlockedRes.status, 429);
  const body = await stillBlockedRes.json();
  assert.ok(body.retryAfterSec >= 1);
});
