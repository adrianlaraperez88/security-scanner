import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCacheLayer, RevocationStoreUnavailableError } from '../../core/cache/index.js';
import { AuthRbacError, AuthRbacStore, createAuthMiddleware } from '../../core/auth-rbac.js';

function createHealthyEmptyRedisClient() {
  const store = new Map();
  return {
    status: 'ready',
    store,
    async ping() {
      return 'PONG';
    },
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async set(key, val) {
      store.set(key, val);
      return 'OK';
    },
    async del(...keys) {
      let n = 0;
      for (const k of keys) {
        if (store.delete(k)) n += 1;
      }
      return n;
    },
    async quit() {
      this.status = 'end';
      return 'OK';
    }
  };
}

function createPgOutageDbRepos() {
  const econnrefused = () => Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), { code: 'ECONNREFUSED' });
  return {
    sessions: {
      async isTokenJtiRevoked() {
        throw econnrefused();
      }
    },
    revokedTokens: {
      async isRevoked() {
        throw econnrefused();
      }
    }
  };
}

test('C2-FINDING-2 FIXED: healthy Redis cache miss (0 errors) + PostgreSQL ECONNREFUSED fails closed with 503 across cache.isJtiRevoked, isTokenRevokedAsync, and createAuthMiddleware', async (t) => {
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
  const { jti } = peerStore.verifySessionToken(token);
  assert.ok(jti);

  // Healthy Redis with empty store (returns null/undefined cache miss with 0 errors)
  const redisClient = createHealthyEmptyRedisClient();
  const dbRepos = createPgOutageDbRepos();

  const cache = createCacheLayer({
    redisClient,
    dbRepos,
    redisOptions: { failureThreshold: 3 }
  });
  t.after(() => cache.close());

  assert.equal(cache.l2.isHealthy(), true);
  assert.equal(cache.l2.stats().errors, 0);

  // 1) CacheManager.isJtiRevoked(jti) MUST NOT treat Redis miss as non-revoked when PostgreSQL is configured;
  // PG ECONNREFUSED must throw RevocationStoreUnavailableError (503).
  await assert.rejects(
    () => cache.isJtiRevoked(jti),
    (err) => err instanceof RevocationStoreUnavailableError && err.statusCode === 503 && err.code === 'REVOCATION_STORE_UNAVAILABLE'
  );
  assert.equal(cache.l2.stats().errors, 0);

  // 2) AuthRbacStore.isTokenRevokedAsync(jti) MUST reject with 503 when PG rejects.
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
    () => localStore.isTokenRevokedAsync(jti),
    (err) => err instanceof AuthRbacError && err.statusCode === 503 && err.code === 'REVOCATION_STORE_UNAVAILABLE'
  );

  // 3) createAuthMiddleware fails closed with HTTP 503.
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
  assert.equal(outcome.statusCode, 503);
  assert.equal(res.statusCode, 503);

  // 4) Even if cache is Redis-only (without dbRepos), AuthRbacStore with dbRepos MUST fail closed on PG outage,
  // while Redis-only cache.isJtiRevoked still succeeds when no DB repo is configured.
  const redisOnlyCache = createCacheLayer({
    redisClient: createHealthyEmptyRedisClient(),
    redisOptions: { failureThreshold: 3 }
  });
  t.after(() => redisOnlyCache.close());
  assert.equal(await redisOnlyCache.isJtiRevoked(jti), false);

  const storeWithSeparateDb = new AuthRbacStore({ tokenSecret, cache: redisOnlyCache, dbRepos });
  storeWithSeparateDb.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  storeWithSeparateDb.createUser({
    tenantId: 'acme',
    userId: 'u_1',
    email: 'u1@acme.test',
    password: 'UserPassword!123',
    role: 'viewer'
  });

  await assert.rejects(
    () => storeWithSeparateDb.isTokenRevokedAsync(jti),
    (err) => err instanceof AuthRbacError && err.statusCode === 503 && err.code === 'REVOCATION_STORE_UNAVAILABLE'
  );

  const resSeparate = {
    headersSent: false,
    statusCode: 200,
    writeHead(code) {
      this.statusCode = code;
    },
    end(payload) {
      this.body = payload;
    }
  };
  const outcomeSeparate = await createAuthMiddleware(storeWithSeparateDb, { enabled: true })(
    { method: 'GET', url: '/api/scans', headers: { authorization: `Bearer ${token}` } },
    resSeparate
  );
  assert.equal(outcomeSeparate.allowed, false);
  assert.equal(outcomeSeparate.statusCode, 503);
  assert.equal(resSeparate.statusCode, 503);
});

test('C2-FINDING-2 FIXED: replica B revokes token into PostgreSQL (Redis key missing/evicted), then PG goes down -> replica A fails closed with 503 instead of 200 OK', async (t) => {
  const tokenSecret = 'test-secret-key-at-least-32-chars-long!!';
  const pgRevoked = new Set();
  let pgOutage = false;

  const sharedDbRepos = {
    sessions: {
      async revokeTokenJti({ jti }) {
        if (pgOutage) throw Object.assign(new Error('ECONNREFUSED'), { code: 'ECONNREFUSED' });
        pgRevoked.add(jti);
        return { jti, revoked: true };
      },
      async isTokenJtiRevoked(jti) {
        if (pgOutage) throw Object.assign(new Error('ECONNREFUSED'), { code: 'ECONNREFUSED' });
        return pgRevoked.has(jti);
      }
    },
    revokedTokens: {
      async isRevoked(jti) {
        if (pgOutage) throw Object.assign(new Error('ECONNREFUSED'), { code: 'ECONNREFUSED' });
        return pgRevoked.has(jti);
      }
    }
  };

  const redisClient = createHealthyEmptyRedisClient();
  const cacheA = createCacheLayer({ redisClient, dbRepos: sharedDbRepos });
  t.after(() => cacheA.close());

  // Replica B revokes token into PG while Redis did not receive/retain the key (e.g., Redis restart/eviction)
  const storeB = new AuthRbacStore({ tokenSecret, dbRepos: sharedDbRepos });
  storeB.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  storeB.createUser({
    tenantId: 'acme',
    userId: 'u_revoked',
    email: 'revoked@acme.test',
    password: 'UserPassword!123',
    role: 'analyst'
  });
  const revokedToken = storeB.signSessionToken({ tenantId: 'acme', userId: 'u_revoked', role: 'analyst' });
  const validToken = storeB.signSessionToken({ tenantId: 'acme', userId: 'u_revoked', role: 'analyst' });
  const { jti } = storeB.verifySessionToken(revokedToken);
  const { jti: validJti } = storeB.verifySessionToken(validToken);
  await storeB.revokeSessionToken(revokedToken);
  assert.equal(pgRevoked.has(jti), true);

  // Replica A shares PG + healthy Redis (empty after failover/eviction)
  const storeA = new AuthRbacStore({ tokenSecret, cache: cacheA, dbRepos: sharedDbRepos });
  storeA.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  storeA.createUser({
    tenantId: 'acme',
    userId: 'u_revoked',
    email: 'revoked@acme.test',
    password: 'UserPassword!123',
    role: 'analyst'
  });

  // While PG is healthy, non-revoked token is confirmed valid even when Redis misses
  assert.equal(await storeA.isTokenRevokedAsync(validJti), false);

  // PG becomes unreachable
  pgOutage = true;

  // Revoked token MUST fail closed with 503 instead of failing open as 200 OK
  await assert.rejects(
    () => storeA.isTokenRevokedAsync(jti),
    (err) => err instanceof AuthRbacError && err.statusCode === 503 && err.code === 'REVOCATION_STORE_UNAVAILABLE'
  );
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
  const outcome = await createAuthMiddleware(storeA, { enabled: true })(
    { method: 'GET', url: '/api/scans', headers: { authorization: `Bearer ${revokedToken}` } },
    res
  );
  assert.equal(outcome.allowed, false);
  assert.equal(outcome.statusCode, 503);
  assert.equal(res.statusCode, 503);
});
