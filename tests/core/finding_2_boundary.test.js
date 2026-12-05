import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { createAppServer } from '../../core/server.js';

function createSharedMockDbRepos() {
  const tenants = new Map();
  const users = new Map();
  const apiKeys = new Map();
  const revokedTokens = new Set();
  const sessions = new Map();

  return {
    tenants,
    users,
    apiKeys,
    repos: {
      tenants: {
        async upsertTenant({ tenantId, name, metadata = {} }) {
          const rec = {
            tenantId,
            name: name || tenantId,
            metadata,
            maxConcurrentScans: 3,
            dailyScanQuota: 50,
            allowedCidrs: [],
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          };
          tenants.set(tenantId, rec);
          return { ...rec };
        },
        async getTenant(tenantId) {
          const t = tenants.get(tenantId);
          return t ? { ...t } : null;
        },
        async listTenants() {
          return Array.from(tenants.values()).map(t => ({ ...t }));
        }
      },
      users: {
        async createUser({ tenantId, userId, email = null, role = 'viewer', passwordHash = null, disabled = false }) {
          const rec = {
            tenantId,
            userId,
            email: email ? String(email).toLowerCase() : null,
            role,
            passwordHash,
            disabled: Boolean(disabled),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          };
          users.set(`${tenantId}\u0000${userId}`, rec);
          return { ...rec };
        },
        async getUser(tenantId, userId) {
          const u = users.get(`${tenantId}\u0000${userId}`);
          return u ? { ...u } : null;
        },
        async getUserByEmail(tenantId, email) {
          const target = String(email || '').trim().toLowerCase();
          for (const u of users.values()) {
            if (u.tenantId === tenantId && u.email === target) return { ...u };
          }
          return null;
        },
        async listUsers(tenantId) {
          return Array.from(users.values()).filter(u => u.tenantId === tenantId).map(u => ({ ...u }));
        },
        async updateUser(tenantId, userId, patch = {}) {
          const u = users.get(`${tenantId}\u0000${userId}`);
          if (!u) return null;
          if (patch.role !== undefined) u.role = patch.role;
          if (patch.disabled !== undefined) u.disabled = Boolean(patch.disabled);
          u.updatedAt = new Date().toISOString();
          return { ...u };
        },
        async resetLoginFailures() {
          return null;
        },
        async findTenantsForIdentity(identity) {
          const email = typeof identity === 'string' ? identity.toLowerCase() : identity?.email?.toLowerCase();
          const out = [];
          for (const u of users.values()) {
            if (!u.disabled && email && u.email === email) {
              out.push({ tenantId: u.tenantId, userId: u.userId, email: u.email, role: u.role });
            }
          }
          return out;
        }
      },
      apiKeys: {
        async createApiKey({ keyId, tenantId, userId = null, role, name, prefix, keyHash, expiresAt = null }) {
          const rec = {
            keyId,
            tenantId,
            userId,
            role,
            name,
            prefix,
            keyHash,
            expiresAt,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: new Date().toISOString()
          };
          apiKeys.set(keyId, rec);
          return { ...rec };
        },
        async getApiKeyByHash(keyHash) {
          for (const k of apiKeys.values()) {
            if (k.keyHash === keyHash) return { ...k };
          }
          return null;
        },
        async getApiKeyById(tenantId, keyId) {
          const k = apiKeys.get(keyId);
          return k && k.tenantId === tenantId ? { ...k } : null;
        },
        async listApiKeys(tenantId) {
          return Array.from(apiKeys.values()).filter(k => k.tenantId === tenantId).map(k => ({ ...k }));
        },
        async revokeApiKey(tenantId, keyId) {
          const k = apiKeys.get(keyId);
          if (!k || k.tenantId !== tenantId) return null;
          k.revokedAt = k.revokedAt || new Date().toISOString();
          return { ...k };
        },
        async touchApiKeyLastUsed() {
          return null;
        }
      },
      sessions: {
        async createSession(s) {
          sessions.set(s.sessionId, { ...s, revokedAt: null });
          return { ...s, revokedAt: null };
        },
        async revokeUserSessions(tenantId, userId) {
          let count = 0;
          for (const s of sessions.values()) {
            if (s.tenantId === tenantId && s.userId === userId && !s.revokedAt) {
              s.revokedAt = new Date().toISOString();
              count += 1;
            }
          }
          return count;
        },
        async isTokenJtiRevoked(jti) {
          return revokedTokens.has(jti);
        }
      }
    }
  };
}

function startServer(options) {
  const server = createAppServer({ inMemory: true, disableRateLimit: true, enableScheduler: false, ...options });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${port}`,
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

test('FINDING-2(a) FIXED: API key created on replica A and revoked on replica B is immediately rejected by replica A', async () => {
  const { repos, apiKeys } = createSharedMockDbRepos();
  const secret = 'shared-replica-secret-at-least-32-chars!';

  const storeA = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  const storeB = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });

  await storeA.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  await storeB.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });

  const adminA = await storeA.createUserPersisted({
    tenantId: 'acme',
    userId: 'admin1',
    email: 'admin1@acme.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });

  const createdKey = await storeA.createApiKeyPersisted({
    tenantId: 'acme',
    userId: adminA.userId,
    role: 'analyst',
    name: 'ci-runner-key'
  });

  // Revoke on replica B via persisted DB path
  const revoked = await storeB.revokeApiKeyPersisted('acme', createdKey.keyId);
  assert.ok(revoked.revokedAt, 'Replica B revoked key in shared DB');
  assert.ok(apiKeys.get(createdKey.keyId).revokedAt, 'Shared DB row has revokedAt set');

  // Verify replica A rejects via authoritative DB check and syncs local #apiKeys cache
  await assert.rejects(
    () => storeA.verifyApiKeyAsync(createdKey.apiKey),
    err => err?.statusCode === 401 && /revoked/i.test(err?.message || '')
  );
  assert.throws(
    () => storeA.verifyApiKey(createdKey.apiKey),
    err => err?.statusCode === 401 && /revoked/i.test(err?.message || '')
  );

  const srvA = await startServer({ authEnabled: true, authStore: storeA, dbRepos: repos, tokenSecret: secret });
  try {
    const res = await fetch(`${srvA.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${createdKey.apiKey}` }
    });
    assert.equal(res.status, 401, 'Replica A HTTP auth middleware rejects DB-revoked API key');
  } finally {
    await srvA.close();
  }
});

test('FINDING-2(b) FIXED: user disabled, demoted, or deleted on replica B is immediately rejected or demoted on replica A', async () => {
  const { repos, users } = createSharedMockDbRepos();
  const secret = 'shared-replica-secret-at-least-32-chars!';

  const storeA = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  const storeB = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });

  await storeA.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  const adminUser = await storeA.createUserPersisted({
    tenantId: 'acme',
    userId: 'usr-admin',
    email: 'boss@acme.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });
  const demotedUser = await storeA.createUserPersisted({
    tenantId: 'acme',
    userId: 'usr-demote',
    email: 'demote@acme.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });
  // Hydrate replica B from shared DB so B knows the org and users exist
  await storeB.hydrateFromDb(repos);

  const superB = await storeB.createUserPersisted({
    tenantId: 'acme',
    userId: 'super-b',
    email: 'superb@acme.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });

  // Mint JWTs on replica A while users are active admins
  const jwt = storeA.signSessionToken({
    tenantId: 'acme',
    userId: adminUser.userId,
    role: 'admin'
  });
  const demotedJwt = storeA.signSessionToken({
    tenantId: 'acme',
    userId: demotedUser.userId,
    role: 'admin'
  });

  const srvB = await startServer({ authEnabled: true, authStore: storeB, dbRepos: repos, tokenSecret: secret });
  const srvA = await startServer({ authEnabled: true, authStore: storeA, dbRepos: repos, tokenSecret: secret });

  try {
    const bToken = storeB.signSessionToken({ tenantId: 'acme', userId: superB.userId, role: 'admin' });
    // 1. Disable and demote usr-admin on replica B
    const patchRes = await fetch(`${srvB.baseUrl}/api/auth/users/${adminUser.userId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bToken}`
      },
      body: JSON.stringify({ disabled: true, role: 'viewer' })
    });
    assert.equal(patchRes.status, 200);
    const dbUser = users.get(`acme\u0000${adminUser.userId}`);
    assert.equal(dbUser.disabled, true);
    assert.equal(dbUser.role, 'viewer');

    // Replica A immediately rejects disabled user's previously minted JWT with 401
    const resA = await fetch(`${srvA.baseUrl}/api/auth/users`, {
      headers: { Authorization: `Bearer ${jwt}` }
    });
    assert.equal(resA.status, 401, 'Replica A rejects JWT for disabled user with 401');
    const errBodyA = await resA.json();
    assert.match(errBodyA.error || '', /User account disabled/i);

    // 2. Demote usr-demote (without disabling) from admin -> viewer on replica B
    const demoteRes = await fetch(`${srvB.baseUrl}/api/auth/users/${demotedUser.userId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bToken}`
      },
      body: JSON.stringify({ role: 'viewer' })
    });
    assert.equal(demoteRes.status, 200);

    // Replica A overrides principal.role from live DB ('viewer') -> admin endpoint denied with 403
    const resDemotedAdmin = await fetch(`${srvA.baseUrl}/api/auth/users`, {
      headers: { Authorization: `Bearer ${demotedJwt}` }
    });
    assert.equal(resDemotedAdmin.status, 403, 'Replica A enforces live demoted role (403 on admin endpoint)');

    // 3. Deleted user in DB is also rejected with 401
    users.delete(`acme\u0000${demotedUser.userId}`);
    const resDeleted = await fetch(`${srvA.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${demotedJwt}` }
    });
    assert.equal(resDeleted.status, 401);
  } finally {
    await srvA.close();
    await srvB.close();
  }
});

test('FINDING-2(c) FIXED: user created on replica B can discover tenant and authenticate on replica A via async DB methods', async () => {
  const { repos, users } = createSharedMockDbRepos();
  const secret = 'shared-replica-secret-at-least-32-chars!';

  const storeA = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  const storeB = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });

  await storeB.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  await storeB.createUserPersisted({
    tenantId: 'acme',
    userId: 'new-hire',
    email: 'newhire@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });

  // Replica A has never seen 'new-hire' in local #users
  assert.equal(storeA.getUser('acme', 'new-hire'), null);

  // Auto-tenant discovery across DB works on Replica A
  const discovered = await storeA.findTenantsForIdentityAsync({ email: 'newhire@acme.test' });
  assert.equal(discovered.length, 1);
  assert.equal(discovered[0].tenantId, 'acme');
  assert.equal(discovered[0].userId, 'new-hire');

  // Authoritative async login succeeds on Replica A and populates local cache
  const authed = await storeA.authenticateUserAsync({
    tenantId: 'acme',
    email: 'newhire@acme.test',
    password: 'StrongPassword123!'
  });
  assert.equal(authed.userId, 'new-hire');
  assert.equal(authed.tenantId, 'acme');
  assert.equal(authed.role, 'analyst');

  // Wrong password fails with 401
  await assert.rejects(
    () => storeA.authenticateUserAsync({ tenantId: 'acme', email: 'newhire@acme.test', password: 'WrongPassword!' }),
    err => err?.statusCode === 401
  );

  // Disabling user on Replica B immediately blocks authenticateUserAsync on Replica A (even though cached locally)
  users.get('acme\u0000new-hire').disabled = true;
  await assert.rejects(
    () => storeA.authenticateUserAsync({ tenantId: 'acme', email: 'newhire@acme.test', password: 'StrongPassword123!' }),
    err => err?.statusCode === 401
  );
});
