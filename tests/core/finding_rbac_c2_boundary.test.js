import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { AuthRbacStore, SecretVault } from '../../core/auth-rbac.js';
import { createPostgresRepositories } from '../../core/db/index.js';
import { createAppServer } from '../../core/server.js';

const TOKEN_SECRET = 'finding-rbac-c2-boundary-token-secret-0123456789abcdef';
const VAULT_KEY = 'finding-rbac-c2-boundary-vault-master-key-0123456789';

function createFastMockFetcher() {
  return async (url) => ({
    status: 200,
    url: String(url),
    headers: new Headers({ 'content-type': 'text/html; charset=utf-8' }),
    text: async () => '<html><head><title>Mock</title></head><body>ok</body></html>'
  });
}

function createMockDnsResolver(resolvedIp = '93.184.216.34') {
  return {
    async lookup(hostname) {
      if (hostname === '127.0.0.1' || hostname === 'localhost') {
        return [{ address: '127.0.0.1', family: 4 }];
      }
      return [{ address: resolvedIp, family: 4 }];
    },
    async resolve4() {
      return [resolvedIp];
    },
    async resolve6() {
      return [];
    }
  };
}

async function waitForServerJobsToSettle(server, timeoutMs = 4000) {
  const jobs = server?.context?.jobs;
  if (!(jobs instanceof Map) || jobs.size === 0) return;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const running = Array.from(jobs.values()).some(j => j.status === 'running');
    if (!running) return;
    await new Promise(r => setTimeout(r, 25));
  }
}

function startLiveServer(options = {}) {
  const server = createAppServer({
    inMemory: true,
    enableScheduler: false,
    disableRateLimit: true,
    tokenSecret: TOKEN_SECRET,
    secretVault: options.secretVault || new SecretVault({ masterKey: VAULT_KEY }),
    fetcher: options.fetcher || createFastMockFetcher(),
    dnsResolver: options.dnsResolver || createMockDnsResolver(),
    ...options
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        server,
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        close: async () => {
          await waitForServerJobsToSettle(server);
          await new Promise((res) => {
            server.emit('close');
            server.closeAllConnections?.();
            server.close(() => res());
          });
        }
      });
    });
  });
}

async function loginAs(baseUrl, email, password, tenantId = null) {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      password,
      ...(tenantId ? { tenantId } : {})
    })
  });
  assert.equal(res.status, 200, `Expected login 200 for ${email}`);
  return res.json();
}

function createAsyncStatefulRbacPgPool({ queryDelayMs = 0 } = {}) {
  const state = {
    tenants: new Map(),
    users: new Map(),
    rolePolicies: new Map(),
    apiKeys: new Map(),
    sessions: new Map(),
    revokedTokens: new Map(),
    auditLogs: [],
    scans: []
  };
  const lockChains = new Map();

  const delay = () => (queryDelayMs > 0 ? new Promise(r => setTimeout(r, queryDelayMs)) : Promise.resolve());

  async function acquireAdvisoryLock(lockKey) {
    const key = String(lockKey);
    const prev = lockChains.get(key) || Promise.resolve();
    let releaseCurrent;
    const current = new Promise(r => { releaseCurrent = r; });
    const tail = prev.then(() => current);
    lockChains.set(key, tail);
    await prev;
    return () => {
      releaseCurrent();
      if (lockChains.get(key) === tail) {
        lockChains.delete(key);
      }
    };
  }

  async function runQuery(sql, params = [], connState = null) {
    const norm = String(sql).replace(/\s+/g, ' ').trim();
    await delay();

    if (norm === 'BEGIN') {
      return { rows: [], rowCount: 0 };
    }
    if (norm === 'COMMIT' || norm === 'ROLLBACK') {
      if (connState?.releaseLock) {
        const rel = connState.releaseLock;
        connState.releaseLock = null;
        rel();
      }
      return { rows: [], rowCount: 0 };
    }
    if (norm.startsWith('SELECT pg_advisory_')) {
      const lockKey = params[0] ?? 'global';
      if (connState) {
        connState.releaseLock = await acquireAdvisoryLock(lockKey);
      }
      return { rows: [{ pg_advisory_xact_lock: '' }], rowCount: 1 };
    }

    if (norm.startsWith('INSERT INTO tenants')) {
      const now = new Date();
      const existing = state.tenants.get(params[0]);
      const row = {
        tenant_id: params[0],
        name: existing ? (params[6] ? params[1] : existing.name) : params[1],
        metadata: existing ? (params[7] ? JSON.parse(params[2]) : existing.metadata) : JSON.parse(params[2]),
        max_concurrent_scans: existing ? (params[8] ? params[3] : existing.max_concurrent_scans) : params[3],
        daily_scan_quota: existing ? (params[9] ? params[4] : existing.daily_scan_quota) : params[4],
        allowed_cidrs: existing ? (params[10] ? JSON.parse(params[5]) : existing.allowed_cidrs) : JSON.parse(params[5]),
        created_at: existing?.created_at || now,
        updated_at: now
      };
      state.tenants.set(row.tenant_id, row);
      return { rows: [{ ...row }], rowCount: 1 };
    }
    if (norm.startsWith('SELECT * FROM tenants WHERE tenant_id = $1')) {
      const row = state.tenants.get(params[0]) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (norm.startsWith('SELECT * FROM tenants ORDER BY')) {
      const rows = Array.from(state.tenants.values()).map(r => ({ ...r }));
      return { rows, rowCount: rows.length };
    }

    if (norm.startsWith('INSERT INTO users')) {
      const now = new Date();
      const row = {
        tenant_id: params[0],
        user_id: params[1],
        email: params[2],
        role: params[3],
        password_hash: params[4],
        mfa_secret_enc: params[5] ? JSON.parse(params[5]) : null,
        mfa_enabled: Boolean(params[5]),
        disabled: Boolean(params[6]),
        allow_permissions: JSON.parse(params[7]),
        deny_permissions: JSON.parse(params[8]),
        failed_login_attempts: 0,
        locked_until: null,
        last_login_at: null,
        created_at: now,
        updated_at: now
      };
      state.users.set(`${row.tenant_id}\u0000${row.user_id}`, row);
      return { rows: [{ ...row }], rowCount: 1 };
    }
    if (norm.startsWith('SELECT role, disabled, deny_permissions FROM users WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE')) {
      const row = state.users.get(`${params[0]}\u0000${params[1]}`) || null;
      return {
        rows: row
          ? [{
              role: row.role,
              disabled: Boolean(row.disabled),
              deny_permissions: Array.isArray(row.deny_permissions) ? [...row.deny_permissions] : []
            }]
          : [],
        rowCount: row ? 1 : 0
      };
    }
    if (norm.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND user_id = $2')) {
      const row = state.users.get(`${params[0]}\u0000${params[1]}`) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (norm.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND LOWER(email) = LOWER($2)')) {
      const needle = String(params[1]).toLowerCase();
      const row = Array.from(state.users.values()).find(
        u => u.tenant_id === params[0] && String(u.email || '').toLowerCase() === needle
      ) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (norm.startsWith('SELECT COUNT(*)::int AS cnt FROM users WHERE tenant_id = $1')) {
      const tenantId = params[0];
      const excludeUserId = params[1];
      const requireZeroDenies = norm.includes("jsonb_array_length(COALESCE(deny_permissions, '[]'::jsonb)) = 0");
      let cnt = 0;
      for (const u of state.users.values()) {
        if (u.tenant_id !== tenantId || u.user_id === excludeUserId) continue;
        if (u.role !== 'admin' || u.disabled) continue;
        const deny = Array.isArray(u.deny_permissions) ? u.deny_permissions : [];
        if (requireZeroDenies ? deny.length > 0 : (deny.includes('users:manage') || deny.includes('admin:manage'))) continue;
        cnt += 1;
      }
      return { rows: [{ cnt }], rowCount: 1 };
    }
    if (norm.includes('FROM users WHERE tenant_id = $1 ORDER BY')) {
      const rows = Array.from(state.users.values())
        .filter(u => u.tenant_id === params[0])
        .map(u => ({ ...u }));
      return { rows, rowCount: rows.length };
    }
    if (norm.startsWith('SELECT u.tenant_id, t.name AS tenant_name, u.user_id, u.email, u.role FROM users u')) {
      const emailParam = params[0] ? String(params[0]).toLowerCase() : null;
      const userIdParam = params[1] || null;
      const rows = Array.from(state.users.values())
        .filter(u => !u.disabled)
        .filter(
          u =>
            (emailParam && String(u.email || '').toLowerCase() === emailParam) ||
            (userIdParam && u.user_id === userIdParam)
        )
        .map(u => ({
          tenant_id: u.tenant_id,
          tenant_name: state.tenants.get(u.tenant_id)?.name || u.tenant_id,
          user_id: u.user_id,
          email: u.email,
          role: u.role
        }));
      return { rows, rowCount: rows.length };
    }
    if (norm.startsWith('UPDATE users SET email = CASE')) {
      const key = `${params[0]}\u0000${params[1]}`;
      const existing = state.users.get(key);
      if (!existing) return { rows: [], rowCount: 0 };
      const updated = {
        ...existing,
        email: params[2] ? params[3] : existing.email,
        role: params[4] ? params[5] : existing.role,
        password_hash: params[6] ? params[7] : existing.password_hash,
        mfa_secret_enc: params[8] ? (params[9] ? JSON.parse(params[9]) : null) : existing.mfa_secret_enc,
        disabled: params[10] ? Boolean(params[11]) : existing.disabled,
        failed_login_attempts: params[12] ? params[13] : existing.failed_login_attempts,
        locked_until: params[14] ? params[15] : existing.locked_until,
        last_login_at: params[16] ? params[17] : existing.last_login_at,
        allow_permissions: params[18] ? JSON.parse(params[19]) : existing.allow_permissions,
        deny_permissions: params[20] ? JSON.parse(params[21]) : existing.deny_permissions,
        updated_at: new Date()
      };
      state.users.set(key, updated);
      return { rows: [{ ...updated }], rowCount: 1 };
    }
    if (norm.startsWith('UPDATE users SET failed_login_attempts = 0')) {
      const key = `${params[0]}\u0000${params[1]}`;
      const existing = state.users.get(key);
      if (!existing) return { rows: [], rowCount: 0 };
      const updated = {
        ...existing,
        failed_login_attempts: 0,
        locked_until: null,
        last_login_at: params[2],
        updated_at: new Date()
      };
      state.users.set(key, updated);
      return { rows: [{ ...updated }], rowCount: 1 };
    }

    if (norm.startsWith('SELECT') && norm.includes('FROM tenant_role_policies WHERE tenant_id = $1 AND role = $2')) {
      const row = state.rolePolicies.get(`${params[0]}\u0000${params[1]}`) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (norm.startsWith('SELECT') && norm.includes('FROM tenant_role_policies WHERE tenant_id = $1 ORDER BY')) {
      const rows = Array.from(state.rolePolicies.values()).filter(r => r.tenant_id === params[0]);
      return { rows, rowCount: rows.length };
    }
    if (norm.startsWith('INSERT INTO tenant_role_policies')) {
      const key = `${params[0]}\u0000${params[1]}`;
      const row = {
        tenant_id: params[0],
        role: params[1],
        permissions: JSON.parse(params[2]),
        updated_by: params[3],
        updated_at: new Date()
      };
      state.rolePolicies.set(key, row);
      return { rows: [{ ...row }], rowCount: 1 };
    }

    if (norm.startsWith('INSERT INTO sessions')) {
      const row = {
        session_id: params[0],
        tenant_id: params[1],
        user_id: params[2],
        role: params[3],
        refresh_token_hash: params[4],
        family_id: params[5],
        ip_address: params[6],
        user_agent: params[7],
        expires_at: params[8],
        revoked_at: null,
        created_at: new Date()
      };
      state.sessions.set(row.session_id, row);
      return { rows: [{ ...row }], rowCount: 1 };
    }
    if (norm.startsWith('UPDATE sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND user_id = $2')) {
      let count = 0;
      const now = new Date();
      for (const sess of state.sessions.values()) {
        if (sess.tenant_id === params[0] && sess.user_id === params[1] && !sess.revoked_at) {
          sess.revoked_at = now;
          count += 1;
        }
      }
      return { rows: [], rowCount: count };
    }
    if (norm.startsWith('SELECT * FROM revoked_tokens WHERE jti = $1')) {
      const row = state.revokedTokens.get(params[0]) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO audit_logs')) {
      state.auditLogs.push({ params });
      return { rows: [{ id: state.auditLogs.length }], rowCount: 1 };
    }

    return { rows: [], rowCount: 0 };
  }

  return {
    state,
    pool: {
      connect: async () => {
        const connState = { releaseLock: null };
        return {
          query: (sql, params) => runQuery(sql, params, connState),
          release() {
            if (connState.releaseLock) {
              const rel = connState.releaseLock;
              connState.releaseLock = null;
              rel();
            }
          }
        };
      },
      query: (sql, params) => runQuery(sql, params, null),
      end: async () => {}
    }
  };
}

describe('Cycle 2 Granular RBAC Boundary Verification (C2-RBAC-1 & C2-RBAC-2)', () => {
  test('C2-RBAC-1(a) FIXED: sole active full admin adding any denyPermissions gets 400 CANNOT_LOCK_OUT_LAST_ADMIN and retains super-admin recovery', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'sole-admin',
      tenantId: 'acme',
      email: 'sole-admin@acme.test',
      password: 'SoleAdminPassword!2026',
      role: 'admin',
      denyPermissions: []
    });
    authStore.createUser({
      userId: 'viewer-1',
      tenantId: 'acme',
      email: 'viewer@acme.test',
      password: 'ViewerPassword!2026',
      role: 'viewer'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminSess = await loginAs(srv.baseUrl, 'sole-admin@acme.test', 'SoleAdminPassword!2026');

      // Step 1: Sole active full admin cannot add ANY denyPermissions (even non-admin-control ones like vault:write or scans:read)
      for (const denyPermissions of [['vault:write'], ['scans:read']]) {
        const selfDenyRes = await fetch(`${srv.baseUrl}/api/auth/users/sole-admin`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ denyPermissions })
        });
        assert.equal(selfDenyRes.status, 400);
        const selfDenyJson = await selfDenyRes.json();
        assert.equal(selfDenyJson.code, 'CANNOT_LOCK_OUT_LAST_ADMIN');
      }

      // Step 2: Tenant recovery remains intact — sole-admin can still create a second full admin
      const createAdminRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: 'recovery-admin',
          email: 'recovery@acme.test',
          password: 'RecoveryAdminPassword!2026',
          role: 'admin'
        })
      });
      assert.equal(createAdminRes.status, 201);
      const createdJson = await createAdminRes.json();
      assert.equal(createdJson.user.role, 'admin');
      assert.deepEqual(createdJson.user.denyPermissions, []);
    } finally {
      await srv.close();
    }
  });

  test('C2-RBAC-1(b) FIXED: disabling/demoting adminB when adminA has denyPermissions: [vault:write] returns 400 CANNOT_LOCK_OUT_LAST_ADMIN', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'admin-a',
      tenantId: 'acme',
      email: 'admin-a@acme.test',
      password: 'AdminAPassword!2026',
      role: 'admin',
      denyPermissions: ['vault:write']
    });
    authStore.createUser({
      userId: 'admin-b',
      tenantId: 'acme',
      email: 'admin-b@acme.test',
      password: 'AdminBPassword!2026',
      role: 'admin',
      denyPermissions: []
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminBSess = await loginAs(srv.baseUrl, 'admin-b@acme.test', 'AdminBPassword!2026');

      // Disabling, demoting, or adding denyPermissions to adminB is rejected because adminA is NOT a full super-admin
      for (const patch of [
        { disabled: true },
        { role: 'analyst' },
        { denyPermissions: ['scans:read'] }
      ]) {
        const res = await fetch(`${srv.baseUrl}/api/auth/users/admin-b`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${adminBSess.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(patch)
        });
        assert.equal(res.status, 400, `Expected 400 CANNOT_LOCK_OUT_LAST_ADMIN for ${JSON.stringify(patch)}`);
        assert.equal((await res.json()).code, 'CANNOT_LOCK_OUT_LAST_ADMIN');
      }

      // adminB remains active and can still create another full admin
      const createAdminRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminBSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: 'admin-c',
          email: 'admin-c@acme.test',
          password: 'AdminCPassword!2026',
          role: 'admin'
        })
      });
      assert.equal(createAdminRes.status, 201);
    } finally {
      await srv.close();
    }
  });

  test('C2-RBAC-1(c) FIXED: interleaved updateUserGuarded re-evaluates locked PostgreSQL row and rejects disabling sole active admin u2 with 400 CANNOT_LOCK_OUT_LAST_ADMIN', async () => {
    const { pool } = createAsyncStatefulRbacPgPool({ queryDelayMs: 5 });
    const reposA = createPostgresRepositories(pool);
    const reposB = createPostgresRepositories(pool);

    await reposA.tenants.upsertTenant({ tenantId: 'acme', name: 'Acme Interleave' });

    const storeA = new AuthRbacStore({ tokenSecret: TOKEN_SECRET, dbRepos: reposA });
    const storeB = new AuthRbacStore({ tokenSecret: TOKEN_SECRET, dbRepos: reposB });
    storeA.createOrg({ tenantId: 'acme', name: 'Acme Interleave' });

    await storeA.createUserPersisted({
      userId: 'u1',
      tenantId: 'acme',
      email: 'u1@acme.test',
      password: 'U1AdminPassword!2026',
      role: 'admin'
    });
    await storeA.createUserPersisted({
      userId: 'u2',
      tenantId: 'acme',
      email: 'u2@acme.test',
      password: 'U2ViewerPassword!2026',
      role: 'viewer'
    });
    await storeB.hydrateFromDb(reposB);

    let signalEnteredGuarded;
    const enteredGuarded = new Promise(r => { signalEnteredGuarded = r; });
    let releaseGuarded;
    const gateGuarded = new Promise(r => { releaseGuarded = r; });
    let observedGuardedCall = null;

    // Deterministically pause replicaA right after updateUserPersisted computes pre-lock requireRemainingActiveAdmin
    // and immediately before updateUserGuarded enters BEGIN + pg_advisory_xact_lock.
    const origUpdateUserGuarded = reposA.users.updateUserGuarded.bind(reposA.users);
    reposA.users.updateUserGuarded = async (params) => {
      if (!observedGuardedCall && params?.userId === 'u2' && params?.patch?.disabled === true) {
        observedGuardedCall = { ...params, patch: { ...params.patch } };
        signalEnteredGuarded();
        await gateGuarded;
      }
      return origUpdateUserGuarded(params);
    };

    const replicaA = await startLiveServer({ authEnabled: true, authStore: storeA, dbRepos: reposA });
    const replicaB = await startLiveServer({ authEnabled: true, authStore: storeB, dbRepos: reposB });
    try {
      const u1SessA = await loginAs(replicaA.baseUrl, 'u1@acme.test', 'U1AdminPassword!2026');
      const u1SessB = await loginAs(replicaB.baseUrl, 'u1@acme.test', 'U1AdminPassword!2026');

      // 1. Replica A initiates PATCH /api/auth/users/u2 { disabled: true } while u2 is still viewer
      const disableU2Promise = fetch(`${replicaA.baseUrl}/api/auth/users/u2`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${u1SessA.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true })
      });

      await enteredGuarded;
      assert.equal(observedGuardedCall.requireRemainingActiveAdmin, false);

      // 2. Overlapping Replica B promotes u2 to admin and disables u1, making u2 the sole active admin in PostgreSQL
      const promoteU2Res = await fetch(`${replicaB.baseUrl}/api/auth/users/u2`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${u1SessB.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: 'admin' })
      });
      assert.equal(promoteU2Res.status, 200);

      const disableU1Res = await fetch(`${replicaB.baseUrl}/api/auth/users/u1`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${u1SessB.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true })
      });
      assert.equal(disableU1Res.status, 200);

      // 3. Replica A enters updateUserGuarded with stale requireRemainingActiveAdmin: false;
      // updateUserGuarded locks u2 FOR UPDATE, detects u2 is now sole active full admin, rolls back and throws 400!
      releaseGuarded();
      const disableU2Res = await disableU2Promise;
      assert.equal(disableU2Res.status, 400);
      assert.equal((await disableU2Res.json()).code, 'CANNOT_LOCK_OUT_LAST_ADMIN');

      const dbUsers = await reposB.users.listUsers('acme', { limit: 50 });
      const activeAdmins = dbUsers.filter(u => u.role === 'admin' && !u.disabled);
      assert.equal(activeAdmins.length, 1, 'Sole active admin u2 remains active in PostgreSQL');
      const u1Row = dbUsers.find(u => u.userId === 'u1');
      const u2Row = dbUsers.find(u => u.userId === 'u2');
      assert.equal(u1Row.disabled, true);
      assert.equal(u2Row.role, 'admin');
      assert.equal(u2Row.disabled, false);

      // 4. Verify PostgreSQL COUNT(*) excludes admins with non-empty deny_permissions even when updateUserGuarded is called directly
      await reposB.users.updateUserGuarded({
        tenantId: 'acme',
        userId: 'u1',
        patch: { disabled: false, denyPermissions: ['vault:write'] }
      });
      await assert.rejects(
        () =>
          reposB.users.updateUserGuarded({
            tenantId: 'acme',
            userId: 'u2',
            patch: { denyPermissions: ['vault:write'] },
            requireRemainingActiveAdmin: false
          }),
        (err) => err?.code === 'CANNOT_LOCK_OUT_LAST_ADMIN' && err?.statusCode === 400
      );
    } finally {
      await replicaA.close();
      await replicaB.close();
    }
  });

  test('C2-RBAC-2(a) FIXED: viewer/analyst without cves:sync are blocked (403) on built-in feed fetches and confirm-db, while offline coverage/audit and admin feed sync + blackout succeed', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme CVE' });
    authStore.createUser({
      userId: 'viewer-1',
      tenantId: 'acme',
      email: 'viewer@acme.test',
      password: 'ViewerPassword!2026',
      role: 'viewer'
    });
    authStore.createUser({
      userId: 'analyst-1',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'AnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'admin-1',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!2026',
      role: 'admin'
    });

    const fetcherCalls = [];
    const spyFetcher = async (url, reqOpts = {}) => {
      fetcherCalls.push({ url: String(url), method: reqOpts.method || 'GET' });
      return {
        status: 200,
        url: String(url),
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify({ results: [{ vulns: [] }] })
      };
    };

    const srv = await startLiveServer({ authEnabled: true, authStore, fetcher: spyFetcher });
    try {
      const viewerSess = await loginAs(srv.baseUrl, 'viewer@acme.test', 'ViewerPassword!2026');
      const analystSess = await loginAs(srv.baseUrl, 'analyst@acme.test', 'AnalystPassword!2026');
      const adminSess = await loginAs(srv.baseUrl, 'admin@acme.test', 'AdminPassword!2026');

      // 1. Viewer (scans:read only, lacking cves:sync) is blocked on GET /api/cves/coverage whenever external feed fetch would run
      for (const qs of [
        '?feed=1&provider=osv',
        '?feed=1',
        '?provider=osv',
        '?feed=0&provider=osv'
      ]) {
        const covRes = await fetch(`${srv.baseUrl}/api/cves/coverage${qs}`, {
          headers: { Authorization: `Bearer ${viewerSess.token}` }
        });
        assert.equal(covRes.status, 403, `Expected 403 for viewer on GET /api/cves/coverage${qs}`);
        const covJson = await covRes.json();
        assert.equal(covJson.code, 'PERMISSION_DENIED');
        assert.equal(covJson.requiredPermission, 'cves:sync');
      }
      assert.equal(fetcherCalls.length, 0);

      // 2. Default offline GET /api/cves/coverage remains accessible to viewer (scans:read)
      for (const offlineQs of ['', '?tech=nextjs&feed=0']) {
        const offlineCovRes = await fetch(`${srv.baseUrl}/api/cves/coverage${offlineQs}`, {
          headers: { Authorization: `Bearer ${viewerSess.token}` }
        });
        assert.equal(offlineCovRes.status, 200, `Expected 200 for viewer offline GET /api/cves/coverage${offlineQs}`);
        const offlineCovJson = await offlineCovRes.json();
        assert.equal(offlineCovJson.source.feedAttempted, false);
      }
      assert.equal(fetcherCalls.length, 0);

      // 3. Analyst (scans:write, lacking cves:sync) is blocked on POST /api/cves/audit feed fetches and POST /api/cves/confirm-db
      for (const auditBody of [
        { includeFeed: true, provider: 'osv' },
        { includeFeed: true },
        { includeFeed: false, provider: 'osv' }
      ]) {
        const auditRes = await fetch(`${srv.baseUrl}/api/cves/audit`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${analystSess.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(auditBody)
        });
        assert.equal(auditRes.status, 403, `Expected 403 for analyst on POST /api/cves/audit ${JSON.stringify(auditBody)}`);
        const auditJson = await auditRes.json();
        assert.equal(auditJson.code, 'PERMISSION_DENIED');
        assert.equal(auditJson.requiredPermission, 'cves:sync');
      }

      for (const confirmBody of [{}, { provider: 'osv' }]) {
        const confirmRes = await fetch(`${srv.baseUrl}/api/cves/confirm-db`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${analystSess.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(confirmBody)
        });
        assert.equal(confirmRes.status, 403, `Expected 403 for analyst on POST /api/cves/confirm-db ${JSON.stringify(confirmBody)}`);
        const confirmJson = await confirmRes.json();
        assert.equal(confirmJson.code, 'PERMISSION_DENIED');
        assert.equal(confirmJson.requiredPermission, 'cves:sync');
      }
      assert.equal(fetcherCalls.length, 0);

      // 4. Analyst can still execute offline POST /api/cves/audit (no includeFeed, no provider, no dbUrl)
      const offlineAuditRes = await fetch(`${srv.baseUrl}/api/cves/audit`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${analystSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ techTags: ['nextjs'] })
      });
      assert.equal(offlineAuditRes.status, 200);
      assert.equal((await offlineAuditRes.json()).source.feedAttempted, false);
      assert.equal(fetcherCalls.length, 0);

      // 5. Admin WITH cves:sync can execute built-in feed coverage/audit/confirm-db outside blackout
      const adminCovRes = await fetch(`${srv.baseUrl}/api/cves/coverage?feed=1&provider=osv`, {
        headers: { Authorization: `Bearer ${adminSess.token}` }
      });
      assert.equal(adminCovRes.status, 200);
      const adminCovJson = await adminCovRes.json();
      assert.equal(adminCovJson.source.feedAttempted, true);
      assert.equal(adminCovJson.source.feedStatus, 'synced');

      const adminAuditRes = await fetch(`${srv.baseUrl}/api/cves/audit`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ includeFeed: true, provider: 'osv' })
      });
      assert.equal(adminAuditRes.status, 200);
      assert.equal((await adminAuditRes.json()).source.feedStatus, 'synced');

      const adminConfirmRes = await fetch(`${srv.baseUrl}/api/cves/confirm-db`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'osv' })
      });
      assert.equal(adminConfirmRes.status, 200);
      assert.equal((await adminConfirmRes.json()).source.feedStatus, 'synced');
      assert.equal(fetcherCalls.length, 3);

      // Control comparison: custom dbUrl or POST /api/cves/db-sync/run remains blocked with 403 PERMISSION_DENIED (cves:sync)
      const customUrlDenied = await fetch(`${srv.baseUrl}/api/cves/coverage?feed=1&dbUrl=${encodeURIComponent('https://example.com/feed.json')}`, {
        headers: { Authorization: `Bearer ${viewerSess.token}` }
      });
      assert.equal(customUrlDenied.status, 403);
      assert.equal((await customUrlDenied.json()).requiredPermission, 'cves:sync');

      const syncRunDenied = await fetch(`${srv.baseUrl}/api/cves/db-sync/run`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${analystSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'osv' })
      });
      assert.equal(syncRunDenied.status, 403);
      assert.equal((await syncRunDenied.json()).requiredPermission, 'cves:sync');
    } finally {
      await srv.close();
    }

    // 6. Active blackout window blocks built-in feed fetches for admin without overrideBlackout (423) and allows overrideBlackout: true (200)
    fetcherCalls.length = 0;
    const blackoutSrv = await startLiveServer({
      authEnabled: true,
      authStore,
      fetcher: spyFetcher,
      blackoutUtc: 'daily 00:00-24:00'
    });
    try {
      const adminSess = await loginAs(blackoutSrv.baseUrl, 'admin@acme.test', 'AdminPassword!2026');

      const blockedCov = await fetch(`${blackoutSrv.baseUrl}/api/cves/coverage?feed=1&provider=osv`, {
        headers: { Authorization: `Bearer ${adminSess.token}` }
      });
      assert.equal(blockedCov.status, 423);
      assert.equal((await blockedCov.json()).code, 'SCAN_BLACKOUT_WINDOW');

      const blockedAudit = await fetch(`${blackoutSrv.baseUrl}/api/cves/audit`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ includeFeed: true, provider: 'osv' })
      });
      assert.equal(blockedAudit.status, 423);
      assert.equal((await blockedAudit.json()).code, 'SCAN_BLACKOUT_WINDOW');
      assert.equal(fetcherCalls.length, 0);

      const overrideCov = await fetch(`${blackoutSrv.baseUrl}/api/cves/coverage?feed=1&provider=osv&overrideBlackout=1`, {
        headers: { Authorization: `Bearer ${adminSess.token}` }
      });
      assert.equal(overrideCov.status, 200);
      assert.equal(fetcherCalls.length, 1);
    } finally {
      await blackoutSrv.close();
    }
  });

  test('C2-RBAC-2(b) NOT_REPRODUCIBLE for unauth/role bypass: all 9 handlers without in-handler requirePrincipalAuthz are gated by authMiddleware (resolveApiRbacPolicy)', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Gate' });
    authStore.createUser({
      userId: 'viewer-1',
      tenantId: 'acme',
      email: 'viewer@acme.test',
      password: 'ViewerPassword!2026',
      role: 'viewer'
    });
    authStore.createUser({
      userId: 'runner-1',
      tenantId: 'acme',
      email: 'runner@acme.test',
      password: 'RunnerPassword!2026',
      role: 'runner'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const viewerSess = await loginAs(srv.baseUrl, 'viewer@acme.test', 'ViewerPassword!2026');
      const runnerSess = await loginAs(srv.baseUrl, 'runner@acme.test', 'RunnerPassword!2026');

      const routes = [
        { method: 'GET', path: '/api/meta', perm: 'scans:read' },
        { method: 'GET', path: '/api/cves/coverage', perm: 'scans:read' },
        { method: 'POST', path: '/api/cves/audit', perm: 'scans:write', body: {} },
        { method: 'POST', path: '/api/cves/confirm-db', perm: 'scans:write', body: {} },
        { method: 'GET', path: '/api/cves/db-sync', perm: 'scans:read' },
        { method: 'GET', path: '/api/cves/labs', perm: 'scans:read' },
        { method: 'POST', path: '/api/cves/labs/run', perm: 'scans:write', body: {} },
        { method: 'POST', path: '/api/guard/evaluate', perm: 'scans:write', body: { url: 'https://example.com' } },
        { method: 'POST', path: '/api/tools/decode', perm: 'scans:read', body: { input: 'aGVsbG8=' } }
      ];

      for (const route of routes) {
        const unauthRes = await fetch(`${srv.baseUrl}${route.path}`, {
          method: route.method,
          ...(route.body ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(route.body) } : {})
        });
        assert.equal(unauthRes.status, 401, `Expected 401 unauthenticated for ${route.method} ${route.path}`);

        const runnerRes = await fetch(`${srv.baseUrl}${route.path}`, {
          method: route.method,
          headers: {
            Authorization: `Bearer ${runnerSess.token}`,
            ...(route.body ? { 'Content-Type': 'application/json' } : {})
          },
          ...(route.body ? { body: JSON.stringify(route.body) } : {})
        });
        assert.equal(runnerRes.status, 403, `Expected 403 for runner on ${route.method} ${route.path}`);
        assert.equal((await runnerRes.json()).requiredPermission, route.perm);

        if (route.perm === 'scans:write') {
          const viewerRes = await fetch(`${srv.baseUrl}${route.path}`, {
            method: route.method,
            headers: {
              Authorization: `Bearer ${viewerSess.token}`,
              ...(route.body ? { 'Content-Type': 'application/json' } : {})
            },
            ...(route.body ? { body: JSON.stringify(route.body) } : {})
          });
          assert.equal(viewerRes.status, 403, `Expected 403 for viewer on ${route.method} ${route.path}`);
          assert.equal((await viewerRes.json()).requiredPermission, 'scans:write');
        }
      }
    } finally {
      await srv.close();
    }
  });
});
