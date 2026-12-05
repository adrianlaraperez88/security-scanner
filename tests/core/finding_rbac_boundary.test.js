import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { AuthRbacStore, SecretVault } from '../../core/auth-rbac.js';
import { generateTotpCode } from '../../core/auth-session.js';
import { createPostgresRepositories } from '../../core/db/index.js';
import { createAppServer } from '../../core/server.js';

const TOKEN_SECRET = 'finding-rbac-boundary-token-secret-0123456789abcdef';
const VAULT_KEY = 'finding-rbac-boundary-vault-master-key-0123456789';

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

function startLiveServer(options = {}) {
  const server = createAppServer({
    inMemory: true,
    enableScheduler: false,
    disableRateLimit: true,
    tokenSecret: TOKEN_SECRET,
    secretVault: options.secretVault || new SecretVault({ masterKey: VAULT_KEY }),
    fetcher: createFastMockFetcher(),
    dnsResolver: createMockDnsResolver(),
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

function createAsyncStatefulRbacPgPool({ queryDelayMs = 0, failOnListUsers = null } = {}) {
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
        if (typeof failOnListUsers === 'function' && failOnListUsers()) {
          throw new Error('Simulated DB listUsers connection failure');
        }
        const tenantId = params[0];
        const excludeUserId = params[1];
        let cnt = 0;
        for (const u of state.users.values()) {
          if (u.tenant_id !== tenantId || u.user_id === excludeUserId) continue;
          if (u.role !== 'admin' || u.disabled) continue;
          const deny = Array.isArray(u.deny_permissions) ? u.deny_permissions : [];
          if (deny.includes('users:manage') || deny.includes('admin:manage')) continue;
          cnt += 1;
        }
        return { rows: [{ cnt }], rowCount: 1 };
      }
      if (norm.includes('FROM users WHERE tenant_id = $1 ORDER BY')) {
        if (typeof failOnListUsers === 'function' && failOnListUsers()) {
          throw new Error('Simulated DB listUsers connection failure');
        }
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

describe('Granular RBAC Permanent Regression Suite (FINDING-1..6 FIXED)', () => {
  test('FINDING-1 FIXED: omitting permissions on API key mint clamps scoped keys and denied admins to caller effective permissions', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'admin-clean',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'admin-denied',
      tenantId: 'acme',
      email: 'admin-denied@acme.test',
      password: 'AdminDeniedPassword!2026',
      role: 'admin',
      denyPermissions: ['vault:write']
    });
    authStore.createUser({
      userId: 'analyst-1',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'AnalystPassword!2026',
      role: 'analyst'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminSess = await loginAs(srv.baseUrl, 'admin@acme.test', 'AdminPassword!2026');
      const deniedAdminSess = await loginAs(srv.baseUrl, 'admin-denied@acme.test', 'AdminDeniedPassword!2026');
      const analystSess = await loginAs(srv.baseUrl, 'analyst@acme.test', 'AnalystPassword!2026');

      // Control: clean admin omitting permissions still gets an unscoped (null) key
      const cleanUnscopedRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'clean-admin-unscoped' })
      });
      assert.equal(cleanUnscopedRes.status, 201);
      assert.equal((await cleanUnscopedRes.json()).apiKey.permissions, null);

      // 1a. Admin narrow scoped key restricted to ['apikeys:manage', 'scans:read']
      const narrowAdminCreateRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'narrow-admin-key',
          permissions: ['apikeys:manage', 'scans:read']
        })
      });
      assert.equal(narrowAdminCreateRes.status, 201);
      const narrowAdminKey = (await narrowAdminCreateRes.json()).apiKey.apiKey;

      // Mint new key with permissions omitted using narrowAdminKey -> clamped to caller's scope
      const mintFromNarrowAdminRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${narrowAdminKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'clamped-from-narrow-admin' })
      });
      assert.equal(mintFromNarrowAdminRes.status, 201);
      const mintedAdminPayload = (await mintFromNarrowAdminRes.json()).apiKey;
      assert.deepEqual(mintedAdminPayload.permissions, ['apikeys:manage', 'scans:read']);

      // Clamped key remains blocked on both GET /api/auth/users and POST /api/scan
      const deniedUsersRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
        headers: { Authorization: `Bearer ${mintedAdminPayload.apiKey}` }
      });
      assert.equal(deniedUsersRes.status, 403);
      assert.equal((await deniedUsersRes.json()).requiredPermission, 'users:manage');

      const deniedScanRes = await fetch(`${srv.baseUrl}/api/scan`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${mintedAdminPayload.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: 'https://example.com', oastMode: 'off', maxDepth: 0, checks: ['headers'] })
      });
      assert.equal(deniedScanRes.status, 403);
      assert.equal((await deniedScanRes.json()).requiredPermission, 'scans:write');

      // 1b. Analyst narrow scoped key restricted to ['apikeys:manage', 'scans:read']
      const narrowAnalystCreateRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${analystSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'narrow-analyst-key',
          permissions: ['apikeys:manage', 'scans:read']
        })
      });
      assert.equal(narrowAnalystCreateRes.status, 201);
      const narrowAnalystKey = (await narrowAnalystCreateRes.json()).apiKey.apiKey;

      const mintFromNarrowAnalystRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${narrowAnalystKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'clamped-from-narrow-analyst' })
      });
      assert.equal(mintFromNarrowAnalystRes.status, 201);
      const mintedAnalystKey = (await mintFromNarrowAnalystRes.json()).apiKey;
      assert.deepEqual(mintedAnalystKey.permissions, ['apikeys:manage', 'scans:read']);

      const analystScanBlocked = await fetch(`${srv.baseUrl}/api/scan`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${mintedAnalystKey.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: 'https://example.com', oastMode: 'off', maxDepth: 0, checks: ['headers'] })
      });
      assert.equal(analystScanBlocked.status, 403);
      assert.equal((await analystScanBlocked.json()).requiredPermission, 'scans:write');

      // 1c. Admin with denyPermissions: ['vault:write'] minting unbound key (userId: null, no permissions)
      const unboundMintRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${deniedAdminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'unbound-admin-key', userId: null })
      });
      assert.equal(unboundMintRes.status, 201);
      const unboundKeyPayload = (await unboundMintRes.json()).apiKey;
      assert.equal(unboundKeyPayload.userId, null);
      assert.equal(unboundKeyPayload.role, 'admin');
      assert.ok(Array.isArray(unboundKeyPayload.permissions), 'Denied admin unbound key must be clamped to explicit permissions array');
      assert.equal(unboundKeyPayload.permissions.includes('vault:write'), false);

      const unboundVaultBlocked = await fetch(`${srv.baseUrl}/api/vault/secrets`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${unboundKeyPayload.apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'UNBOUND_BLOCKED', value: 'secret-value-1234' })
      });
      assert.equal(unboundVaultBlocked.status, 403);
      assert.equal((await unboundVaultBlocked.json()).requiredPermission, 'vault:write');
    } finally {
      await srv.close();
    }
  });

  test('FINDING-2 FIXED: users:manage callers and scoped keys cannot escalate privileges via roles, user creation, or self/target updates', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'seed-admin',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'admin-denied',
      tenantId: 'acme',
      email: 'admin-denied@acme.test',
      password: 'AdminDeniedPassword!2026',
      role: 'admin',
      denyPermissions: ['vault:write']
    });
    authStore.createUser({
      userId: 'analyst-user-mgr',
      tenantId: 'acme',
      email: 'usermgr@acme.test',
      password: 'UserMgrPassword!2026',
      role: 'analyst',
      allowPermissions: ['users:manage']
    });
    authStore.createUser({
      userId: 'analyst-plain',
      tenantId: 'acme',
      email: 'plain@acme.test',
      password: 'PlainPassword!2026',
      role: 'analyst'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminSess = await loginAs(srv.baseUrl, 'admin@acme.test', 'AdminPassword!2026');
      const deniedAdminSess = await loginAs(srv.baseUrl, 'admin-denied@acme.test', 'AdminDeniedPassword!2026');
      const userMgrSess = await loginAs(srv.baseUrl, 'usermgr@acme.test', 'UserMgrPassword!2026');
      const plainAnalystSess = await loginAs(srv.baseUrl, 'plain@acme.test', 'PlainPassword!2026');

      const scopedUsersManageRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'users-manage-only',
          userId: 'analyst-user-mgr',
          role: 'analyst',
          permissions: ['users:manage']
        })
      });
      assert.equal(scopedUsersManageRes.status, 201);
      const scopedUsersManageKey = (await scopedUsersManageRes.json()).apiKey.apiKey;

      // 2(c) PUT /api/auth/roles/analyst blocked for scoped ['users:manage'] key and analyst lacking vault:write/admin:manage
      const scopedPutRoleRes = await fetch(`${srv.baseUrl}/api/auth/roles/analyst`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${scopedUsersManageKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ permissions: ['scans:read', 'vault:write', 'system:doctor:probe'] })
      });
      assert.equal(scopedPutRoleRes.status, 403);
      assert.equal((await scopedPutRoleRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      const userMgrPutRoleRes = await fetch(`${srv.baseUrl}/api/auth/roles/analyst`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${userMgrSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ permissions: ['scans:read', 'vault:write', 'system:doctor:probe'] })
      });
      assert.equal(userMgrPutRoleRes.status, 403);
      assert.equal((await userMgrPutRoleRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // Analyst cannot add users:manage to own analyst role policy without admin:manage
      const userMgrPutSelfRoleRes = await fetch(`${srv.baseUrl}/api/auth/roles/analyst`, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${userMgrSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ permissions: ['scans:read', 'users:manage'] })
      });
      assert.equal(userMgrPutSelfRoleRes.status, 403);
      assert.equal((await userMgrPutSelfRoleRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // DELETE /api/auth/roles/analyst blocked for scoped ['users:manage'] key lacking default analyst permissions
      const scopedDelRoleRes = await fetch(`${srv.baseUrl}/api/auth/roles/analyst`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${scopedUsersManageKey}` }
      });
      assert.equal(scopedDelRoleRes.status, 403);
      assert.equal((await scopedDelRoleRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // Plain analyst still cannot call POST /api/vault/secrets
      const plainVaultBlocked = await fetch(`${srv.baseUrl}/api/vault/secrets`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${plainAnalystSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'SHOULD_STAY_BLOCKED', value: 'secret-value-1234' })
      });
      assert.equal(plainVaultBlocked.status, 403);

      // Scoped ['users:manage'] key cannot PATCH target analyst up to admin or grant unheld allowPermissions
      const scopedPromotePlainRes = await fetch(`${srv.baseUrl}/api/auth/users/analyst-plain`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${scopedUsersManageKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: 'admin', allowPermissions: ['vault:write'] })
      });
      assert.equal(scopedPromotePlainRes.status, 403);
      assert.equal((await scopedPromotePlainRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // Scoped ['users:manage'] key cannot modify an existing admin user
      const scopedTouchAdminRes = await fetch(`${srv.baseUrl}/api/auth/users/seed-admin`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${scopedUsersManageKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true })
      });
      assert.equal(scopedTouchAdminRes.status, 403);
      assert.equal((await scopedTouchAdminRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // 2(b) POST /api/auth/users creating admin or granting unheld permissions rejected
      for (const token of [scopedUsersManageKey, userMgrSess.token, deniedAdminSess.token]) {
        const createAdminRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            userId: `rogue-admin-${Math.random().toString(16).slice(2, 8)}`,
            email: `rogue-${Math.random().toString(16).slice(2, 8)}@acme.test`,
            password: 'RogueAdminPassword!2026',
            role: 'admin'
          })
        });
        assert.equal(createAdminRes.status, 403);
        assert.equal((await createAdminRes.json()).code, 'PERMISSION_ESCALATION_DENIED');
      }

      const createWithAllowRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${userMgrSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: 'escalated-viewer',
          email: 'esc-viewer@acme.test',
          password: 'EscViewerPassword!2026',
          role: 'viewer',
          allowPermissions: ['vault:write']
        })
      });
      assert.equal(createWithAllowRes.status, 403);
      assert.equal((await createWithAllowRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // 2(a) Self-promotion & self-removal of denyPermissions rejected
      const selfPromoteRes = await fetch(`${srv.baseUrl}/api/auth/users/analyst-user-mgr`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${userMgrSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: 'admin', allowPermissions: ['vault:write'] })
      });
      assert.equal(selfPromoteRes.status, 403);
      assert.equal((await selfPromoteRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      const selfClearDenyRes = await fetch(`${srv.baseUrl}/api/auth/users/admin-denied`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${deniedAdminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ denyPermissions: [] })
      });
      assert.equal(selfClearDenyRes.status, 403);
      assert.equal((await selfClearDenyRes.json()).code, 'PERMISSION_ESCALATION_DENIED');

      // Verify analyst-user-mgr still cannot read audit logs
      const adminAuditRes = await fetch(`${srv.baseUrl}/api/auth/audit`, {
        headers: { Authorization: `Bearer ${userMgrSess.token}` }
      });
      assert.equal(adminAuditRes.status, 403);

      // Legitimate least-privilege management within caller's ceiling still works (e.g., userMgr creates viewer)
      const validViewerRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${userMgrSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userId: 'legit-viewer',
          email: 'legit-viewer@acme.test',
          password: 'LegitViewerPassword!2026',
          role: 'viewer',
          allowPermissions: ['system:doctor']
        })
      });
      assert.equal(validViewerRes.status, 201);
    } finally {
      await srv.close();
    }
  });

  test('FINDING-3(a) FIXED: CANNOT_LOCK_OUT_LAST_ADMIN rejects disabling/demoting last full admin when remaining admin lacks admin:manage or users:manage', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'admin-a',
      tenantId: 'acme',
      email: 'admin-a@acme.test',
      password: 'AdminAPassword!2026',
      role: 'admin',
      denyPermissions: ['admin:manage']
    });
    authStore.createUser({
      userId: 'admin-b',
      tenantId: 'acme',
      email: 'admin-b@acme.test',
      password: 'AdminBPassword!2026',
      role: 'admin'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminBSess = await loginAs(srv.baseUrl, 'admin-b@acme.test', 'AdminBPassword!2026');

      for (const patch of [
        { disabled: true },
        { role: 'analyst' },
        { denyPermissions: ['admin:manage'] },
        { denyPermissions: ['users:manage'] }
      ]) {
        const res = await fetch(`${srv.baseUrl}/api/auth/users/admin-b`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${adminBSess.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(patch)
        });
        assert.equal(res.status, 400, `Expected 400 CANNOT_LOCK_OUT_LAST_ADMIN for ${JSON.stringify(patch)}`);
        const json = await res.json();
        assert.equal(json.code, 'CANNOT_LOCK_OUT_LAST_ADMIN');
      }

      // admin-b remains active and retains full admin permissions
      const usersRes = await fetch(`${srv.baseUrl}/api/auth/users`, {
        headers: { Authorization: `Bearer ${adminBSess.token}` }
      });
      assert.equal(usersRes.status, 200);
      const usersJson = await usersRes.json();
      const activeFullAdmins = usersJson.users.filter(
        u => !u.disabled && u.role === 'admin' && u.effectivePermissions.includes('admin:manage') && u.effectivePermissions.includes('users:manage')
      );
      assert.equal(activeFullAdmins.length, 1);
      assert.equal(activeFullAdmins[0].userId, 'admin-b');
    } finally {
      await srv.close();
    }
  });

  test('FINDING-3(b) FIXED: Concurrent Promise.all disabling last 2 active admins serializes atomically across single and multi-replica servers', async () => {
    // Part 1: Single replica concurrent Promise.all
    const { pool } = createAsyncStatefulRbacPgPool({ queryDelayMs: 15 });
    const dbRepos = createPostgresRepositories(pool);
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET, dbRepos });

    await dbRepos.tenants.upsertTenant({ tenantId: 'acme', name: 'Acme Race' });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Race' });
    await authStore.createUserPersisted({
      userId: 'race-admin-1',
      tenantId: 'acme',
      email: 'race1@acme.test',
      password: 'Race1Password!2026',
      role: 'admin'
    });
    await authStore.createUserPersisted({
      userId: 'race-admin-2',
      tenantId: 'acme',
      email: 'race2@acme.test',
      password: 'Race2Password!2026',
      role: 'admin'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore, dbRepos });
    try {
      const sess1 = await loginAs(srv.baseUrl, 'race1@acme.test', 'Race1Password!2026');
      const sess2 = await loginAs(srv.baseUrl, 'race2@acme.test', 'Race2Password!2026');

      const [res1, res2] = await Promise.all([
        fetch(`${srv.baseUrl}/api/auth/users/race-admin-1`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${sess2.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ disabled: true })
        }),
        fetch(`${srv.baseUrl}/api/auth/users/race-admin-2`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${sess1.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ disabled: true })
        })
      ]);

      const statuses = [res1.status, res2.status].sort((a, b) => a - b);
      assert.deepEqual(statuses, [200, 400]);
      const rejectedBody = res1.status === 400 ? await res1.json() : await res2.json();
      assert.equal(rejectedBody.code, 'CANNOT_LOCK_OUT_LAST_ADMIN');

      const dbUsers = await dbRepos.users.listUsers('acme', { limit: 50 });
      const activeAdmins = dbUsers.filter(u => !u.disabled && u.role === 'admin');
      assert.equal(activeAdmins.length, 1);
    } finally {
      await srv.close();
    }

    // Part 2: Multi-replica concurrent Promise.all across 2 independent AuthRbacStore replicas sharing PostgreSQL pg_advisory_xact_lock
    const { pool: repPool } = createAsyncStatefulRbacPgPool({ queryDelayMs: 15 });
    const repRepos = createPostgresRepositories(repPool);
    const sharedSecret = 'multi-replica-race-shared-jwt-secret-0123456789';
    await repRepos.tenants.upsertTenant({ tenantId: 'acme', name: 'Acme MultiRace' });

    const storeA = new AuthRbacStore({ tokenSecret: sharedSecret, dbRepos: repRepos });
    const storeB = new AuthRbacStore({ tokenSecret: sharedSecret, dbRepos: repRepos });
    storeA.createOrg({ tenantId: 'acme', name: 'Acme MultiRace' });
    await storeA.createUserPersisted({
      userId: 'rep-admin-1',
      tenantId: 'acme',
      email: 'rep1@acme.test',
      password: 'Rep1Password!2026',
      role: 'admin'
    });
    await storeA.createUserPersisted({
      userId: 'rep-admin-2',
      tenantId: 'acme',
      email: 'rep2@acme.test',
      password: 'Rep2Password!2026',
      role: 'admin'
    });
    await storeB.hydrateFromDb(repRepos);

    const replicaA = await startLiveServer({ authEnabled: true, authStore: storeA, dbRepos: repRepos, tokenSecret: sharedSecret });
    const replicaB = await startLiveServer({ authEnabled: true, authStore: storeB, dbRepos: repRepos, tokenSecret: sharedSecret });
    try {
      const repSess1 = await loginAs(replicaA.baseUrl, 'rep1@acme.test', 'Rep1Password!2026');
      const repSess2 = await loginAs(replicaB.baseUrl, 'rep2@acme.test', 'Rep2Password!2026');

      const [rA, rB] = await Promise.all([
        fetch(`${replicaA.baseUrl}/api/auth/users/rep-admin-1`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${repSess2.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ disabled: true })
        }),
        fetch(`${replicaB.baseUrl}/api/auth/users/rep-admin-2`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${repSess1.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ disabled: true })
        })
      ]);

      const repStatuses = [rA.status, rB.status].sort((a, b) => a - b);
      assert.deepEqual(repStatuses, [200, 400]);
      const repRejected = rA.status === 400 ? await rA.json() : await rB.json();
      assert.equal(repRejected.code, 'CANNOT_LOCK_OUT_LAST_ADMIN');

      const repDbUsers = await repRepos.users.listUsers('acme', { limit: 50 });
      assert.equal(repDbUsers.filter(u => !u.disabled && u.role === 'admin').length, 1);
    } finally {
      await replicaA.close();
      await replicaB.close();
    }
  });

  test('FINDING-3(c) FIXED: DB listUsers failure fails closed with 503 AUTH_STORE_UNAVAILABLE and trusts PostgreSQL over stale local cache', async () => {
    let shouldFailListUsers = false;
    const { pool, state } = createAsyncStatefulRbacPgPool({
      queryDelayMs: 5,
      failOnListUsers: () => shouldFailListUsers
    });
    const dbRepos = createPostgresRepositories(pool);
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET, dbRepos });

    await dbRepos.tenants.upsertTenant({ tenantId: 'acme', name: 'Acme FailClosed' });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme FailClosed' });
    await authStore.createUserPersisted({
      userId: 'cache-admin-1',
      tenantId: 'acme',
      email: 'cadmin1@acme.test',
      password: 'CacheAdmin1Password!2026',
      role: 'admin'
    });
    await authStore.createUserPersisted({
      userId: 'cache-admin-2',
      tenantId: 'acme',
      email: 'cadmin2@acme.test',
      password: 'CacheAdmin2Password!2026',
      role: 'admin'
    });

    // Simulate another replica disabling cache-admin-2 directly in PostgreSQL, leaving local cache stale
    state.users.get('acme\u0000cache-admin-2').disabled = true;
    // Simulate transient DB listUsers failure
    shouldFailListUsers = true;

    const srv = await startLiveServer({ authEnabled: true, authStore, dbRepos });
    try {
      const sess1 = await loginAs(srv.baseUrl, 'cadmin1@acme.test', 'CacheAdmin1Password!2026');
      const res503 = await fetch(`${srv.baseUrl}/api/auth/users/cache-admin-1`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${sess1.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true })
      });

      assert.equal(res503.status, 503);
      assert.equal((await res503.json()).code, 'AUTH_STORE_UNAVAILABLE');

      // When DB recovers, PostgreSQL is trusted over stale local cache -> 400 CANNOT_LOCK_OUT_LAST_ADMIN
      shouldFailListUsers = false;
      const res400 = await fetch(`${srv.baseUrl}/api/auth/users/cache-admin-1`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${sess1.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true })
      });
      assert.equal(res400.status, 400);
      assert.equal((await res400.json()).code, 'CANNOT_LOCK_OUT_LAST_ADMIN');

      const dbUsers = await dbRepos.users.listUsers('acme', { limit: 50 });
      assert.equal(dbUsers.filter(u => !u.disabled && u.role === 'admin').length, 1);
    } finally {
      await srv.close();
    }
  });

  test('FINDING-4 FIXED: scoped API keys and denied admins cannot bypass blackout, allowPrivate, real-ip CIDRs, or cross-user key isolation', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Deployed' });
    authStore.createUser({
      userId: 'admin-clean',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'admin-denied',
      tenantId: 'acme',
      email: 'admin-denied@acme.test',
      password: 'AdminDeniedPassword!2026',
      role: 'admin',
      denyPermissions: ['admin:manage', 'users:manage']
    });
    authStore.createUser({
      userId: 'analyst-1',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'AnalystPassword!2026',
      role: 'analyst'
    });

    const srvBlackout = await startLiveServer({
      authEnabled: true,
      authStore,
      deployedMode: true,
      requireDomainVerification: true,
      blackoutUtc: 'daily 00:00-24:00'
    });
    const srvNoBlackout = await startLiveServer({
      authEnabled: true,
      authStore,
      deployedMode: true,
      requireDomainVerification: true
    });

    try {
      const adminSess = await loginAs(srvBlackout.baseUrl, 'admin@acme.test', 'AdminPassword!2026');
      const deniedAdminSess = await loginAs(srvBlackout.baseUrl, 'admin-denied@acme.test', 'AdminDeniedPassword!2026');
      const analystSess = await loginAs(srvBlackout.baseUrl, 'analyst@acme.test', 'AnalystPassword!2026');

      const scanWriteKeyRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'scan-write-only', role: 'admin', permissions: ['scans:write'] })
      });
      assert.equal(scanWriteKeyRes.status, 201);
      const scanWriteKey = (await scanWriteKeyRes.json()).apiKey.apiKey;

      const apikeysOnlyRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'apikeys-only', role: 'admin', permissions: ['apikeys:manage'] })
      });
      assert.equal(apikeysOnlyRes.status, 201);
      const apikeysOnlyKey = (await apikeysOnlyRes.json()).apiKey.apiKey;

      // 4(a) Scoped ['scans:write'] key AND denied admin are blocked on overrideBlackout AND deployedMode allowPrivate + /api/real-ip!
      for (const token of [scanWriteKey, deniedAdminSess.token, analystSess.token]) {
        const blackoutBlocked = await fetch(`${srvBlackout.baseUrl}/api/scan`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target: 'http://127.0.0.1:9999',
            allowPrivate: true,
            overrideBlackout: true,
            oastMode: 'off',
            maxDepth: 0,
            checks: ['headers']
          })
        });
        assert.equal(blackoutBlocked.status, 423);
        assert.equal((await blackoutBlocked.json()).code, 'SCAN_BLACKOUT_WINDOW');

        const privateBlocked = await fetch(`${srvNoBlackout.baseUrl}/api/scan`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target: 'http://127.0.0.1:9999',
            allowPrivate: true,
            oastMode: 'off',
            maxDepth: 0,
            checks: ['headers']
          })
        });
        assert.equal(privateBlocked.status, 403);
        assert.equal((await privateBlocked.json()).code, 'PRIVATE_TARGET_FORBIDDEN');

        const realIpPrivateBlocked = await fetch(`${srvNoBlackout.baseUrl}/api/real-ip`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target: 'http://127.0.0.1:9999',
            allowPrivate: true,
            verifyCandidates: false
          })
        });
        assert.equal(realIpPrivateBlocked.status, 403);
        assert.equal((await realIpPrivateBlocked.json()).code, 'PRIVATE_TARGET_FORBIDDEN');
      }

      // Clean full admin still succeeds on blackout override
      const adminOverrideOk = await fetch(`${srvBlackout.baseUrl}/api/scan`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: 'http://127.0.0.1:9999',
          allowPrivate: true,
          overrideBlackout: true,
          oastMode: 'off',
          maxDepth: 0,
          checks: ['headers']
        })
      });
      assert.equal(adminOverrideOk.status, 202);

      // 4(b) Cross-user API key isolation enforced for denied admin & scoped ['apikeys:manage'] key
      const analystKeyRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${analystSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'analyst-personal-key' })
      });
      assert.equal(analystKeyRes.status, 201);
      const analystKeyId = (await analystKeyRes.json()).apiKey.keyId;

      for (const restrictedToken of [deniedAdminSess.token, apikeysOnlyKey]) {
        const listRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys`, {
          headers: { Authorization: `Bearer ${restrictedToken}` }
        });
        assert.equal(listRes.status, 200);
        assert.equal((await listRes.json()).apiKeys.some(k => k.keyId === analystKeyId), false);

        const mintOtherRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${restrictedToken}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            userId: 'analyst-1',
            role: 'analyst',
            name: 'minted-for-other',
            permissions: ['apikeys:manage']
          })
        });
        assert.equal(mintOtherRes.status, 403);

        const deleteOtherRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys/${encodeURIComponent(analystKeyId)}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${restrictedToken}` }
        });
        assert.equal(deleteOtherRes.status, 403);
      }

      // Clean full admin can list and revoke analyst's key
      const adminListRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys`, {
        headers: { Authorization: `Bearer ${adminSess.token}` }
      });
      assert.equal(adminListRes.status, 200);
      assert.ok((await adminListRes.json()).apiKeys.some(k => k.keyId === analystKeyId));

      const adminDeleteOtherRes = await fetch(`${srvBlackout.baseUrl}/api/auth/api-keys/${encodeURIComponent(analystKeyId)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminSess.token}` }
      });
      assert.equal(adminDeleteOtherRes.status, 200);
    } finally {
      await srvBlackout.close();
      await srvNoBlackout.close();
    }
  });

  test('FINDING-5 FIXED: POST /api/auth/otp-preview requires vault:read (blocks scoped [scans:write] keys without vault:read)', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Vault' });
    authStore.createUser({
      userId: 'admin-1',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!2026',
      role: 'admin'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminSess = await loginAs(srv.baseUrl, 'admin@acme.test', 'AdminPassword!2026');
      const totpBase32 = 'JBSWY3DPEHPK3PXP';

      const varRes = await fetch(`${srv.baseUrl}/api/auth/variables`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'VAULT_TOTP_SECRET',
          value: totpBase32,
          isSecret: true
        })
      });
      assert.equal(varRes.status, 200);

      const seqRes = await fetch(`${srv.baseUrl}/api/auth/sequences`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sequenceId: 'seq-totp-vault',
          name: 'Admin MFA Sequence',
          targetUrl: 'https://example.com/login',
          otpConfig: {
            secret: totpBase32,
            digits: 6,
            period: 30,
            algorithm: 'SHA1'
          },
          actions: [
            { type: 'navigate', url: 'https://example.com/login' }
          ]
        })
      });
      assert.equal(seqRes.status, 200);

      const keyRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'scans-write-only', role: 'admin', permissions: ['scans:write'] })
      });
      assert.equal(keyRes.status, 201);
      const scansWriteKey = (await keyRes.json()).apiKey.apiKey;

      const vaultKeyRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'vault-read-only', role: 'admin', permissions: ['vault:read'] })
      });
      assert.equal(vaultKeyRes.status, 201);
      const vaultReadKey = (await vaultKeyRes.json()).apiKey.apiKey;

      // Scoped ['scans:write'] key without vault:read is denied 403 PERMISSION_DENIED on POST /api/auth/otp-preview
      const previewVarDenied = await fetch(`${srv.baseUrl}/api/auth/otp-preview`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${scansWriteKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ secret: '{{VAR:VAULT_TOTP_SECRET}}' })
      });
      assert.equal(previewVarDenied.status, 403);
      const previewVarErr = await previewVarDenied.json();
      assert.equal(previewVarErr.code, 'PERMISSION_DENIED');
      assert.equal(previewVarErr.requiredPermission, 'vault:read');

      const previewSeqDenied = await fetch(`${srv.baseUrl}/api/auth/otp-preview`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${scansWriteKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sequenceId: 'seq-totp-vault' })
      });
      assert.equal(previewSeqDenied.status, 403);
      const previewSeqErr = await previewSeqDenied.json();
      assert.equal(previewSeqErr.code, 'PERMISSION_DENIED');
      assert.equal(previewSeqErr.requiredPermission, 'vault:read');

      // Scoped ['vault:read'] key succeeds
      const previewSeqAllowed = await fetch(`${srv.baseUrl}/api/auth/otp-preview`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${vaultReadKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sequenceId: 'seq-totp-vault' })
      });
      assert.equal(previewSeqAllowed.status, 200);
      const previewSeqJson = await previewSeqAllowed.json();
      assert.equal(previewSeqJson.valid, true);
      assert.match(previewSeqJson.code, /^\d{6}$/);
      assert.equal(previewSeqJson.code, generateTotpCode(totpBase32).code);
    } finally {
      await srv.close();
    }
  });

  test('FINDING-6 FIXED: strict boolean disabled validation rejects non-booleans with 400 INVALID_DISABLED_FLAG and docs match API surface', async () => {
    const authStore = new AuthRbacStore({ tokenSecret: TOKEN_SECRET });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Docs' });
    authStore.createUser({
      userId: 'admin-1',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'target-user',
      tenantId: 'acme',
      email: 'target@acme.test',
      password: 'TargetPassword!2026',
      role: 'viewer'
    });

    const srv = await startLiveServer({ authEnabled: true, authStore });
    try {
      const adminSess = await loginAs(srv.baseUrl, 'admin@acme.test', 'AdminPassword!2026');

      // 6(a) Non-boolean disabled values rejected with 400 INVALID_DISABLED_FLAG
      for (const badDisabled of ['false', 'true', 1, 0, null]) {
        const patchRes = await fetch(`${srv.baseUrl}/api/auth/users/target-user`, {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ disabled: badDisabled })
        });
        assert.equal(patchRes.status, 400, `Expected 400 for disabled=${JSON.stringify(badDisabled)}`);
        assert.equal((await patchRes.json()).code, 'INVALID_DISABLED_FLAG');
      }

      // Confirm target-user remains enabled and can still log in
      const targetLoginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'target@acme.test', password: 'TargetPassword!2026' })
      });
      assert.equal(targetLoginRes.status, 200);

      // 6(b) POST /api/auth/api-keys returns apiKey.apiKey, NOT apiKey.key
      const keyRes = await fetch(`${srv.baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminSess.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'doc-field-check' })
      });
      assert.equal(keyRes.status, 201);
      const keyJson = await keyRes.json();
      assert.match(keyJson.apiKey.apiKey, /^secscan_[0-9a-f]{48}$/);
      assert.equal(keyJson.apiKey.key, undefined);

      // 6(c) Docs accurately reflect apiKey field, omit non-existent /api/scan/:id/stop, and list POST /api/auth/otp-preview under vault:read
      const docsSrc = fs.readFileSync(path.resolve(process.cwd(), 'docs/permissions-and-error-reference.md'), 'utf8');
      assert.equal(docsSrc.includes('/api/scan/:id/stop'), false);
      assert.equal(/"key":\s*"secscan_/.test(docsSrc), false);
      assert.equal(/"apiKey":\s*"secscan_/.test(docsSrc), true);
      assert.equal(docsSrc.includes('POST /api/auth/otp-preview'), true);

      const serverSrc = fs.readFileSync(path.resolve(process.cwd(), 'core/server.js'), 'utf8');
      assert.equal(/\/api\/scan\/[^'"`]*\/stop/.test(serverSrc), false);
    } finally {
      await srv.close();
    }
  });
});
