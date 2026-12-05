import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  AuthRbacError,
  AuthRbacStore,
  ROLES,
  EDITABLE_ROLES,
  ROLE_PERMISSIONS,
  PERMISSION_CATALOG,
  VALID_PERMISSIONS,
  validatePermissionList,
  resolveEffectivePermissions
} from '../../core/auth-rbac.js';
import { createAppServer } from '../../core/server.js';
import { runMigrations, createPostgresRepositories } from '../../core/db/index.js';

function startLiveServer(options = {}) {
  const server = createAppServer({
    inMemory: true,
    enableScheduler: false,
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

function createMockPgPool(handler) {
  const queries = [];
  let releaseCount = 0;

  const client = {
    async query(sql, params = []) {
      const normalizedSql = String(sql).replace(/\s+/g, ' ').trim();
      const entry = { sql: normalizedSql, rawSql: String(sql), params: [...params] };
      queries.push(entry);
      if (typeof handler === 'function') {
        return await handler(normalizedSql, params, entry, queries);
      }
      return { rows: [], rowCount: 0 };
    },
    release() {
      releaseCount += 1;
    }
  };

  return {
    queries,
    getReleaseCount: () => releaseCount,
    connect: async () => client,
    query: (sql, params) => client.query(sql, params),
    end: async () => {}
  };
}

/**
 * Stateful in-memory PostgreSQL pool mock supporting tenants, users (with allow/deny),
 * tenant_role_policies, api_keys, sessions, revoked_tokens, and audit_logs.
 */
function createStatefulRbacPgPool() {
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

  const pool = createMockPgPool((sql, params) => {
    if (params.length > 0) {
      assert.ok(/\$1\b/.test(sql), `Expected parameterized $1 placeholder in SQL: ${sql}`);
    }

    if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK' || sql.startsWith('SELECT pg_advisory_')) {
      return { rows: [], rowCount: 0 };
    }

    // Tenants
    if (sql.startsWith('INSERT INTO tenants')) {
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
      return { rows: [row], rowCount: 1 };
    }
    if (sql.startsWith('SELECT * FROM tenants WHERE tenant_id = $1')) {
      const row = state.tenants.get(params[0]) || null;
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }
    if (sql.startsWith('SELECT * FROM tenants ORDER BY')) {
      const rows = Array.from(state.tenants.values());
      return { rows, rowCount: rows.length };
    }

    // Users
    if (sql.startsWith('INSERT INTO users')) {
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
      return { rows: [row], rowCount: 1 };
    }
    if (sql.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND user_id = $2')) {
      const row = state.users.get(`${params[0]}\u0000${params[1]}`) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (sql.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND LOWER(email) = LOWER($2)')) {
      const needle = String(params[1]).toLowerCase();
      const row = Array.from(state.users.values()).find(
        (u) => u.tenant_id === params[0] && String(u.email || '').toLowerCase() === needle
      ) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (sql.includes('FROM users WHERE tenant_id = $1 ORDER BY')) {
      const rows = Array.from(state.users.values()).filter((u) => u.tenant_id === params[0]);
      return { rows, rowCount: rows.length };
    }
    if (sql.startsWith('SELECT u.tenant_id, t.name AS tenant_name, u.user_id, u.email, u.role FROM users u')) {
      const emailParam = params[0] ? String(params[0]).toLowerCase() : null;
      const userIdParam = params[1] || null;
      const rows = Array.from(state.users.values())
        .filter((u) => !u.disabled)
        .filter(
          (u) =>
            (emailParam && String(u.email || '').toLowerCase() === emailParam) ||
            (userIdParam && u.user_id === userIdParam)
        )
        .map((u) => ({
          tenant_id: u.tenant_id,
          tenant_name: state.tenants.get(u.tenant_id)?.name || u.tenant_id,
          user_id: u.user_id,
          email: u.email,
          role: u.role
        }));
      return { rows, rowCount: rows.length };
    }
    if (sql.startsWith('UPDATE users SET email = CASE')) {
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
    if (sql.startsWith('UPDATE users SET failed_login_attempts = 0')) {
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

    // Tenant role policies
    if (sql.startsWith('SELECT') && sql.includes('FROM tenant_role_policies WHERE tenant_id = $1 AND role = $2')) {
      const row = state.rolePolicies.get(`${params[0]}\u0000${params[1]}`) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (sql.startsWith('SELECT') && sql.includes('FROM tenant_role_policies WHERE tenant_id = $1 ORDER BY')) {
      const rows = Array.from(state.rolePolicies.values())
        .filter((r) => r.tenant_id === params[0])
        .sort((a, b) => (a.role < b.role ? -1 : a.role > b.role ? 1 : 0));
      return { rows, rowCount: rows.length };
    }
    if (sql.startsWith('INSERT INTO tenant_role_policies')) {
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
    if (sql.startsWith('DELETE FROM tenant_role_policies WHERE tenant_id = $1 AND role = $2')) {
      const key = `${params[0]}\u0000${params[1]}`;
      const existing = state.rolePolicies.get(key);
      if (!existing) return { rows: [], rowCount: 0 };
      state.rolePolicies.delete(key);
      return { rows: [{ tenant_id: existing.tenant_id, role: existing.role }], rowCount: 1 };
    }

    // API Keys
    if (sql.startsWith('INSERT INTO api_keys')) {
      const row = {
        key_id: params[0],
        tenant_id: params[1],
        user_id: params[2],
        role: params[3],
        name: params[4],
        prefix: params[5],
        key_hash: params[6],
        expires_at: params[7],
        permissions: params[8] ? JSON.parse(params[8]) : null,
        created_at: new Date(),
        revoked_at: null,
        last_used_at: null
      };
      state.apiKeys.set(row.key_id, row);
      return { rows: [{ ...row }], rowCount: 1 };
    }
    if (sql.startsWith('SELECT * FROM api_keys WHERE key_hash = $1')) {
      const row = Array.from(state.apiKeys.values()).find((k) => k.key_hash === params[0]) || null;
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (sql.includes('FROM api_keys WHERE tenant_id = $1 AND key_id = $2')) {
      const row = state.apiKeys.get(params[1]);
      if (!row || row.tenant_id !== params[0]) return { rows: [], rowCount: 0 };
      return { rows: [{ ...row }], rowCount: 1 };
    }
    if (sql.includes('FROM api_keys WHERE tenant_id = $1 ORDER BY')) {
      const rows = Array.from(state.apiKeys.values()).filter((k) => k.tenant_id === params[0]);
      return { rows, rowCount: rows.length };
    }
    if (sql.startsWith('UPDATE api_keys SET last_used_at = $3')) {
      const row = state.apiKeys.get(params[1]);
      if (!row || row.tenant_id !== params[0]) return { rows: [], rowCount: 0 };
      row.last_used_at = params[2];
      return { rows: [{ key_id: row.key_id, tenant_id: row.tenant_id, last_used_at: row.last_used_at }], rowCount: 1 };
    }

    // Sessions & Revoked tokens
    if (sql.startsWith('INSERT INTO sessions')) {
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
      return { rows: [row], rowCount: 1 };
    }
    if (sql.startsWith('SELECT 1 FROM revoked_tokens WHERE jti = $1')) {
      const exists = state.revokedTokens.has(params[0]);
      return { rows: exists ? [{ '?column?': 1 }] : [], rowCount: exists ? 1 : 0 };
    }
    if (sql.startsWith('INSERT INTO revoked_tokens')) {
      state.revokedTokens.set(params[0], { jti: params[0], tenant_id: params[1], user_id: params[2], reason: params[3], expires_at: params[4] });
      return { rows: [state.revokedTokens.get(params[0])], rowCount: 1 };
    }

    // Audit logs
    if (sql.startsWith('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1')) {
      const last = state.auditLogs[state.auditLogs.length - 1];
      return { rows: last ? [{ seq: last.seq, entry_hash: last.entry_hash }] : [], rowCount: last ? 1 : 0 };
    }
    if (sql.startsWith('INSERT INTO audit_logs')) {
      const row = {
        seq: params[0],
        timestamp: params[1],
        tenant_id: params[2],
        actor_id: params[3],
        actor_role: params[4],
        action: params[5],
        resource: params[6],
        outcome: params[7],
        status_code: params[8],
        details: params[9] ? JSON.parse(params[9]) : null,
        prev_hash: params[10],
        entry_hash: params[11]
      };
      state.auditLogs.push(row);
      return { rows: [row], rowCount: 1 };
    }

    // Scans
    if (sql.includes('FROM scans WHERE tenant_id = $1')) {
      return { rows: [], rowCount: 0 };
    }

    return { rows: [], rowCount: 0 };
  });

  return { pool, state };
}

describe('Granular RBAC: Catalog, Precedence, Policy Routes, Escalation Guards & Multi-Replica DB', () => {
  test('Unit: PERMISSION_CATALOG, VALID_PERMISSIONS, EDITABLE_ROLES & validatePermissionList', () => {
    assert.deepEqual(EDITABLE_ROLES, ['analyst', 'viewer', 'runner']);
    assert.equal(EDITABLE_ROLES.includes('admin'), false);
    assert.ok(Array.isArray(PERMISSION_CATALOG) && PERMISSION_CATALOG.length >= 20);
    assert.ok(VALID_PERMISSIONS instanceof Set);
    assert.equal(VALID_PERMISSIONS.size, PERMISSION_CATALOG.length);
    assert.equal(VALID_PERMISSIONS.has('*'), false);

    const doctorRead = PERMISSION_CATALOG.find(p => p.id === 'system:doctor');
    const doctorProbe = PERMISSION_CATALOG.find(p => p.id === 'system:doctor:probe');
    assert.ok(doctorRead);
    assert.ok(doctorRead.defaultRoles.includes('admin'));
    assert.ok(doctorRead.defaultRoles.includes('analyst'));
    assert.equal(doctorRead.defaultRoles.includes('viewer'), false);

    assert.ok(doctorProbe);
    assert.deepEqual(doctorProbe.defaultRoles, ['admin']);
    assert.equal(doctorProbe.dangerous, true);

    for (const entry of PERMISSION_CATALOG) {
      assert.equal(typeof entry.id, 'string');
      assert.ok(entry.id.length > 0);
      assert.equal(typeof entry.category, 'string');
      assert.equal(typeof entry.label, 'string');
      assert.equal(typeof entry.description, 'string');
      assert.ok(Array.isArray(entry.defaultRoles));
    }

    // Valid normalization: trims, deduplicates, sorts
    assert.deepEqual(
      validatePermissionList([' system:doctor ', 'scans:read', 'system:doctor']),
      ['scans:read', 'system:doctor']
    );

    // Rejects wildcard by default, allows only with allowWildcard: true
    assert.throws(
      () => validatePermissionList(['*']),
      err => err instanceof AuthRbacError && err.statusCode === 400 && err.code === 'INVALID_PERMISSION'
    );
    assert.deepEqual(validatePermissionList(['*'], { allowWildcard: true }), ['*']);

    // Rejects unknown permissions, prototype pollution keys, non-arrays, non-strings, control chars
    for (const bad of [
      ['unknown:perm'],
      ['system:nuke'],
      ['__proto__'],
      ['constructor'],
      ['prototype'],
      ['scans:\nread'],
      ['scans:read\u0000'],
      [''],
      [123],
      [null],
      'scans:read',
      { permissions: ['scans:read'] },
      null,
      undefined,
      Array.from({ length: 201 }, () => 'scans:read')
    ]) {
      assert.throws(
        () => validatePermissionList(bad),
        err => err instanceof AuthRbacError && err.statusCode === 400 && err.code === 'INVALID_PERMISSION',
        `Expected INVALID_PERMISSION for ${JSON.stringify(bad)}`
      );
    }
  });

  test('Unit: resolveEffectivePermissions handles defaults, role policies, allow, Deny-Overrides-Allow, and API key scope intersection', () => {
    // Role defaults
    const adminPerms = resolveEffectivePermissions({ role: 'admin' });
    assert.deepEqual(adminPerms, [...VALID_PERMISSIONS].sort());

    const analystPerms = resolveEffectivePermissions({ role: 'analyst' });
    assert.ok(analystPerms.includes('system:doctor'));
    assert.ok(analystPerms.includes('scans:write'));
    assert.equal(analystPerms.includes('system:doctor:probe'), false);
    assert.equal(analystPerms.includes('users:manage'), false);

    const viewerPerms = resolveEffectivePermissions({ role: 'viewer' });
    assert.deepEqual(viewerPerms, ['easm:read', 'reports:read', 'scans:read']);

    // Tenant role policy override replaces default for non-admin, ignored for admin
    const customViewer = resolveEffectivePermissions({
      role: 'viewer',
      rolePolicyPermissions: ['scans:read', 'system:doctor', '*']
    });
    assert.deepEqual(customViewer, ['scans:read', 'system:doctor']);

    const adminWithPolicy = resolveEffectivePermissions({
      role: 'admin',
      rolePolicyPermissions: ['scans:read']
    });
    assert.deepEqual(adminWithPolicy, [...VALID_PERMISSIONS].sort());

    // allowPermissions additive grant (never '*')
    const viewerWithAllow = resolveEffectivePermissions({
      role: 'viewer',
      allowPermissions: ['system:doctor', '*']
    });
    assert.deepEqual(viewerWithAllow, ['easm:read', 'reports:read', 'scans:read', 'system:doctor']);

    // Deny-Overrides-Allow: overrides allowPermissions, rolePolicyPermissions, and role defaults
    const denyBeatsAllowAndPolicy = resolveEffectivePermissions({
      role: 'viewer',
      rolePolicyPermissions: ['scans:read', 'system:doctor'],
      allowPermissions: ['system:doctor', 'scans:write'],
      denyPermissions: ['system:doctor']
    });
    assert.deepEqual(denyBeatsAllowAndPolicy, ['scans:read', 'scans:write']);

    const denyBeatsAnalystDefault = resolveEffectivePermissions({
      role: 'analyst',
      denyPermissions: ['system:doctor', 'scans:write']
    });
    assert.equal(denyBeatsAnalystDefault.includes('system:doctor'), false);
    assert.equal(denyBeatsAnalystDefault.includes('scans:write'), false);
    assert.ok(denyBeatsAnalystDefault.includes('scans:read'));

    const denyBeatsAdmin = resolveEffectivePermissions({
      role: 'admin',
      denyPermissions: ['system:doctor:probe']
    });
    assert.equal(denyBeatsAdmin.includes('system:doctor:probe'), false);
    assert.ok(denyBeatsAdmin.includes('users:manage'));

    const denyWildcardClearsAll = resolveEffectivePermissions({
      role: 'admin',
      allowPermissions: ['scans:read'],
      denyPermissions: ['*']
    });
    assert.deepEqual(denyWildcardClearsAll, []);

    // scopedPermissions intersects effective permissions for API keys
    const scopedAnalyst = resolveEffectivePermissions({
      role: 'analyst',
      allowPermissions: ['vault:write'],
      denyPermissions: ['easm:read'],
      scopedPermissions: ['scans:read', 'vault:write', 'easm:read', 'users:manage']
    });
    assert.deepEqual(scopedAnalyst, ['scans:read', 'vault:write']);
  });

  test('E2E: System Doctor split (GET/POST /api/system/doctor) and per-user allowPermissions / denyPermissions overrides', async () => {
    const tmpHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-grbac-doc-'));
    const authStore = new AuthRbacStore({
      tokenSecret: 'granular-rbac-doctor-secret-0123456789abcdef'
    });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'acme-admin',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AcmeAdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'acme-analyst',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'AcmeAnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'acme-viewer',
      tenantId: 'acme',
      email: 'viewer@acme.test',
      password: 'AcmeViewerPassword!2026',
      role: 'viewer'
    });

    const { baseUrl, close } = await startLiveServer({
      authEnabled: true,
      authStore,
      historyDir: tmpHistoryDir,
      allowPrivate: false
    });

    try {
      const adminSession = await loginAs(baseUrl, 'admin@acme.test', 'AcmeAdminPassword!2026');
      const analystSession = await loginAs(baseUrl, 'analyst@acme.test', 'AcmeAnalystPassword!2026');
      const viewerSession = await loginAs(baseUrl, 'viewer@acme.test', 'AcmeViewerPassword!2026');

      const hdrAdmin = { Authorization: `Bearer ${adminSession.token}`, 'Content-Type': 'application/json' };
      const hdrAnalyst = { Authorization: `Bearer ${analystSession.token}`, 'Content-Type': 'application/json' };
      const hdrViewer = { Authorization: `Bearer ${viewerSession.token}`, 'Content-Type': 'application/json' };

      // 1. Analyst: GET /api/system/doctor -> 200; POST probeWrites:false -> 200; POST probeWrites:true / empty -> 403
      const analystGet = await fetch(`${baseUrl}/api/system/doctor`, { headers: { Authorization: `Bearer ${analystSession.token}` } });
      assert.equal(analystGet.status, 200);
      const analystGetBody = await analystGet.json();
      assert.equal(typeof analystGetBody.ok, 'boolean');
      assert.equal(typeof analystGetBody.checks?.count, 'number');

      const analystPostNoProbe = await fetch(`${baseUrl}/api/system/doctor`, {
        method: 'POST',
        headers: hdrAnalyst,
        body: JSON.stringify({ probeWrites: false })
      });
      assert.equal(analystPostNoProbe.status, 200);

      for (const body of [JSON.stringify({ probeWrites: true }), JSON.stringify({}), undefined]) {
        const res = await fetch(`${baseUrl}/api/system/doctor`, {
          method: 'POST',
          headers: hdrAnalyst,
          ...(body !== undefined ? { body } : {})
        });
        assert.equal(res.status, 403);
        const payload = await res.json();
        assert.equal(payload.code, 'PERMISSION_DENIED');
        assert.equal(payload.requiredPermission, 'system:doctor:probe');
        assert.equal(payload.role, 'analyst');
        assert.match(payload.hint || '', /system:doctor:probe/);
      }

      // 2. Viewer: GET /api/system/doctor -> 403 with requiredPermission + hint
      const viewerGetDenied = await fetch(`${baseUrl}/api/system/doctor`, {
        headers: { Authorization: `Bearer ${viewerSession.token}` }
      });
      assert.equal(viewerGetDenied.status, 403);
      const viewerDeniedPayload = await viewerGetDenied.json();
      assert.equal(viewerDeniedPayload.code, 'PERMISSION_DENIED');
      assert.equal(viewerDeniedPayload.requiredPermission, 'system:doctor');
      assert.equal(viewerDeniedPayload.role, 'viewer');
      assert.match(viewerDeniedPayload.hint || '', /system:doctor/);

      // 3. Granting system:doctor to viewer via PATCH immediately enables GET -> 200, while probeWrites:true stays 403
      const grantRes = await fetch(`${baseUrl}/api/auth/users/acme-viewer`, {
        method: 'PATCH',
        headers: hdrAdmin,
        body: JSON.stringify({ allowPermissions: ['system:doctor'] })
      });
      assert.equal(grantRes.status, 200);
      const grantJson = await grantRes.json();
      assert.deepEqual(grantJson.user.allowPermissions, ['system:doctor']);
      assert.ok(grantJson.user.effectivePermissions.includes('system:doctor'));

      const viewerGetAllowed = await fetch(`${baseUrl}/api/system/doctor`, {
        headers: { Authorization: `Bearer ${viewerSession.token}` }
      });
      assert.equal(viewerGetAllowed.status, 200);

      const viewerProbeDenied = await fetch(`${baseUrl}/api/system/doctor`, {
        method: 'POST',
        headers: hdrViewer,
        body: JSON.stringify({ probeWrites: true })
      });
      assert.equal(viewerProbeDenied.status, 403);
      assert.equal((await viewerProbeDenied.json()).requiredPermission, 'system:doctor:probe');

      // 4. Denying system:doctor on analyst immediately blocks GET -> 403
      const denyRes = await fetch(`${baseUrl}/api/auth/users/acme-analyst`, {
        method: 'PATCH',
        headers: hdrAdmin,
        body: JSON.stringify({ denyPermissions: ['system:doctor'] })
      });
      assert.equal(denyRes.status, 200);
      const denyJson = await denyRes.json();
      assert.deepEqual(denyJson.user.denyPermissions, ['system:doctor']);
      assert.equal(denyJson.user.effectivePermissions.includes('system:doctor'), false);

      const analystBlocked = await fetch(`${baseUrl}/api/system/doctor`, {
        headers: { Authorization: `Bearer ${analystSession.token}` }
      });
      assert.equal(analystBlocked.status, 403);
      const analystBlockedBody = await analystBlocked.json();
      assert.equal(analystBlockedBody.code, 'PERMISSION_DENIED');
      assert.equal(analystBlockedBody.requiredPermission, 'system:doctor');
    } finally {
      await close();
      fs.rmSync(tmpHistoryDir, { recursive: true, force: true });
    }
  });

  test('E2E: Tenant role policies (GET/PUT/DELETE /api/auth/roles/:role), deny precedence, admin lock, and /api/auth/me + /api/auth/permissions', async () => {
    const tmpHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-grbac-roles-'));
    const authStore = new AuthRbacStore({
      tokenSecret: 'granular-rbac-roles-secret-0123456789abcdef'
    });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'acme-admin',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AcmeAdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'acme-analyst',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'AcmeAnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'acme-viewer-1',
      tenantId: 'acme',
      email: 'viewer1@acme.test',
      password: 'AcmeViewer1Password!2026',
      role: 'viewer'
    });
    authStore.createUser({
      userId: 'acme-viewer-denied',
      tenantId: 'acme',
      email: 'viewer2@acme.test',
      password: 'AcmeViewer2Password!2026',
      role: 'viewer',
      denyPermissions: ['system:doctor']
    });

    const { baseUrl, close } = await startLiveServer({
      authEnabled: true,
      authStore,
      historyDir: tmpHistoryDir
    });

    try {
      const adminSession = await loginAs(baseUrl, 'admin@acme.test', 'AcmeAdminPassword!2026');
      const analystSession = await loginAs(baseUrl, 'analyst@acme.test', 'AcmeAnalystPassword!2026');
      const viewer1Session = await loginAs(baseUrl, 'viewer1@acme.test', 'AcmeViewer1Password!2026');
      const viewer2Session = await loginAs(baseUrl, 'viewer2@acme.test', 'AcmeViewer2Password!2026');

      const hdrAdmin = { Authorization: `Bearer ${adminSession.token}`, 'Content-Type': 'application/json' };
      const hdrAnalyst = { Authorization: `Bearer ${analystSession.token}`, 'Content-Type': 'application/json' };

      // Non-admin calling PUT/GET /api/auth/roles -> 403 PERMISSION_DENIED (users:manage)
      const analystPutRole = await fetch(`${baseUrl}/api/auth/roles/viewer`, {
        method: 'PUT',
        headers: hdrAnalyst,
        body: JSON.stringify({ permissions: ['scans:read', 'system:doctor'] })
      });
      assert.equal(analystPutRole.status, 403);
      const analystPutBody = await analystPutRole.json();
      assert.equal(analystPutBody.code, 'PERMISSION_DENIED');
      assert.equal(analystPutBody.requiredPermission, 'users:manage');

      const analystListRoles = await fetch(`${baseUrl}/api/auth/roles`, {
        headers: { Authorization: `Bearer ${analystSession.token}` }
      });
      assert.equal(analystListRoles.status, 403);
      assert.equal((await analystListRoles.json()).requiredPermission, 'users:manage');

      // PUT /api/auth/roles/admin rejected with 400 ADMIN_ROLE_LOCKED
      const putAdminRole = await fetch(`${baseUrl}/api/auth/roles/admin`, {
        method: 'PUT',
        headers: hdrAdmin,
        body: JSON.stringify({ permissions: ['scans:read'] })
      });
      assert.equal(putAdminRole.status, 400);
      assert.equal((await putAdminRole.json()).code, 'ADMIN_ROLE_LOCKED');

      const deleteAdminRole = await fetch(`${baseUrl}/api/auth/roles/admin`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminSession.token}` }
      });
      assert.equal(deleteAdminRole.status, 400);
      assert.equal((await deleteAdminRole.json()).code, 'ADMIN_ROLE_LOCKED');

      // Initially viewer1 gets 403 on GET /api/system/doctor
      assert.equal(
        (await fetch(`${baseUrl}/api/system/doctor`, { headers: { Authorization: `Bearer ${viewer1Session.token}` } })).status,
        403
      );

      // Admin updates viewer role policy to include system:doctor
      const putViewerRes = await fetch(`${baseUrl}/api/auth/roles/viewer`, {
        method: 'PUT',
        headers: hdrAdmin,
        body: JSON.stringify({ permissions: ['scans:read', 'reports:read', 'easm:read', 'system:doctor'] })
      });
      assert.equal(putViewerRes.status, 200);
      const putViewerJson = await putViewerRes.json();
      assert.equal(putViewerJson.rolePolicy.customized, true);
      assert.deepEqual(putViewerJson.rolePolicy.permissions, ['easm:read', 'reports:read', 'scans:read', 'system:doctor']);

      // viewer1 immediately gains GET /api/system/doctor -> 200
      assert.equal(
        (await fetch(`${baseUrl}/api/system/doctor`, { headers: { Authorization: `Bearer ${viewer1Session.token}` } })).status,
        200
      );

      // viewer2 (individually denied system:doctor) still gets 403!
      const viewer2Res = await fetch(`${baseUrl}/api/system/doctor`, {
        headers: { Authorization: `Bearer ${viewer2Session.token}` }
      });
      assert.equal(viewer2Res.status, 403);
      assert.equal((await viewer2Res.json()).requiredPermission, 'system:doctor');

      // GET /api/auth/me & GET /api/auth/permissions reflect exact live state
      const meViewer1 = await (await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${viewer1Session.token}` }
      })).json();
      assert.equal(meViewer1.authenticated, true);
      assert.deepEqual(meViewer1.permissions, ['easm:read', 'reports:read', 'scans:read', 'system:doctor']);
      assert.deepEqual(meViewer1.allowPermissions, []);
      assert.deepEqual(meViewer1.denyPermissions, []);

      const meViewer2 = await (await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${viewer2Session.token}` }
      })).json();
      assert.deepEqual(meViewer2.permissions, ['easm:read', 'reports:read', 'scans:read']);
      assert.deepEqual(meViewer2.denyPermissions, ['system:doctor']);

      const permsResp = await (await fetch(`${baseUrl}/api/auth/permissions`, {
        headers: { Authorization: `Bearer ${viewer1Session.token}` }
      })).json();
      assert.equal(permsResp.tenantId, 'acme');
      assert.deepEqual(permsResp.catalog, PERMISSION_CATALOG);
      assert.deepEqual(permsResp.editableRoles, EDITABLE_ROLES);
      assert.deepEqual(permsResp.tenantRolePolicies.viewer, ['easm:read', 'reports:read', 'scans:read', 'system:doctor']);
      assert.deepEqual(permsResp.permissions, ['easm:read', 'reports:read', 'scans:read', 'system:doctor']);

      // DELETE /api/auth/roles/viewer resets back to defaults -> viewer1 gets 403 again
      const resetRes = await fetch(`${baseUrl}/api/auth/roles/viewer`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminSession.token}` }
      });
      assert.equal(resetRes.status, 200);
      assert.equal((await resetRes.json()).rolePolicy.customized, false);

      const viewer1AfterReset = await fetch(`${baseUrl}/api/system/doctor`, {
        headers: { Authorization: `Bearer ${viewer1Session.token}` }
      });
      assert.equal(viewer1AfterReset.status, 403);
      assert.equal((await viewer1AfterReset.json()).requiredPermission, 'system:doctor');
    } finally {
      await close();
      fs.rmSync(tmpHistoryDir, { recursive: true, force: true });
    }
  });

  test('E2E: Privilege escalation rejection, Last-Admin lockout guard, and scoped API keys', async () => {
    const tmpHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-grbac-esc-'));
    const authStore = new AuthRbacStore({
      tokenSecret: 'granular-rbac-escalation-secret-0123456789'
    });
    authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
    authStore.createUser({
      userId: 'sole-admin',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AcmeAdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'acme-analyst',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'AcmeAnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'acme-viewer',
      tenantId: 'acme',
      email: 'viewer@acme.test',
      password: 'AcmeViewerPassword!2026',
      role: 'viewer'
    });

    const { baseUrl, close } = await startLiveServer({
      authEnabled: true,
      authStore,
      historyDir: tmpHistoryDir
    });

    try {
      const adminSession = await loginAs(baseUrl, 'admin@acme.test', 'AcmeAdminPassword!2026');
      const analystSession = await loginAs(baseUrl, 'analyst@acme.test', 'AcmeAnalystPassword!2026');

      const hdrAdmin = { Authorization: `Bearer ${adminSession.token}`, 'Content-Type': 'application/json' };
      const hdrAnalyst = { Authorization: `Bearer ${analystSession.token}`, 'Content-Type': 'application/json' };

      // 1. Wildcard allowPermissions rejected with 400 INVALID_PERMISSION
      const wildcardPatch = await fetch(`${baseUrl}/api/auth/users/acme-viewer`, {
        method: 'PATCH',
        headers: hdrAdmin,
        body: JSON.stringify({ allowPermissions: ['*'] })
      });
      assert.equal(wildcardPatch.status, 400);
      assert.equal((await wildcardPatch.json()).code, 'INVALID_PERMISSION');

      // 2. Last-Admin Guard: disabling, demoting, or denying users:manage on sole active admin rejected
      for (const patch of [
        { disabled: true },
        { role: 'analyst' },
        { denyPermissions: ['users:manage'] }
      ]) {
        const res = await fetch(`${baseUrl}/api/auth/users/sole-admin`, {
          method: 'PATCH',
          headers: hdrAdmin,
          body: JSON.stringify(patch)
        });
        assert.equal(res.status, 400, `Expected 400 for last-admin patch ${JSON.stringify(patch)}`);
        const payload = await res.json();
        assert.equal(payload.code, 'CANNOT_LOCK_OUT_LAST_ADMIN');
      }

      // 3. Analyst creating API key with users:manage rejected with 403
      const escalatedKeyRes = await fetch(`${baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: hdrAnalyst,
        body: JSON.stringify({
          name: 'escalated-key',
          role: 'analyst',
          permissions: ['users:manage']
        })
      });
      assert.equal(escalatedKeyRes.status, 403);
      const escalatedKeyBody = await escalatedKeyRes.json();
      assert.equal(escalatedKeyBody.code, 'PERMISSION_ESCALATION_DENIED');

      // 4. Scoped API key (permissions: ['scans:read']) created by admin
      const scopedKeyRes = await fetch(`${baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: hdrAdmin,
        body: JSON.stringify({
          name: 'readonly-scans-key',
          role: 'admin',
          permissions: ['scans:read']
        })
      });
      assert.equal(scopedKeyRes.status, 201);
      const { apiKey } = await scopedKeyRes.json();
      assert.deepEqual(apiKey.permissions, ['scans:read']);

      const hdrScopedKey = { Authorization: `Bearer ${apiKey.apiKey}`, 'Content-Type': 'application/json' };

      // Allowed: GET /api/history -> 200
      const histRes = await fetch(`${baseUrl}/api/history`, { headers: hdrScopedKey });
      assert.equal(histRes.status, 200);

      // Rejected: GET /api/system/doctor -> 403
      const docRes = await fetch(`${baseUrl}/api/system/doctor`, { headers: hdrScopedKey });
      assert.equal(docRes.status, 403);
      assert.equal((await docRes.json()).requiredPermission, 'system:doctor');

      // Rejected: POST /api/auth/users -> 403
      const createUserRes = await fetch(`${baseUrl}/api/auth/users`, {
        method: 'POST',
        headers: hdrScopedKey,
        body: JSON.stringify({
          email: 'blocked@acme.test',
          password: 'BlockedUserPassword!2026',
          role: 'viewer'
        })
      });
      assert.equal(createUserRes.status, 403);
      assert.equal((await createUserRes.json()).requiredPermission, 'users:manage');
    } finally {
      await close();
      fs.rmSync(tmpHistoryDir, { recursive: true, force: true });
    }
  });

  test('E2E: Multi-replica live DB re-evaluation across 2 createAppServer instances sharing mock PostgreSQL dbRepos', async () => {
    const tmpHistoryDirA = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-grbac-repA-'));
    const tmpHistoryDirB = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-grbac-repB-'));
    const sharedSecret = 'multi-replica-shared-jwt-signing-secret-0123456789';

    const { pool } = createStatefulRbacPgPool();
    const dbRepos = createPostgresRepositories(pool);

    // Seed shared PostgreSQL state before hydrating both replicas
    await dbRepos.tenants.upsertTenant({ tenantId: 'acme', name: 'Acme MultiReplica' });
    const storeA = new AuthRbacStore({ tokenSecret: sharedSecret, dbRepos });
    const storeB = new AuthRbacStore({ tokenSecret: sharedSecret, dbRepos });

    // Create users via storeA persisted methods so password hashes + tenant exist in DB
    storeA.createOrg({ tenantId: 'acme', name: 'Acme MultiReplica' });
    await storeA.createUserPersisted({
      userId: 'rep-admin',
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'ReplicaAdminPassword!2026',
      role: 'admin'
    });
    await storeA.createUserPersisted({
      userId: 'rep-analyst',
      tenantId: 'acme',
      email: 'analyst@acme.test',
      password: 'ReplicaAnalystPassword!2026',
      role: 'analyst'
    });
    await storeA.createUserPersisted({
      userId: 'rep-viewer',
      tenantId: 'acme',
      email: 'viewer@acme.test',
      password: 'ReplicaViewerPassword!2026',
      role: 'viewer'
    });

    await storeA.hydrateFromDb(dbRepos);
    await storeB.hydrateFromDb(dbRepos);

    const replicaA = await startLiveServer({
      authEnabled: true,
      authStore: storeA,
      dbRepos,
      historyDir: tmpHistoryDirA
    });
    const replicaB = await startLiveServer({
      authEnabled: true,
      authStore: storeB,
      dbRepos,
      historyDir: tmpHistoryDirB
    });

    try {
      // Log in on Replica A for viewer & analyst, and on Replica B for admin
      const viewerSessionA = await loginAs(replicaA.baseUrl, 'viewer@acme.test', 'ReplicaViewerPassword!2026');
      const analystSessionA = await loginAs(replicaA.baseUrl, 'analyst@acme.test', 'ReplicaAnalystPassword!2026');
      const adminSessionB = await loginAs(replicaB.baseUrl, 'admin@acme.test', 'ReplicaAdminPassword!2026');

      const hdrAdminB = { Authorization: `Bearer ${adminSessionB.token}`, 'Content-Type': 'application/json' };

      // Initial check on Replica A
      assert.equal(
        (await fetch(`${replicaA.baseUrl}/api/system/doctor`, {
          headers: { Authorization: `Bearer ${viewerSessionA.token}` }
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${replicaA.baseUrl}/api/system/doctor`, {
          headers: { Authorization: `Bearer ${analystSessionA.token}` }
        })).status,
        200
      );

      // Update viewer role policy on Replica B -> immediately takes effect on Replica A with existing JWT!
      const putPolicyB = await fetch(`${replicaB.baseUrl}/api/auth/roles/viewer`, {
        method: 'PUT',
        headers: hdrAdminB,
        body: JSON.stringify({ permissions: ['scans:read', 'system:doctor'] })
      });
      assert.equal(putPolicyB.status, 200);

      assert.equal(
        (await fetch(`${replicaA.baseUrl}/api/system/doctor`, {
          headers: { Authorization: `Bearer ${viewerSessionA.token}` }
        })).status,
        200
      );

      // Reset viewer role policy on Replica B -> immediately revokes on Replica A on next request!
      const delPolicyB = await fetch(`${replicaB.baseUrl}/api/auth/roles/viewer`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminSessionB.token}` }
      });
      assert.equal(delPolicyB.status, 200);

      assert.equal(
        (await fetch(`${replicaA.baseUrl}/api/system/doctor`, {
          headers: { Authorization: `Bearer ${viewerSessionA.token}` }
        })).status,
        403
      );

      // Update analyst denyPermissions on Replica B -> immediately revokes on Replica A with existing JWT!
      const denyAnalystB = await fetch(`${replicaB.baseUrl}/api/auth/users/rep-analyst`, {
        method: 'PATCH',
        headers: hdrAdminB,
        body: JSON.stringify({ denyPermissions: ['system:doctor'] })
      });
      assert.equal(denyAnalystB.status, 200);

      const analystOnA = await fetch(`${replicaA.baseUrl}/api/system/doctor`, {
        headers: { Authorization: `Bearer ${analystSessionA.token}` }
      });
      assert.equal(analystOnA.status, 403);
      assert.equal((await analystOnA.json()).requiredPermission, 'system:doctor');
    } finally {
      await replicaA.close();
      await replicaB.close();
      fs.rmSync(tmpHistoryDirA, { recursive: true, force: true });
      fs.rmSync(tmpHistoryDirB, { recursive: true, force: true });
    }
  });

  test('DB: runMigrations applies 001 & 002 cleanly, and rolePolicies/users/apiKeys use strictly parameterized $1..$N SQL', async () => {
    const appliedInDb = new Set();
    const executedMigrationSql = [];

    const migPool = createMockPgPool((sql, params) => {
      if (sql.startsWith('SELECT version FROM schema_migrations')) {
        return { rows: Array.from(appliedInDb).map(v => ({ version: v })) };
      }
      if (sql.startsWith('INSERT INTO schema_migrations')) {
        appliedInDb.add(params[0]);
        return { rows: [], rowCount: 1 };
      }
      executedMigrationSql.push(sql);
      return { rows: [], rowCount: 0 };
    });

    const first = await runMigrations(migPool);
    assert.deepEqual(first.applied.map(m => m.version), ['001', '002']);
    assert.deepEqual(first.skipped, []);
    assert.equal(first.total, 2);

    const migration002Sql = executedMigrationSql.find(s => s.includes('tenant_role_policies'));
    assert.ok(migration002Sql, 'Expected 002_granular_user_permissions.sql to execute');
    assert.ok(migration002Sql.includes('allow_permissions'));
    assert.ok(migration002Sql.includes('deny_permissions'));
    assert.ok(migration002Sql.includes('ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS permissions'));

    const second = await runMigrations(migPool);
    assert.deepEqual(second.applied, []);
    assert.deepEqual(second.skipped.map(m => m.version), ['001', '002']);

    // Verify strictly parameterized $1..$N SQL across rolePolicies, users, and apiKeys
    const { pool, state } = createStatefulRbacPgPool();
    const repos = createPostgresRepositories(pool);

    const sentinelTenant = 'tenant-param-check';
    const sentinelPerm = 'system:doctor';
    const sentinelUpdatedBy = 'usr_admin_sentinel';
    await repos.tenants.upsertTenant({ tenantId: sentinelTenant, name: 'Param Check' });

    const createdUser = await repos.users.createUser({
      tenantId: sentinelTenant,
      userId: 'usr-1',
      email: 'u1@param.test',
      role: 'viewer',
      allowPermissions: [sentinelPerm],
      denyPermissions: ['scans:write']
    });
    assert.deepEqual(createdUser.allowPermissions, [sentinelPerm]);
    assert.deepEqual(createdUser.denyPermissions, ['scans:write']);

    const updatedUser = await repos.users.updateUser(sentinelTenant, 'usr-1', {
      allowPermissions: ['scans:read', sentinelPerm],
      denyPermissions: ['repo:audit']
    });
    assert.deepEqual(updatedUser.allowPermissions, ['scans:read', sentinelPerm]);
    assert.deepEqual(updatedUser.denyPermissions, ['repo:audit']);

    const upsertedPolicy = await repos.rolePolicies.upsertRolePolicy({
      tenantId: sentinelTenant,
      role: 'viewer',
      permissions: ['scans:read', sentinelPerm],
      updatedBy: sentinelUpdatedBy
    });
    assert.deepEqual(upsertedPolicy.permissions, ['scans:read', sentinelPerm]);
    assert.equal(upsertedPolicy.updatedBy, sentinelUpdatedBy);

    const fetchedPolicy = await repos.rolePolicies.getRolePolicy(sentinelTenant, 'viewer');
    assert.deepEqual(fetchedPolicy.permissions, ['scans:read', sentinelPerm]);

    const listedPolicies = await repos.rolePolicies.listRolePolicies(sentinelTenant);
    assert.equal(listedPolicies.length, 1);

    const deletedPolicy = await repos.rolePolicies.deleteRolePolicy(sentinelTenant, 'viewer');
    assert.equal(deletedPolicy, true);
    assert.equal(state.rolePolicies.size, 0);

    const createdKey = await repos.apiKeys.createApiKey({
      tenantId: sentinelTenant,
      userId: 'usr-1',
      role: 'viewer',
      name: 'scoped-param-key',
      prefix: 'secscan_12345678',
      keyHash: 'a'.repeat(64),
      permissions: ['scans:read']
    });
    assert.deepEqual(createdKey.permissions, ['scans:read']);

    const fetchedKey = await repos.apiKeys.getApiKeyById(sentinelTenant, createdKey.keyId);
    assert.deepEqual(fetchedKey.permissions, ['scans:read']);

    for (const q of pool.queries) {
      if (q.params.length > 0) {
        for (let idx = 1; idx <= q.params.length; idx += 1) {
          assert.ok(
            new RegExp(`\\$${idx}\\b`).test(q.sql),
            `Expected $${idx} placeholder in parameterized query: ${q.sql}`
          );
        }
        assert.equal(q.sql.includes(sentinelTenant), false, `Tenant ID interpolated into SQL: ${q.sql}`);
        assert.equal(q.sql.includes(sentinelPerm), false, `Permission interpolated into SQL: ${q.sql}`);
        assert.equal(q.sql.includes(sentinelUpdatedBy), false, `updatedBy interpolated into SQL: ${q.sql}`);
      }
    }
  });
});
