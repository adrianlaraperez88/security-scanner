import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { createPostgresRepositories } from '../../core/db/index.js';
import { createAppServer } from '../../core/server.js';

function createSharedAsyncPgDbRepos() {
  const tenants = new Map();
  const users = new Map();
  const sessionsById = new Map();
  const sessionsByHash = new Map();
  const revokedTokens = new Map();
  const auditLogs = [];

  const delay = (ms = 10) => new Promise(resolve => setTimeout(resolve, ms));

  // Simulates PostgreSQL SQL semantics of core/db/repositories.js (with async I/O yields)
  const pool = {
    async query(sql, params = []) {
      const norm = String(sql).replace(/\s+/g, ' ').trim();
      await delay(10);

      if (norm.startsWith('INSERT INTO sessions')) {
        const [sessionId, tenantId, userId, role, refreshTokenHash, familyId, ipAddress, userAgent, expiresAt] = params;
        const row = {
          session_id: sessionId,
          tenant_id: tenantId,
          user_id: userId,
          role,
          refresh_token_hash: refreshTokenHash,
          family_id: familyId,
          ip_address: ipAddress,
          user_agent: userAgent,
          expires_at: expiresAt,
          revoked_at: null,
          created_at: new Date().toISOString()
        };
        sessionsById.set(`${tenantId}\u0000${sessionId}`, row);
        sessionsByHash.set(refreshTokenHash, row);
        return { rows: [{ ...row }], rowCount: 1 };
      }

      if (norm.startsWith('SELECT * FROM sessions WHERE refresh_token_hash = $1')) {
        const row = sessionsByHash.get(params[0]) || null;
        return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
      }

      if (norm.startsWith('UPDATE sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND session_id = $2 AND revoked_at IS NULL')) {
        const row = sessionsById.get(`${params[0]}\u0000${params[1]}`) || null;
        if (!row || row.revoked_at) return { rows: [], rowCount: 0 };
        row.revoked_at = new Date().toISOString();
        return { rows: [{ ...row }], rowCount: 1 };
      }

      // Exact SQL in core/db/repositories.js revokeSession:
      // UPDATE sessions SET revoked_at = COALESCE(revoked_at, NOW()) WHERE tenant_id = $1 AND session_id = $2 RETURNING *
      if (norm.startsWith('UPDATE sessions SET revoked_at = COALESCE(revoked_at, NOW()) WHERE tenant_id = $1 AND session_id = $2')) {
        const row = sessionsById.get(`${params[0]}\u0000${params[1]}`) || null;
        if (!row) return { rows: [], rowCount: 0 };
        if (!row.revoked_at) {
          row.revoked_at = new Date().toISOString();
        }
        // Notice: returns row even if already revoked (no AND revoked_at IS NULL guard)
        return { rows: [{ ...row }], rowCount: 1 };
      }

      if (norm.startsWith('UPDATE sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND family_id = $2 AND revoked_at IS NULL')) {
        let count = 0;
        const now = new Date().toISOString();
        for (const row of sessionsById.values()) {
          if (row.tenant_id === params[0] && row.family_id === params[1] && !row.revoked_at) {
            row.revoked_at = now;
            count += 1;
          }
        }
        return { rows: [], rowCount: count };
      }

      if (norm.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND user_id = $2')) {
        const u = users.get(`${params[0]}\u0000${params[1]}`) || null;
        return { rows: u ? [{ ...u }] : [], rowCount: u ? 1 : 0 };
      }

      if (norm.startsWith('INSERT INTO tenants')) {
        const [tenantId, name, metadata] = params;
        const row = {
          tenant_id: tenantId,
          name,
          metadata: typeof metadata === 'string' ? JSON.parse(metadata) : metadata,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString()
        };
        tenants.set(tenantId, row);
        return { rows: [{ ...row }], rowCount: 1 };
      }

      if (norm.startsWith('SELECT * FROM tenants WHERE tenant_id = $1')) {
        const row = tenants.get(params[0]) || null;
        return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
      }

      if (norm.startsWith('INSERT INTO users')) {
        const [tenantId, userId, email, role, passwordHash, mfaSecretEnc, disabled] = params;
        const row = {
          tenant_id: tenantId,
          user_id: userId,
          email,
          role,
          password_hash: passwordHash,
          mfa_secret_enc: mfaSecretEnc ? JSON.parse(mfaSecretEnc) : null,
          disabled: Boolean(disabled),
          failed_login_attempts: 0,
          locked_until: null,
          last_login_at: null,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString()
        };
        users.set(`${tenantId}\u0000${userId}`, row);
        return { rows: [{ ...row }], rowCount: 1 };
      }

      if (norm.startsWith('SELECT 1 FROM revoked_tokens')) {
        return { rows: revokedTokens.has(params[0]) ? [{ '?column?': 1 }] : [], rowCount: revokedTokens.has(params[0]) ? 1 : 0 };
      }

      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return {
        query: (sql, params) => pool.query(sql, params),
        release() {}
      };
    }
  };

  const repos = createPostgresRepositories(pool);
  return { repos, pool, sessionsById, sessionsByHash, auditLogs };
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

test('FINDING-1 FIXED: parallel rotateRefreshToken calls with same token allow only 1 success, reject duplicates with 401, and revoke session family', async () => {
  const { repos, sessionsById } = createSharedAsyncPgDbRepos();
  const secret = 'test-shared-secret-at-least-32-chars!!';

  const storeA = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  const storeB = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });

  await storeA.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  const user = await storeA.createUserPersisted({
    tenantId: 'acme',
    userId: 'alice',
    email: 'alice@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });

  // 1) Issue refresh token on replica A
  const issued = await storeA.issueRefreshToken({
    tenantId: 'acme',
    userId: user.userId,
    role: user.role
  });

  // 2) Fire parallel rotateRefreshToken calls on replica B (cold cache) and replica A
  const results = await Promise.allSettled([
    storeB.rotateRefreshToken(issued.refreshToken),
    storeB.rotateRefreshToken(issued.refreshToken),
    storeA.rotateRefreshToken(issued.refreshToken)
  ]);

  const fulfilled = results.filter(r => r.status === 'fulfilled');
  const rejected = results.filter(r => r.status === 'rejected');

  // Exactly 1 concurrent rotation may succeed; duplicates must fail closed with 401
  assert.equal(fulfilled.length, 1, `Expected exactly 1 rotation to succeed, got ${fulfilled.length}`);
  assert.equal(rejected.length, 2);
  for (const r of rejected) {
    assert.equal(r.reason?.statusCode, 401);
    assert.match(r.reason?.message || '', /reuse detected/i);
  }

  // Atomic CAS consumeSession returns null once already consumed; legacy revokeSession still works
  const secondConsume = await repos.sessions.consumeSession('acme', issued.sessionId);
  assert.equal(secondConsume, null);
  const compatRevoke = await repos.sessions.revokeSession('acme', issued.sessionId);
  assert.ok(compatRevoke && compatRevoke.revokedAt);

  // Entire session family was revoked, so even the newly minted token cannot be reused
  assert.equal(sessionsById.size, 2); // 1 initial + 1 rotated session
  for (const row of sessionsById.values()) {
    assert.ok(row.revoked_at, 'Expected all sessions in compromised family to be revoked');
  }
  await assert.rejects(
    () => storeA.rotateRefreshToken(fulfilled[0].value.refreshToken),
    err => err?.statusCode === 401 && /reuse detected/i.test(err?.message || '')
  );
});

test('FINDING-1 FIXED: parallel POST /api/auth/refresh HTTP requests across 2 server replicas allow only 1 200 OK and reject duplicates with 401', async () => {
  const { repos } = createSharedAsyncPgDbRepos();
  const secret = 'test-shared-secret-at-least-32-chars!!';

  const storeA = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  const storeB = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });

  await storeA.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  const user = await storeA.createUserPersisted({
    tenantId: 'acme',
    userId: 'bob',
    email: 'bob@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });

  const issued = await storeA.issueRefreshToken({
    tenantId: 'acme',
    userId: user.userId,
    role: user.role
  });

  const srvA = await startServer({ authEnabled: true, authStore: storeA, dbRepos: repos, tokenSecret: secret });
  const srvB = await startServer({ authEnabled: true, authStore: storeB, dbRepos: repos, tokenSecret: secret });

  try {
    const reqInit = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: issued.refreshToken })
    };
    const [resB1, resB2, resA] = await Promise.all([
      fetch(`${srvB.baseUrl}/api/auth/refresh`, reqInit),
      fetch(`${srvB.baseUrl}/api/auth/refresh`, reqInit),
      fetch(`${srvA.baseUrl}/api/auth/refresh`, reqInit)
    ]);

    const responses = [resB1, resB2, resA];
    const bodies = await Promise.all(responses.map(r => r.json()));
    const okIndices = responses.map((r, i) => (r.status === 200 ? i : -1)).filter(i => i !== -1);
    const errResponses = responses.filter(r => r.status !== 200);

    assert.equal(okIndices.length, 1, `Expected exactly 1 HTTP 200 response, got ${okIndices.length}`);
    assert.equal(errResponses.length, 2);
    for (const r of errResponses) {
      assert.equal(r.status, 401);
    }
    const okBody = bodies[okIndices[0]];
    assert.ok(okBody.refreshToken);

    // Follow-up refresh with compromised family token must also return 401
    const followUp = await fetch(`${srvB.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: okBody.refreshToken })
    });
    assert.equal(followUp.status, 401);
  } finally {
    await srvA.close();
    await srvB.close();
  }
});
