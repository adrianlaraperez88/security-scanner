import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { enforceScanDeploymentGuardrails, DeploymentGuardError } from '../../core/deployment-guard.js';
import { createPostgresRepositories } from '../../core/db/index.js';
import { createAppServer } from '../../core/server.js';

function createSharedPgScansRepos({ failReserve = false, failSaveScan = false } = {}) {
  const tenants = new Map();
  const users = new Map();
  const scans = new Map();
  const lockChains = new Map();
  const delay = (ms = 5) => new Promise((r) => setTimeout(r, ms));

  async function acquireAdvisoryLock(lockKey) {
    const prev = lockChains.get(lockKey) || Promise.resolve();
    let releaseCurrent;
    const current = new Promise((r) => { releaseCurrent = r; });
    const tail = prev.then(() => current);
    lockChains.set(lockKey, tail);
    await prev;
    return () => {
      releaseCurrent();
      if (lockChains.get(lockKey) === tail) {
        lockChains.delete(lockKey);
      }
    };
  }

  async function runQuery(sql, params = [], connState = null) {
    const norm = String(sql).replace(/\s+/g, ' ').trim();
    await delay(5);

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

    if (norm.startsWith('SELECT pg_advisory_xact_lock(')) {
      const lockKey = params[0];
      if (connState) {
        connState.releaseLock = await acquireAdvisoryLock(lockKey);
      }
      return { rows: [{ pg_advisory_xact_lock: '' }], rowCount: 1 };
    }

    if (norm.startsWith('INSERT INTO tenants')) {
      const [tenantId, name, metadata, maxConcurrentScans, dailyScanQuota, allowedCidrs] = params;
      const existing = tenants.get(tenantId);
      const row = {
        tenant_id: tenantId,
        name: name || existing?.name || tenantId,
        metadata: typeof metadata === 'string' ? JSON.parse(metadata) : (metadata || {}),
        max_concurrent_scans: maxConcurrentScans ?? existing?.max_concurrent_scans ?? null,
        daily_scan_quota: dailyScanQuota ?? existing?.daily_scan_quota ?? null,
        allowed_cidrs: typeof allowedCidrs === 'string' ? JSON.parse(allowedCidrs) : (allowedCidrs || []),
        created_at: existing?.created_at || new Date().toISOString(),
        updated_at: new Date().toISOString()
      };
      tenants.set(tenantId, row);
      return { rows: [row], rowCount: 1 };
    }

    if (norm.startsWith('SELECT * FROM tenants WHERE tenant_id = $1')) {
      const row = tenants.get(params[0]) || null;
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }

    if (norm.startsWith('SELECT * FROM tenants')) {
      const rows = Array.from(tenants.values());
      return { rows, rowCount: rows.length };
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
      return { rows: [row], rowCount: 1 };
    }

    if (norm.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND user_id = $2')) {
      const row = users.get(`${params[0]}\u0000${params[1]}`) || null;
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
    }

    if (norm.includes('FROM users WHERE tenant_id = $1')) {
      const rows = Array.from(users.values()).filter((u) => u.tenant_id === params[0]);
      return { rows, rowCount: rows.length };
    }

    if (norm.startsWith('SELECT COUNT(*)::int AS cnt FROM scans WHERE tenant_id = $1 AND status IN')) {
      if (failReserve) throw new Error('ECONNREFUSED postgres');
      const tid = params[0];
      let cnt = 0;
      for (const s of scans.values()) {
        if (s.tenant_id === tid && (s.status === 'queued' || s.status === 'pending' || s.status === 'running')) {
          cnt += 1;
        }
      }
      return { rows: [{ cnt }], rowCount: 1 };
    }

    if (norm.startsWith('SELECT COUNT(*)::int AS cnt FROM scans WHERE tenant_id = $1 AND created_at >=')) {
      if (failReserve) throw new Error('ECONNREFUSED postgres');
      const tid = params[0];
      const sinceMs = Date.parse(params[1]);
      let cnt = 0;
      for (const s of scans.values()) {
        if (s.tenant_id === tid && Date.parse(s.created_at) >= sinceMs) {
          cnt += 1;
        }
      }
      return { rows: [{ cnt }], rowCount: 1 };
    }

    if (norm.startsWith('INSERT INTO scans (scan_id, tenant_id, created_by, status, targets, created_at)')) {
      if (failReserve) throw new Error('ECONNREFUSED postgres');
      const [scanId, tenantId, createdBy, targets] = params;
      const row = {
        scan_id: scanId,
        tenant_id: tenantId,
        created_by: createdBy,
        status: 'queued',
        targets: typeof targets === 'string' ? JSON.parse(targets) : targets,
        risk: null,
        stacks: null,
        results: [],
        findings_count: 0,
        vulnerable_count: 0,
        suspicious_count: 0,
        created_at: new Date().toISOString(),
        completed_at: null
      };
      scans.set(scanId, row);
      return { rows: [{ scan_id: scanId }], rowCount: 1 };
    }

    if (norm.startsWith('INSERT INTO scans')) {
      if (failSaveScan) throw new Error('ECONNREFUSED postgres');
      const [
        scanId,
        tenantId,
        createdBy,
        status,
        targets,
        risk,
        stacks,
        results,
        findingsCount,
        vulnerableCount,
        suspiciousCount,
        createdAt,
        completedAt
      ] = params;
      const existing = scans.get(scanId);
      if (existing && existing.tenant_id !== tenantId) {
        return { rows: [], rowCount: 0 };
      }
      const row = {
        scan_id: scanId,
        tenant_id: tenantId,
        created_by: existing?.created_by ?? createdBy,
        status,
        targets: typeof targets === 'string' ? JSON.parse(targets) : targets,
        risk: typeof risk === 'string' ? JSON.parse(risk) : risk,
        stacks: typeof stacks === 'string' ? JSON.parse(stacks) : stacks,
        results: typeof results === 'string' ? JSON.parse(results) : results,
        findings_count: findingsCount,
        vulnerable_count: vulnerableCount,
        suspicious_count: suspiciousCount,
        created_at: existing?.created_at || createdAt,
        completed_at: completedAt
      };
      scans.set(scanId, row);
      return { rows: [row], rowCount: 1 };
    }

    if (norm.startsWith("DELETE FROM scans WHERE tenant_id = $1 AND scan_id = $2 AND status = 'queued'")) {
      const [tenantId, scanId] = params;
      const row = scans.get(scanId);
      if (!row || row.tenant_id !== tenantId || row.status !== 'queued') {
        return { rows: [], rowCount: 0 };
      }
      scans.delete(scanId);
      return { rows: [{ scan_id: scanId }], rowCount: 1 };
    }

    if (norm.startsWith('UPDATE scans SET')) {
      const [tenantId, scanId, status] = params;
      const row = scans.get(scanId);
      if (!row || row.tenant_id !== tenantId) return { rows: [], rowCount: 0 };
      row.status = status;
      return { rows: [row], rowCount: 1 };
    }

    return { rows: [], rowCount: 0 };
  }

  const pool = {
    query: (sql, params) => runQuery(sql, params, null),
    async connect() {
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
    }
  };

  return { repos: createPostgresRepositories(pool), scans };
}

function startApp(options = {}) {
  const server = createAppServer({
    inMemory: true,
    disableRateLimit: true,
    enableScheduler: false,
    ...options
  });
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

test('C2-FINDING-3 FIXED: atomic PostgreSQL scan reservation blocks concurrent cross-replica POST /api/scan burst and enforces dailyScanQuota', async () => {
  const { repos, scans } = createSharedPgScansRepos();
  const secret = 'prod-token-secret-at-least-32-chars!!';

  const storeA = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  const storeB = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  await storeA.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  await storeB.hydrateFromDb(repos);
  const user = await storeA.createUserPersisted({
    tenantId: 'acme',
    userId: 'analyst1',
    email: 'a1@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  await storeB.hydrateFromDb(repos);
  const token = storeA.signSessionToken({ tenantId: 'acme', userId: user.userId, role: 'analyst' });

  let releaseFetches;
  const holdFetch = new Promise((r) => { releaseFetches = r; });

  const commonOpts = {
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    tokenSecret: secret,
    dbRepos: repos,
    maxConcurrentScans: 1,
    dailyScanQuota: 1,
    dnsResolver: async () => {
      await new Promise((r) => setTimeout(r, 20));
      return ['93.184.216.34'];
    },
    fetcher: async () => {
      await holdFetch;
      return new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } });
    }
  };

  const replicaA = await startApp({ ...commonOpts, authStore: storeA });
  const replicaB = await startApp({ ...commonOpts, authStore: storeB });

  const created = [];
  try {
    const reqInit = {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`
      },
      body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
    };

    const [resA, resB] = await Promise.all([
      fetch(`${replicaA.baseUrl}/api/scan`, reqInit),
      fetch(`${replicaB.baseUrl}/api/scan`, reqInit)
    ]);

    const bodyA = await resA.json();
    const bodyB = await resB.json();
    if (resA.status === 202) created.push({ baseUrl: replicaA.baseUrl, scanId: bodyA.scanId });
    if (resB.status === 202) created.push({ baseUrl: replicaB.baseUrl, scanId: bodyB.scanId });

    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [202, 429], `Expected strictly one 202 and one 429 across replicas, got [${resA.status}, ${resB.status}]`);
    const rejectedBody = resA.status === 429 ? bodyA : bodyB;
    assert.equal(rejectedBody.code, 'CONCURRENT_SCAN_LIMIT');
    assert.equal(scans.size, 1, 'Shared PostgreSQL scans table must contain strictly 1 reserved/running scan');

    // Release accepted scan and wait for completion
    releaseFetches();
    for (const item of created) {
      for (let i = 0; i < 60; i += 1) {
        const st = await fetch(`${item.baseUrl}/api/scan/${item.scanId}`, {
          headers: { Authorization: `Bearer ${token}` }
        }).then((r) => r.json()).catch(() => ({ status: 'done' }));
        if (st.status !== 'running') break;
        await new Promise((r) => setTimeout(r, 25));
      }
    }

    // Subsequent scan on replica B must now hit DAILY_SCAN_QUOTA_EXCEEDED (dailyScanQuota=1)
    const afterRes = await fetch(`${replicaB.baseUrl}/api/scan`, reqInit);
    assert.equal(afterRes.status, 429);
    assert.equal((await afterRes.json()).code, 'DAILY_SCAN_QUOTA_EXCEEDED');
    assert.equal(scans.size, 1);
  } finally {
    releaseFetches();
    await replicaA.close();
    await replicaB.close();
  }
});

test('C2-FINDING-3 FIXED: failed post-reservation validation releases DB scan reservation and DB outage fails closed with 503 QUOTA_STORE_UNAVAILABLE', async (t) => {
  const { repos, scans } = createSharedPgScansRepos();
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret, dbRepos: repos });
  await authStore.createOrgPersisted({ tenantId: 'acme', name: 'Acme' });
  const user = await authStore.createUserPersisted({
    tenantId: 'acme',
    userId: 'analyst1',
    email: 'a1@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const token = authStore.signSessionToken({ tenantId: 'acme', userId: user.userId, role: 'analyst' });

  // 1) DNS rebind failure after DB reservation must clean up queued DB row
  const app = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    tokenSecret: secret,
    authStore,
    dbRepos: repos,
    maxConcurrentScans: 1,
    dailyScanQuota: 1,
    dnsResolver: async (host) => (host === 'rebind.example.com' ? ['127.0.0.1'] : ['93.184.216.34']),
    fetcher: async () => new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } })
  });
  t.after(() => app.close());

  const rebindRes = await fetch(`${app.baseUrl}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ target: 'https://rebind.example.com', checks: ['env'], maxDepth: 0 })
  });
  assert.equal(rebindRes.status, 403);
  assert.equal(scans.size, 0, 'Queued reservation must be deleted when pre-launch validation fails');

  // Valid scan immediately afterward succeeds using the freed slot
  const validRes = await fetch(`${app.baseUrl}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
  });
  assert.equal(validRes.status, 202);
  const validScanId = (await validRes.json()).scanId;
  for (let i = 0; i < 60; i += 1) {
    const st = await fetch(`${app.baseUrl}/api/scan/${validScanId}`, {
      headers: { Authorization: `Bearer ${token}` }
    }).then((r) => r.json()).catch(() => ({ status: 'done' }));
    if (st.status !== 'running') break;
    await new Promise((r) => setTimeout(r, 25));
  }

  // 2) enforceScanDeploymentGuardrails fails closed with 503 QUOTA_STORE_UNAVAILABLE in deployedMode on DB outage
  const outageRepos = createSharedPgScansRepos({ failReserve: true }).repos;
  await assert.rejects(
    () =>
      enforceScanDeploymentGuardrails({
        tenantId: 'acme',
        targets: ['https://example.com'],
        deployedMode: true,
        requireDomainVerification: false,
        dbRepos: outageRepos
      }),
    (err) => err instanceof DeploymentGuardError && err.statusCode === 503 && err.code === 'QUOTA_STORE_UNAVAILABLE'
  );

  // 3) POST /api/scan fails closed with 503 QUOTA_STORE_UNAVAILABLE when reserveTenantScanSlot throws
  const reserveOutageRepos = {
    ...repos,
    scans: {
      ...repos.scans,
      reserveTenantScanSlot: async () => {
        throw new Error('ECONNREFUSED postgres');
      }
    }
  };
  const outageApp = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    tokenSecret: secret,
    authStore,
    dbRepos: reserveOutageRepos,
    dnsResolver: async () => ['93.184.216.34']
  });
  t.after(() => outageApp.close());

  const outageScanRes = await fetch(`${outageApp.baseUrl}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
  });
  assert.equal(outageScanRes.status, 503);
  assert.equal((await outageScanRes.json()).code, 'QUOTA_STORE_UNAVAILABLE');

  // 4) POST /api/scan fails closed with 503 QUOTA_STORE_UNAVAILABLE when saveScan transition throws & cleans up queued reservation
  const saveOutageFixture = createSharedPgScansRepos({ failSaveScan: true });
  const saveOutageRepos = {
    ...repos,
    scans: saveOutageFixture.repos.scans
  };
  const saveOutageApp = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    tokenSecret: secret,
    authStore,
    dbRepos: saveOutageRepos,
    dnsResolver: async () => ['93.184.216.34']
  });
  t.after(() => saveOutageApp.close());

  const saveFailRes = await fetch(`${saveOutageApp.baseUrl}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
  });
  assert.equal(saveFailRes.status, 503);
  assert.equal((await saveFailRes.json()).code, 'QUOTA_STORE_UNAVAILABLE');
  assert.equal(saveOutageFixture.scans.size, 0);
});
