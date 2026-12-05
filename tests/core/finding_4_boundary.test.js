import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { DomainVerificationService } from '../../core/domain-verification.js';
import { enforceScanDeploymentGuardrails, DeploymentGuardError } from '../../core/deployment-guard.js';
import { createAppServer } from '../../core/server.js';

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

test('FINDING-4(a): SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT takes precedence and is enforced in guardrails, /api/policy/status, and POST /api/scan', async () => {
  const prevPerTenant = process.env.SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT;
  const prevConcurrent = process.env.SECSCAN_MAX_CONCURRENT_SCANS;
  process.env.SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT = '1';
  process.env.SECSCAN_MAX_CONCURRENT_SCANS = '5';

  let releaseFetches;
  const holdFetch = new Promise(r => { releaseFetches = r; });

  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'analyst1',
    email: 'a1@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const token = authStore.signSessionToken({ tenantId: 'acme', userId: 'analyst1', role: 'analyst' });

  const app = await startApp({
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    requireDomainVerification: false,
    dnsResolver: async () => ['93.184.216.34'],
    fetcher: async () => {
      await holdFetch;
      return new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } });
    }
  });

  const createdIds = [];
  try {
    // 1) Guardrail helper honors SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT=1 even when SECSCAN_MAX_CONCURRENT_SCANS=5
    await assert.rejects(
      () =>
        enforceScanDeploymentGuardrails({
          tenantId: 'acme',
          activeScansCount: 1,
          dailyScansCount: 1,
          requireDomainVerification: false,
          env: process.env
        }),
      (err) => err instanceof DeploymentGuardError && err.statusCode === 429 && err.code === 'CONCURRENT_SCAN_LIMIT'
    );

    // 2) /api/policy/status reports 1
    const policyRes = await fetch(`${app.baseUrl}/api/policy/status`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(policyRes.status, 200);
    const policyJson = await policyRes.json();
    assert.equal(policyJson.maxConcurrentScansPerTenant, 1);

    // 3) Sequential POST /api/scan #1 succeeds (202) and #2 is rejected (429) while #1 is running
    const scanReq = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
    };
    const res1 = await fetch(`${app.baseUrl}/api/scan`, scanReq);
    assert.equal(res1.status, 202);
    createdIds.push((await res1.json()).scanId);

    const res2 = await fetch(`${app.baseUrl}/api/scan`, scanReq);
    assert.equal(res2.status, 429);
    assert.equal((await res2.json()).code, 'CONCURRENT_SCAN_LIMIT');
  } finally {
    releaseFetches();
    for (const id of createdIds) {
      for (let i = 0; i < 40; i += 1) {
        const st = await fetch(`${app.baseUrl}/api/scan/${id}`, {
          headers: { Authorization: `Bearer ${token}` }
        }).then(r => r.json()).catch(() => ({ status: 'done' }));
        if (st.status !== 'running') break;
        await new Promise(r => setTimeout(r, 25));
      }
    }
    await app.close();
    if (prevPerTenant === undefined) delete process.env.SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT;
    else process.env.SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT = prevPerTenant;
    if (prevConcurrent === undefined) delete process.env.SECSCAN_MAX_CONCURRENT_SCANS;
    else process.env.SECSCAN_MAX_CONCURRENT_SCANS = prevConcurrent;
  }
});

test('FINDING-4(b): parallel POST /api/scan burst cannot race past maxConcurrentScans or dailyScanQuota', async () => {
  let releaseFetches;
  const holdFetch = new Promise(r => { releaseFetches = r; });

  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'analyst1',
    email: 'a1@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const token = authStore.signSessionToken({ tenantId: 'acme', userId: 'analyst1', role: 'analyst' });

  const app = await startApp({
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    requireDomainVerification: false,
    maxConcurrentScans: 1,
    dailyScanQuota: 1,
    dnsResolver: async () => {
      await new Promise(r => setTimeout(r, 25));
      return ['93.184.216.34'];
    },
    fetcher: async () => {
      await holdFetch;
      return new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } });
    }
  });

  const createdIds = [];
  try {
    const scanReq = () =>
      fetch(`${app.baseUrl}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
      });

    const responses = await Promise.all([scanReq(), scanReq(), scanReq()]);
    const accepted = responses.filter(r => r.status === 202);
    const rejected429 = responses.filter(r => r.status === 429);
    for (const r of accepted) {
      createdIds.push((await r.json()).scanId);
    }
    assert.equal(accepted.length, 1, `Expected strictly 1 accepted scan under parallel burst, got ${accepted.length}`);
    assert.equal(rejected429.length, 2, 'Remaining 2 concurrent scans must fail with 429');
  } finally {
    releaseFetches();
    for (const id of createdIds) {
      for (let i = 0; i < 40; i += 1) {
        const st = await fetch(`${app.baseUrl}/api/scan/${id}`, {
          headers: { Authorization: `Bearer ${token}` }
        }).then(r => r.json()).catch(() => ({ status: 'done' }));
        if (st.status !== 'running') break;
        await new Promise(r => setTimeout(r, 25));
      }
    }
    await app.close();
  }
});

test('FINDING-4(b2): parallel POST /api/scan burst strictly enforces dailyScanQuota=2 even when maxConcurrentScans=5', async () => {
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'analyst1',
    email: 'a1@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const token = authStore.signSessionToken({ tenantId: 'acme', userId: 'analyst1', role: 'analyst' });

  const app = await startApp({
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    requireDomainVerification: false,
    maxConcurrentScans: 5,
    dailyScanQuota: 2,
    dnsResolver: async () => {
      await new Promise(r => setTimeout(r, 20));
      return ['93.184.216.34'];
    },
    fetcher: async () => new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } })
  });

  const createdIds = [];
  try {
    const scanReq = () =>
      fetch(`${app.baseUrl}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ target: 'https://example.com', checks: ['env'], maxDepth: 0 })
      });

    const responses = await Promise.all([scanReq(), scanReq(), scanReq(), scanReq(), scanReq()]);
    const accepted = responses.filter(r => r.status === 202);
    const rejected = responses.filter(r => r.status === 429);
    for (const r of accepted) {
      createdIds.push((await r.json()).scanId);
    }
    assert.equal(accepted.length, 2, 'Only 2 scans allowed under dailyScanQuota=2');
    assert.equal(rejected.length, 3, 'Remaining 3 scans rejected with 429');
  } finally {
    for (const id of createdIds) {
      for (let i = 0; i < 40; i += 1) {
        const st = await fetch(`${app.baseUrl}/api/scan/${id}`, {
          headers: { Authorization: `Bearer ${token}` }
        }).then(r => r.json()).catch(() => ({ status: 'done' }));
        if (st.status !== 'running') break;
        await new Promise(r => setTimeout(r, 25));
      }
    }
    await app.close();
  }
});

test('FINDING-4(c): enforceScanDeploymentGuardrails runs BEFORE validateOastRelayUrl (no DNS oracle) and validates validatedOastRelay post-DNS', async () => {
  const dnsQueries = [];
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'analyst1',
    email: 'a1@acme.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'admin1',
    email: 'admin1@acme.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });
  const analystToken = authStore.signSessionToken({ tenantId: 'acme', userId: 'analyst1', role: 'analyst' });
  const adminToken = authStore.signSessionToken({ tenantId: 'acme', userId: 'admin1', role: 'admin' });

  let expectedVerifiedTxt = '';
  const domainSvc = new DomainVerificationService({
    txtResolver: async (host) => {
      if (host === '_secscan-verify.verified.example' && expectedVerifiedTxt) return [[expectedVerifiedTxt]];
      return [];
    }
  });
  const ch = await domainSvc.createChallenge({ tenantId: 'acme', domain: 'verified.example', method: 'dns_txt' });
  expectedVerifiedTxt = ch.token;
  await domainSvc.verifyChallenge({ tenantId: 'acme', domain: 'verified.example' });

  const app = await startApp({
    nodeEnv: 'production',
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    requireDomainVerification: true,
    allowPrivate: false,
    maxConcurrentScans: 1,
    dailyScanQuota: 5,
    domainVerificationService: domainSvc,
    dnsResolver: async (hostname) => {
      dnsQueries.push(hostname);
      if (hostname === 'internal-relay.corp.local') {
        return ['10.0.0.42'];
      }
      if (hostname === 'imds-alias.corp.local') {
        return ['169.254.169.254'];
      }
      return ['93.184.216.34'];
    }
  });

  try {
    // 1) Non-admin analyst sending allowPrivate: true + internal oastRelay is blocked by guardrails BEFORE any DNS lookup
    const resInternal = await fetch(`${app.baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` },
      body: JSON.stringify({
        target: 'https://verified.example',
        oastMode: 'remote-relay',
        oastRelay: 'http://internal-relay.corp.local:8080/cb',
        allowPrivate: true
      })
    });
    assert.equal(resInternal.status, 403);
    assert.equal((await resInternal.json()).code, 'PRIVATE_TARGET_FORBIDDEN');
    assert.deepEqual(dnsQueries, [], 'dnsResolver must NOT be invoked before guardrails reject allowPrivate=true');

    // 2) IMDS-aliasing oastRelay with allowPrivate: true also fails guardrails with 403 PRIVATE_TARGET_FORBIDDEN and 0 DNS calls
    const resImds = await fetch(`${app.baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` },
      body: JSON.stringify({
        target: 'https://verified.example',
        oastMode: 'remote-relay',
        oastRelay: 'http://imds-alias.corp.local:8080/cb',
        allowPrivate: true
      })
    });
    assert.equal(resImds.status, 403);
    assert.equal((await resImds.json()).code, 'PRIVATE_TARGET_FORBIDDEN');
    assert.deepEqual(dnsQueries, [], 'dnsResolver must NOT be invoked as a pre-guardrail IMDS DNS oracle');

    // 3) Admin with unverified external oastRelay is also blocked by guardrails (403 DOMAIN_NOT_VERIFIED) before DNS lookup
    const resUnverifiedRelay = await fetch(`${app.baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        target: 'https://verified.example',
        oastMode: 'remote-relay',
        oastRelay: 'https://unverified-relay.example/cb'
      })
    });
    assert.equal(resUnverifiedRelay.status, 403);
    assert.equal((await resUnverifiedRelay.json()).code, 'DOMAIN_NOT_VERIFIED');
    assert.deepEqual(dnsQueries, []);
  } finally {
    await app.close();
  }
});
