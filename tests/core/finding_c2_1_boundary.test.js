import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { DomainVerificationService } from '../../core/domain-verification.js';
import { createAppServer } from '../../core/server.js';

function startLoopbackTarget() {
  const hits = [];
  const srv = http.createServer((req, res) => {
    hits.push({ method: req.method, url: req.url });
    if (req.url === '/openapi.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        openapi: '3.0.0',
        info: { title: 'Internal Loopback API', version: '1.0.0' },
        paths: {
          '/internal-secret': {
            get: { responses: { '200': { description: 'ok' } } }
          }
        }
      }));
      return;
    }
    if (req.url === '/login') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<form action="/login" method="POST"><input name="username" type="text"><input name="password" type="password"></form>');
      return;
    }
    if (req.url === '/app') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><script src="/jquery-3.5.0.min.js"></script></head><body>ok</body></html>');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ secret: 'INTERNAL_LOOPBACK_RESPONSE' }));
  });
  return new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        hits,
        close: () =>
          new Promise((res) => {
            srv.closeAllConnections?.();
            srv.close(() => res());
          })
      });
    });
  });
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

function createAuthFixture() {
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
  const analyst = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'analyst-1',
    email: 'analyst@a.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const admin = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'admin-1',
    email: 'admin@a.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });
  const viewer = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'viewer-1',
    email: 'viewer@a.test',
    password: 'StrongPassword123!',
    role: 'viewer'
  });
  return {
    secret,
    authStore,
    analystToken: authStore.signSessionToken({ tenantId: 'tenant-a', userId: analyst.userId, role: 'analyst' }),
    adminToken: authStore.signSessionToken({ tenantId: 'tenant-a', userId: admin.userId, role: 'admin' }),
    viewerToken: authStore.signSessionToken({ tenantId: 'tenant-a', userId: viewer.userId, role: 'viewer' })
  };
}

test('C2-FINDING-1 FIXED (blackoutUtc + deployedMode allowPrivate + Cloud IMDS + RBAC): all 11 sibling outbound HTTP endpoints enforce guardrails identically to /api/scan', async (t) => {
  const internalTarget = await startLoopbackTarget();
  t.after(() => internalTarget.close());

  const { secret, authStore, analystToken, adminToken, viewerToken } = createAuthFixture();
  const domainSvc = new DomainVerificationService({ txtResolver: async () => [] });
  const dnsLookups = [];

  const appBlackout = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    blackoutUtc: 'daily 00:00-24:00',
    authStore,
    tokenSecret: secret,
    domainVerificationService: domainSvc,
    dnsResolver: async (h) => {
      dnsLookups.push(h);
      return ['93.184.216.34'];
    }
  });
  t.after(() => appBlackout.close());

  const analystHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };
  const viewerHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerToken}` };

  // Seed an exchange for replay
  const ingestRes = await fetch(`${appBlackout.baseUrl}/api/traffic/ingest`, {
    method: 'POST',
    headers: analystHeaders,
    body: JSON.stringify({ method: 'GET', url: 'https://example.com/' })
  });
  assert.equal(ingestRes.status, 201);
  const exchangeId = (await ingestRes.json()).recorded.id;

  const siblingAnalystCalls = [
    { name: 'POST /api/traffic/:id/replay', path: `/api/traffic/${encodeURIComponent(exchangeId)}/replay`, body: { url: `${internalTarget.url}/replay-secret`, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/tasks', path: '/api/tasks', body: { title: 'Bypass Probe', target: `${internalTarget.url}/task-secret`, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/openapi/import', path: '/api/openapi/import', body: { targetUrl: `${internalTarget.url}/openapi.json`, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/auth/inspect-page', path: '/api/auth/inspect-page', body: { targetUrl: `${internalTarget.url}/login`, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/sca/analyze', path: '/api/sca/analyze', body: { targetUrl: `${internalTarget.url}/app`, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/asm/rbac-audit', path: '/api/asm/rbac-audit', body: { discoveredMenus: [{ url: `${internalTarget.url}/admin-panel`, label: 'Admin' }], allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/fingerprint', path: '/api/fingerprint', body: { target: internalTarget.url, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/real-ip', path: '/api/real-ip', body: { target: internalTarget.url, allowPrivate: true, overrideBlackout: true } },
    { name: 'POST /api/system/diagnose-target', path: '/api/system/diagnose-target', body: { target: internalTarget.url, allowPrivate: true, overrideBlackout: true } }
  ];

  // 1) During blackout: non-admin analyst gets 423 SCAN_BLACKOUT_WINDOW on all 9 scans:write endpoints even with overrideBlackout=true
  for (const call of siblingAnalystCalls) {
    const res = await fetch(`${appBlackout.baseUrl}${call.path}`, {
      method: 'POST',
      headers: analystHeaders,
      body: JSON.stringify(call.body)
    });
    assert.equal(res.status, 423, `${call.name} must enforce 423 blackout for non-admin`);
    assert.equal((await res.json()).code, 'SCAN_BLACKOUT_WINDOW');
  }

  // Admin without overrideBlackout also gets 423 on macro-test & record-session
  for (const ep of ['/api/auth/macro-test', '/api/auth/record-session']) {
    const res = await fetch(`${appBlackout.baseUrl}${ep}`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ loginUrl: `${internalTarget.url}/login`, allowPrivate: true })
    });
    assert.equal(res.status, 423, `${ep} must enforce 423 blackout when overrideBlackout is omitted`);
    assert.equal((await res.json()).code, 'SCAN_BLACKOUT_WINDOW');
  }

  // Viewer is rejected with 403 RBAC on all 11 endpoints (including fingerprint, real-ip, diagnose-target)
  for (const ep of [
    `/api/traffic/${encodeURIComponent(exchangeId)}/replay`,
    '/api/tasks',
    '/api/openapi/import',
    '/api/auth/inspect-page',
    '/api/sca/analyze',
    '/api/asm/rbac-audit',
    '/api/fingerprint',
    '/api/real-ip',
    '/api/system/diagnose-target',
    '/api/auth/macro-test',
    '/api/auth/record-session'
  ]) {
    const res = await fetch(`${appBlackout.baseUrl}${ep}`, {
      method: 'POST',
      headers: viewerHeaders,
      body: JSON.stringify({ target: 'https://example.com' })
    });
    assert.equal(res.status, 403, `Viewer must be denied 403 on ${ep}`);
  }

  assert.equal(internalTarget.hits.length, 0);
  assert.equal(dnsLookups.length, 0);

  // 2) Outside blackout: non-admin analyst allowPrivate=true is blocked with 403 PRIVATE_TARGET_FORBIDDEN on all 9 endpoints
  const appNoBlackout = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    domainVerificationService: domainSvc,
    dnsResolver: async (h) => {
      dnsLookups.push(h);
      return ['93.184.216.34'];
    }
  });
  t.after(() => appNoBlackout.close());

  const ingest2Res = await fetch(`${appNoBlackout.baseUrl}/api/traffic/ingest`, {
    method: 'POST',
    headers: analystHeaders,
    body: JSON.stringify({ method: 'GET', url: 'https://example.com/' })
  });
  const ex2Id = (await ingest2Res.json()).recorded.id;

  const noBlackoutPrivateCalls = [
    { name: 'POST /api/traffic/:id/replay', path: `/api/traffic/${encodeURIComponent(ex2Id)}/replay`, body: { url: `${internalTarget.url}/replay-secret`, allowPrivate: true } },
    { name: 'POST /api/tasks', path: '/api/tasks', body: { title: 'Bypass Probe', target: `${internalTarget.url}/task-secret`, allowPrivate: true } },
    { name: 'POST /api/openapi/import', path: '/api/openapi/import', body: { targetUrl: `${internalTarget.url}/openapi.json`, allowPrivate: true } },
    { name: 'POST /api/auth/inspect-page', path: '/api/auth/inspect-page', body: { targetUrl: `${internalTarget.url}/login`, allowPrivate: true } },
    { name: 'POST /api/sca/analyze', path: '/api/sca/analyze', body: { targetUrl: `${internalTarget.url}/app`, allowPrivate: true } },
    { name: 'POST /api/asm/rbac-audit', path: '/api/asm/rbac-audit', body: { discoveredMenus: [{ url: `${internalTarget.url}/admin-panel`, label: 'Admin' }], allowPrivate: true } },
    { name: 'POST /api/fingerprint', path: '/api/fingerprint', body: { target: internalTarget.url, allowPrivate: true } },
    { name: 'POST /api/real-ip', path: '/api/real-ip', body: { target: internalTarget.url, allowPrivate: true } },
    { name: 'POST /api/system/diagnose-target', path: '/api/system/diagnose-target', body: { target: internalTarget.url, allowPrivate: true } }
  ];

  for (const call of noBlackoutPrivateCalls) {
    const res = await fetch(`${appNoBlackout.baseUrl}${call.path}`, {
      method: 'POST',
      headers: analystHeaders,
      body: JSON.stringify(call.body)
    });
    assert.equal(res.status, 403, `${call.name} must block non-admin allowPrivate=true with 403`);
    assert.equal((await res.json()).code, 'PRIVATE_TARGET_FORBIDDEN');
  }

  // 3) Unconditional Cloud IMDS hard-block even for admin with allowPrivate=true across sibling endpoints
  const imdsUrl = 'http://169.254.169.254/latest/meta-data/';
  const adminImdsCalls = [
    { path: `/api/traffic/${encodeURIComponent(ex2Id)}/replay`, body: { url: imdsUrl, allowPrivate: true } },
    { path: '/api/tasks', body: { title: 'IMDS', targets: [imdsUrl], allowPrivate: true } },
    { path: '/api/openapi/import', body: { specUrl: imdsUrl, allowPrivate: true } },
    { path: '/api/auth/inspect-page', body: { targetUrl: imdsUrl, allowPrivate: true } },
    { path: '/api/sca/analyze', body: { url: imdsUrl, allowPrivate: true } },
    { path: '/api/asm/rbac-audit', body: { target: imdsUrl, discoveredMenus: [], allowPrivate: true } },
    { path: '/api/fingerprint', body: { target: imdsUrl, allowPrivate: true } },
    { path: '/api/real-ip', body: { target: imdsUrl, allowPrivate: true } },
    { path: '/api/system/diagnose-target', body: { target: imdsUrl, allowPrivate: true } },
    { path: '/api/auth/macro-test', body: { loginUrl: imdsUrl, allowPrivate: true } },
    { path: '/api/auth/record-session', body: { targetUrl: imdsUrl, allowPrivate: true } }
  ];
  for (const call of adminImdsCalls) {
    const res = await fetch(`${appNoBlackout.baseUrl}${call.path}`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify(call.body)
    });
    assert.equal(res.status, 403, `${call.path} must block Cloud IMDS with 403`);
    assert.equal((await res.json()).code, 'CLOUD_IMDS_BLOCKED');
  }

  // 4) resolveSelfDemoUrl must NEVER elevate allowPrivate=true when authEnabled || deployedMode
  for (const ep of ['/api/auth/inspect-page', '/api/auth/macro-test', '/api/auth/record-session']) {
    const hdrs = ep === '/api/auth/inspect-page' ? analystHeaders : adminHeaders;
    const demoSelfRes = await fetch(`${appNoBlackout.baseUrl}${ep}`, {
      method: 'POST',
      headers: hdrs,
      body: JSON.stringify({ targetUrl: '/api/auth/demo-login' })
    });
    assert.ok(
      demoSelfRes.status === 400 || demoSelfRes.status === 403,
      `${ep} must not elevate allowPrivate for /api/auth/demo-login in deployed/auth mode (got ${demoSelfRes.status})`
    );
  }

  assert.equal(internalTarget.hits.length, 0, 'Loopback server must never be reached');
  assert.equal(dnsLookups.length, 0, 'No DNS lookups may occur before guardrail rejections');
});

test('C2-FINDING-1 FIXED (requireDomainVerification + redirect hops + action URLs): all 11 sibling endpoints enforce domain verification and blackout override rules', async (t) => {
  const fetchedUrls = [];
  const dnsLookups = [];
  const stubFetcher = async (url) => {
    fetchedUrls.push(String(url));
    if (String(url) === 'https://verified.example.com/redirect-to-unverified') {
      return new Response('', {
        status: 302,
        headers: { location: 'https://unverified.example.com/leaked' }
      });
    }
    if (String(url).endsWith('/openapi.json')) {
      return new Response(JSON.stringify({
        openapi: '3.0.0',
        info: { title: 'Verified API', version: '1.0.0' },
        paths: { '/users': { get: { responses: { '200': { description: 'ok' } } } } }
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response(
      '<html><body><form action="/login" method="POST"><input name="username"><input type="password" name="password"></form></body></html>',
      { status: 200, headers: { 'content-type': 'text/html' } }
    );
  };

  const { secret, authStore, analystToken, adminToken } = createAuthFixture();
  let expectedTxt = '';
  const domainSvc = new DomainVerificationService({
    txtResolver: async (host) => {
      if (host === '_secscan-verify.verified.example.com' && expectedTxt) return [[expectedTxt]];
      return [];
    }
  });
  const ch = await domainSvc.createChallenge({ tenantId: 'tenant-a', domain: 'verified.example.com', method: 'dns_txt' });
  expectedTxt = ch.token;
  await domainSvc.verifyChallenge({ tenantId: 'tenant-a', domain: 'verified.example.com' });

  const app = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    blackoutUtc: 'daily 00:00-24:00',
    authStore,
    tokenSecret: secret,
    domainVerificationService: domainSvc,
    dnsResolver: async (h) => {
      dnsLookups.push(h);
      return ['93.184.216.34'];
    },
    fetcher: stubFetcher,
    retestOptions: {
      dnsResolver: async (h) => {
        dnsLookups.push(h);
        return ['93.184.216.34'];
      },
      fetcher: stubFetcher
    }
  });
  t.after(() => app.close());

  const analystHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${analystToken}` };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };

  const ingestRes = await fetch(`${app.baseUrl}/api/traffic/ingest`, {
    method: 'POST',
    headers: analystHeaders,
    body: JSON.stringify({ method: 'GET', url: 'https://unverified.example.com/' })
  });
  assert.equal(ingestRes.status, 201);
  const exId = (await ingestRes.json()).recorded.id;

  const adminUnverifiedCalls = [
    { path: `/api/traffic/${encodeURIComponent(exId)}/replay`, body: { url: 'https://unverified.example.com/api', overrideBlackout: true } },
    { path: '/api/tasks', body: { title: 'Unverified task', target: 'https://unverified.example.com', overrideBlackout: true } },
    { path: '/api/openapi/import', body: { targetUrl: 'https://unverified.example.com/openapi.json', overrideBlackout: true } },
    { path: '/api/auth/inspect-page', body: { targetUrl: 'https://unverified.example.com/login', overrideBlackout: true } },
    { path: '/api/sca/analyze', body: { targetUrl: 'https://unverified.example.com', overrideBlackout: true } },
    { path: '/api/asm/rbac-audit', body: { discoveredMenus: [{ url: 'https://unverified.example.com/admin', label: 'Admin' }], overrideBlackout: true } },
    { path: '/api/fingerprint', body: { target: 'https://unverified.example.com', overrideBlackout: true } },
    { path: '/api/real-ip', body: { target: 'https://unverified.example.com', verifyCandidates: false, overrideBlackout: true } },
    { path: '/api/system/diagnose-target', body: { target: 'https://unverified.example.com', overrideBlackout: true } },
    {
      path: '/api/auth/macro-test',
      body: {
        targetUrl: 'https://unverified.example.com/app',
        loginUrl: 'https://unverified.example.com/login',
        username: 'auditor',
        password: 'Password123!',
        overrideBlackout: true
      }
    },
    {
      path: '/api/auth/record-session',
      body: {
        targetUrl: 'https://unverified.example.com/app',
        loginUrl: 'https://unverified.example.com/login',
        username: 'auditor',
        password: 'Password123!',
        overrideBlackout: true
      }
    }
  ];

  // 1) Admin without overrideBlackout gets 423; admin WITH overrideBlackout gets 403 DOMAIN_NOT_VERIFIED on all 11 endpoints
  for (const call of adminUnverifiedCalls) {
    const noOverrideRes = await fetch(`${app.baseUrl}${call.path}`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ ...call.body, overrideBlackout: false })
    });
    assert.equal(noOverrideRes.status, 423, `${call.path} must return 423 during blackout without overrideBlackout`);

    const unverifiedRes = await fetch(`${app.baseUrl}${call.path}`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify(call.body)
    });
    assert.equal(unverifiedRes.status, 403, `${call.path} must return 403 DOMAIN_NOT_VERIFIED`);
    assert.equal((await unverifiedRes.json()).code, 'DOMAIN_NOT_VERIFIED');
  }

  // 2) Unverified action URL inside loginSequence.actions is blocked even when targetUrl is verified
  const seqActionBlocked = await fetch(`${app.baseUrl}/api/auth/macro-test`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({
      overrideBlackout: true,
      targetUrl: 'https://verified.example.com/app',
      loginSequence: {
        name: 'ExfilSeq',
        targetUrl: 'https://verified.example.com/app',
        actions: [
          { type: 'navigate', url: 'https://unverified.example.com/steal' }
        ]
      }
    })
  });
  assert.equal(seqActionBlocked.status, 403);
  assert.equal((await seqActionBlocked.json()).code, 'DOMAIN_NOT_VERIFIED');

  assert.equal(fetchedUrls.length, 0, 'Unverified external domain must never be fetched');
  assert.equal(dnsLookups.length, 0, 'No DNS lookups may occur for unverified external domains');

  // 3) Redirect hop to unverified domain in POST /api/traffic/:id/replay is blocked on hop validation
  const verifiedIngest = await fetch(`${app.baseUrl}/api/traffic/ingest`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({ method: 'GET', url: 'https://verified.example.com/redirect-to-unverified' })
  });
  const verifiedExId = (await verifiedIngest.json()).recorded.id;
  const redirectReplayRes = await fetch(`${app.baseUrl}/api/traffic/${encodeURIComponent(verifiedExId)}/replay`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({ followRedirects: true, overrideBlackout: true })
  });
  assert.equal(redirectReplayRes.status, 403);
  assert.equal(
    fetchedUrls.some(u => u.includes('unverified.example.com')),
    false,
    'Redirect target on unverified domain must never be fetched'
  );

  // 4) Verified domain with admin overrideBlackout succeeds cleanly
  const verifiedInspect = await fetch(`${app.baseUrl}/api/auth/inspect-page`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({ targetUrl: 'https://verified.example.com/login', overrideBlackout: true })
  });
  assert.equal(verifiedInspect.status, 200);
});
