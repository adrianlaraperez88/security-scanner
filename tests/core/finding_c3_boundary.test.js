import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { DomainVerificationService } from '../../core/domain-verification.js';
import { createAppServer } from '../../core/server.js';
import { fetchAdvisoryFeed } from '../../core/cve-audit.js';
import { discoverWebsiteRealIp } from '../../core/real-ip-finder.js';
import { normalizeTargetSystem } from '../../core/target-systems.js';
import { normalizeLoginSequence } from '../../core/auth-session.js';

function httpRequestJson(baseUrl, method, reqPath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(reqPath, baseUrl);
    const payload = body === null || body === undefined
      ? null
      : (typeof body === 'string' ? body : JSON.stringify(body));
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: `${target.pathname}${target.search}`,
        method,
        headers: {
          ...(payload !== null ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...headers
        }
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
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

function createTenantFixture({ allowedCidrs = [] } = {}) {
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
  const admin = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'admin-1',
    email: 'admin@a.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });
  const analyst = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'analyst-1',
    email: 'analyst@a.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const viewer = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'viewer-1',
    email: 'viewer@a.test',
    password: 'StrongPassword123!',
    role: 'viewer'
  });

  const tenantsMap = new Map([
    [
      'tenant-a',
      {
        tenantId: 'tenant-a',
        name: 'Tenant A',
        allowedCidrs,
        maxConcurrentScans: 20,
        dailyScanQuota: 500
      }
    ]
  ]);
  const dbRepos = {
    tenants: {
      async getTenant(tenantId) {
        return tenantsMap.get(tenantId) || null;
      },
      async upsertTenant(rec) {
        tenantsMap.set(rec.tenantId, { allowedCidrs: [], ...rec });
        return tenantsMap.get(rec.tenantId);
      }
    }
  };

  return {
    secret,
    authStore,
    dbRepos,
    adminToken: authStore.signSessionToken({ tenantId: 'tenant-a', userId: admin.userId, role: 'admin' }),
    analystToken: authStore.signSessionToken({ tenantId: 'tenant-a', userId: analyst.userId, role: 'analyst' }),
    viewerToken: authStore.signSessionToken({ tenantId: 'tenant-a', userId: viewer.userId, role: 'viewer' })
  };
}

async function createVerifiedDomainService(tenantId, verifiedDomains = ['verified.acme.test']) {
  const tokensByDomain = new Map();
  const domainSvc = new DomainVerificationService({
    txtResolver: async (host) => {
      for (const [dom, tok] of tokensByDomain.entries()) {
        if (host === `_secscan-verify.${dom}`) {
          return [[tok]];
        }
      }
      return [];
    }
  });
  for (const dom of verifiedDomains) {
    const ch = await domainSvc.createChallenge({ tenantId, domain: dom, method: 'dns_txt' });
    tokensByDomain.set(dom, ch.token);
    await domainSvc.verifyChallenge({ tenantId, domain: dom });
  }
  return domainSvc;
}

async function waitForJobSettled(server, scanId, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const job = server.context.jobs.get(scanId);
    if (job && job.status !== 'running') return job;
    await new Promise(r => setTimeout(r, 25));
  }
  return server.context.jobs.get(scanId) || null;
}

const fastNoiseGovernor = {
  execute: (_url, _req, fn) => fn()
};

// ============================================================================
// C3-FINDING-1 FIXED: 3xx Redirect Verification & CIDR Guardrails in createGovernedFetch
// ============================================================================

test('C3-FINDING-1 FIXED: 3xx redirect via createGovernedFetch enforces DOMAIN_NOT_VERIFIED and tenant allowedCidrs across /api/fingerprint, /api/auth/inspect-page, /api/system/diagnose-target, /api/scan, and sibling routes', async (t) => {
  const { secret, authStore, dbRepos, analystToken } = createTenantFixture({
    allowedCidrs: ['10.20.0.0/24']
  });
  const domainSvc = await createVerifiedDomainService('tenant-a', ['verified.acme.test']);

  const realSecretHits = [];
  const realSecretServer = http.createServer((req, res) => {
    realSecretHits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<form action="/pwn"><input name="token" type="password"></form>');
  });
  await new Promise(resolve => realSecretServer.listen(0, '127.0.0.1', resolve));
  const secretPort = realSecretServer.address().port;
  t.after(() => new Promise(res => { realSecretServer.closeAllConnections?.(); realSecretServer.close(res); }));

  const outboundHits = [];
  const redirectResponder = async (url) => {
    outboundHits.push(url);
    const parsed = new URL(url);
    if (parsed.hostname === 'verified.acme.test') {
      return new Response('', {
        status: 302,
        headers: { Location: 'https://victim-unverified.example/secret' }
      });
    }
    if (parsed.hostname === '10.20.0.10') {
      return new Response('', {
        status: 302,
        headers: { Location: `http://127.0.0.1:${secretPort}/real-loopback-secret` }
      });
    }
    if (url.startsWith('https://victim-unverified.example/secret')) {
      return new Response('<html><form action="/steal"><input name="pw" type="password"></form></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html' }
      });
    }
    if (parsed.hostname === '127.0.0.1' && Number(parsed.port) === secretPort) {
      return fetch(url);
    }
    return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain' } });
  };

  const dnsResolver = async (host) => {
    if (host === 'verified.acme.test') return ['93.184.216.34'];
    if (host === 'victim-unverified.example') return ['93.184.216.55'];
    if (host === '127.0.0.1') return ['127.0.0.1'];
    return ['93.184.216.34'];
  };

  const appWithFetcher = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos,
    domainVerificationService: domainSvc,
    dnsResolver,
    fetcher: redirectResponder,
    tcpProbe: async () => true,
    noiseGovernor: fastNoiseGovernor
  });
  t.after(() => appWithFetcher.close());

  const appNoFetcher = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos,
    domainVerificationService: domainSvc,
    dnsResolver
  });
  t.after(() => appNoFetcher.close());

  const headers = { Authorization: `Bearer ${analystToken}` };

  // 1a. POST /api/fingerprint -> 302 to unverified domain must NEVER reach victim-unverified.example
  outboundHits.length = 0;
  const fpRes = await httpRequestJson(appWithFetcher.baseUrl, 'POST', '/api/fingerprint', {
    headers,
    body: { target: 'https://verified.acme.test/' }
  });
  assert.equal(fpRes.status, 200);
  assert.equal(
    outboundHits.includes('https://victim-unverified.example/secret'),
    false,
    `Expected /api/fingerprint to block redirect to unverified domain, got hits: ${JSON.stringify(outboundHits)}`
  );

  // 1b. POST /api/system/diagnose-target -> 302 to unverified domain blocked as policy_block
  outboundHits.length = 0;
  const diagRes = await httpRequestJson(appWithFetcher.baseUrl, 'POST', '/api/system/diagnose-target', {
    headers,
    body: { target: 'https://verified.acme.test/' }
  });
  assert.equal(diagRes.status, 200);
  assert.equal(diagRes.json.ok, false);
  assert.equal(diagRes.json.issueOrigin, 'policy_block');
  assert.equal(diagRes.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(
    outboundHits.includes('https://victim-unverified.example/secret'),
    false,
    `Expected /api/system/diagnose-target to block redirect to unverified domain, got hits: ${JSON.stringify(outboundHits)}`
  );

  // 1c. POST /api/scan -> 302 to unverified domain blocked in executeScanJob -> createGovernedFetch
  outboundHits.length = 0;
  const scanRes = await httpRequestJson(appWithFetcher.baseUrl, 'POST', '/api/scan', {
    headers,
    body: { target: 'https://verified.acme.test/', checks: ['headers'], oastMode: 'off', maxDepth: 0, noHistory: true }
  });
  assert.equal(scanRes.status, 202);
  const scanJob = await waitForJobSettled(appWithFetcher.server, scanRes.json.scanId);
  assert.notEqual(scanJob?.status, 'running');
  assert.equal(
    outboundHits.includes('https://victim-unverified.example/secret'),
    false,
    `Expected /api/scan to block redirect to unverified domain, got hits: ${JSON.stringify(outboundHits)}`
  );

  // 1d. POST /api/auth/inspect-page -> 302 to unverified domain blocked BOTH with options.fetcher and without options.fetcher
  outboundHits.length = 0;
  const inspectWithFetcherRes = await httpRequestJson(appWithFetcher.baseUrl, 'POST', '/api/auth/inspect-page', {
    headers,
    body: { targetUrl: 'https://verified.acme.test/' }
  });
  assert.equal(inspectWithFetcherRes.status, 403);
  assert.equal(inspectWithFetcherRes.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(
    outboundHits.includes('https://victim-unverified.example/secret'),
    false,
    'Expected /api/auth/inspect-page (with options.fetcher) to wrap fetcher in createGovernedFetch and block unverified redirect'
  );

  const origGlobalFetch = globalThis.fetch;
  outboundHits.length = 0;
  globalThis.fetch = (url, init) => {
    const parsed = new URL(url);
    if (parsed.hostname === '127.0.0.1' && Number(parsed.port) === secretPort) {
      return origGlobalFetch(url, init);
    }
    return redirectResponder(url, init);
  };
  try {
    const inspectRes = await httpRequestJson(appNoFetcher.baseUrl, 'POST', '/api/auth/inspect-page', {
      headers,
      body: { targetUrl: 'https://verified.acme.test/' }
    });
    assert.equal(inspectRes.status, 403);
    assert.equal(inspectRes.json.code, 'DOMAIN_NOT_VERIFIED');
    assert.equal(
      outboundHits.includes('https://victim-unverified.example/secret'),
      false,
      `Expected /api/auth/inspect-page to block redirect to unverified domain, got hits: ${JSON.stringify(outboundHits)}`
    );
  } finally {
    globalThis.fetch = origGlobalFetch;
  }

  // Sibling routes using options.fetcher (sca/analyze, templates/run) wrap fetcher inside createGovernedFetch and block 302 unverified redirects
  outboundHits.length = 0;
  const scaSiblingRes = await httpRequestJson(appWithFetcher.baseUrl, 'POST', '/api/sca/analyze', {
    headers,
    body: { targetUrl: 'https://verified.acme.test/app' }
  });
  assert.ok([200, 403].includes(scaSiblingRes.status));
  assert.equal(outboundHits.includes('https://victim-unverified.example/secret'), false);

  outboundHits.length = 0;
  const tplSiblingRes = await httpRequestJson(appWithFetcher.baseUrl, 'POST', '/api/templates/run', {
    headers,
    body: {
      targetUrl: 'https://verified.acme.test/',
      template: {
        id: 'c3-redir-probe',
        info: { name: 'Redirect Probe', severity: 'low' },
        http: [{ method: 'GET', path: ['{{BaseURL}}/'], matchers: [{ type: 'status', status: [200] }] }]
      }
    }
  });
  assert.ok([200, 403].includes(tplSiblingRes.status));
  assert.equal(outboundHits.includes('https://victim-unverified.example/secret'), false);

  // 1e. Out-of-CIDR loopback redirect (allowPrivate: true, tenant allowedCidrs: ['10.20.0.0/24'], analyst):
  // Initial IP http://10.20.0.10:8080/ IS in tenant allowedCidrs ['10.20.0.0/24'];
  // 302 Location: http://127.0.0.1:<port>/real-loopback-secret is BLOCKED before reaching realSecretServer across all routes!
  const appCidr = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos,
    dnsResolver,
    fetcher: redirectResponder,
    tcpProbe: async () => true,
    noiseGovernor: fastNoiseGovernor
  });
  t.after(() => appCidr.close());

  const appCidrNoFetcher = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos,
    dnsResolver
  });
  t.after(() => appCidrNoFetcher.close());

  realSecretHits.length = 0;
  const fpCidr = await httpRequestJson(appCidr.baseUrl, 'POST', '/api/fingerprint', {
    headers,
    body: { target: 'http://10.20.0.10:8080/', allowPrivate: true }
  });
  assert.equal(fpCidr.status, 200);
  assert.deepEqual(realSecretHits, []);

  realSecretHits.length = 0;
  const diagCidr = await httpRequestJson(appCidr.baseUrl, 'POST', '/api/system/diagnose-target', {
    headers,
    body: { target: 'http://10.20.0.10:8080/', allowPrivate: true }
  });
  assert.equal(diagCidr.status, 200);
  assert.equal(diagCidr.json.ok, false);
  assert.equal(diagCidr.json.issueOrigin, 'policy_block');
  assert.equal(diagCidr.json.code, 'PRIVATE_TARGET_FORBIDDEN');
  assert.deepEqual(realSecretHits, []);

  realSecretHits.length = 0;
  const scanCidr = await httpRequestJson(appCidr.baseUrl, 'POST', '/api/scan', {
    headers,
    body: { target: 'http://10.20.0.10:8080/', allowPrivate: true, checks: ['headers'], oastMode: 'off', maxDepth: 0, noHistory: true }
  });
  assert.equal(scanCidr.status, 202);
  const cidrJob = await waitForJobSettled(appCidr.server, scanCidr.json.scanId);
  assert.notEqual(cidrJob?.status, 'running');
  assert.deepEqual(realSecretHits, []);

  realSecretHits.length = 0;
  const inspCidrWithFetcher = await httpRequestJson(appCidr.baseUrl, 'POST', '/api/auth/inspect-page', {
    headers,
    body: { targetUrl: 'http://10.20.0.10:8080/', allowPrivate: true }
  });
  assert.equal(inspCidrWithFetcher.status, 403);
  assert.equal(inspCidrWithFetcher.json.code, 'PRIVATE_TARGET_FORBIDDEN');
  assert.deepEqual(realSecretHits, []);

  realSecretHits.length = 0;
  globalThis.fetch = (url, init) => {
    const parsed = new URL(url);
    if (parsed.hostname === '127.0.0.1' && Number(parsed.port) === secretPort) {
      return origGlobalFetch(url, init);
    }
    return redirectResponder(url, init);
  };
  try {
    const inspCidr = await httpRequestJson(appCidrNoFetcher.baseUrl, 'POST', '/api/auth/inspect-page', {
      headers,
      body: { targetUrl: 'http://10.20.0.10:8080/', allowPrivate: true }
    });
    assert.equal(inspCidr.status, 403);
    assert.equal(inspCidr.json.code, 'PRIVATE_TARGET_FORBIDDEN');
    assert.deepEqual(realSecretHits, []);
  } finally {
    globalThis.fetch = origGlobalFetch;
  }
});

// ============================================================================
// C3-FINDING-2 FIXED: CVE endpoints enforce RBAC/guardrails/blackout & cve-audit.js uses pinned dialer
// ============================================================================

test('C3-FINDING-2 FIXED: CVE endpoints enforce admin:manage, blackout, and domain verification on custom feed URLs; cve-audit.js uses dialPinnedSourceIpRequest by default', async (t) => {
  const { secret, authStore, dbRepos, analystToken, viewerToken, adminToken } = createTenantFixture();
  const domainSvc = await createVerifiedDomainService('tenant-a', ['verified.acme.test']);

  const feedHits = [];
  const feedPayload = {
    vulnerabilities: [
      {
        cveID: 'CVE-2026-99001',
        vendorProject: 'acme',
        product: 'webapp',
        vulnerabilityName: 'Sample KEV Entry',
        shortDescription: 'Sample description for CVE audit test'
      }
    ]
  };

  const mockFetcher = async (url) => {
    feedHits.push(url);
    return new Response(JSON.stringify(feedPayload), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });
  };

  const app = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    blackoutUtc: 'daily 00:00-24:00',
    authStore,
    tokenSecret: secret,
    dbRepos,
    domainVerificationService: domainSvc,
    dnsResolver: async () => ['93.184.216.55'],
    fetcher: mockFetcher
  });
  t.after(() => app.close());

  // 2a-0. Default GET /api/cves/coverage without custom dbUrl/feedUrl/http(s):// provider remains accessible to viewer (scans:read)
  const defaultViewerCov = await httpRequestJson(app.baseUrl, 'GET', '/api/cves/coverage?tech=nextjs&feed=0', {
    headers: { Authorization: `Bearer ${viewerToken}` }
  });
  assert.equal(defaultViewerCov.status, 200);

  // 2a. GET /api/cves/coverage with custom dbUrl or http(s):// provider is blocked for viewer & analyst (403 admin:manage),
  // blocked for admin during blackout without overrideBlackout (423), blocked for unverified domain (403 DOMAIN_NOT_VERIFIED),
  // and allowed for admin with overrideBlackout=true on verified domain!
  feedHits.length = 0;
  for (const tok of [viewerToken, analystToken]) {
    const res1 = await httpRequestJson(
      app.baseUrl,
      'GET',
      '/api/cves/coverage?dbUrl=' + encodeURIComponent('https://unverified.example/feed.json'),
      { headers: { Authorization: `Bearer ${tok}` } }
    );
    assert.equal(res1.status, 403);

    const res2 = await httpRequestJson(
      app.baseUrl,
      'GET',
      '/api/cves/coverage?provider=' + encodeURIComponent('https://unverified.example/feed.json'),
      { headers: { Authorization: `Bearer ${tok}` } }
    );
    assert.equal(res2.status, 403);
  }

  const covAdminBlackout = await httpRequestJson(
    app.baseUrl,
    'GET',
    '/api/cves/coverage?dbUrl=' + encodeURIComponent('https://verified.acme.test/feed.json'),
    { headers: { Authorization: `Bearer ${adminToken}` } }
  );
  assert.equal(covAdminBlackout.status, 423);
  assert.equal(covAdminBlackout.json.code, 'SCAN_BLACKOUT_WINDOW');

  const covAdminUnverified = await httpRequestJson(
    app.baseUrl,
    'GET',
    '/api/cves/coverage?overrideBlackout=true&dbUrl=' + encodeURIComponent('https://unverified.example/feed.json'),
    { headers: { Authorization: `Bearer ${adminToken}` } }
  );
  assert.equal(covAdminUnverified.status, 403);
  assert.equal(covAdminUnverified.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(feedHits.length, 0);

  const covAdminVerified = await httpRequestJson(
    app.baseUrl,
    'GET',
    '/api/cves/coverage?overrideBlackout=true&dbUrl=' + encodeURIComponent('https://verified.acme.test/feed.json'),
    { headers: { Authorization: `Bearer ${adminToken}` } }
  );
  assert.equal(covAdminVerified.status, 200);
  assert.ok(feedHits.includes('https://verified.acme.test/feed.json'));

  // 2b. POST /api/cves/confirm-db & POST /api/cves/audit with custom dbUrl/feedUrl/http(s):// provider
  feedHits.length = 0;
  for (const ep of ['/api/cves/confirm-db', '/api/cves/audit']) {
    const analystCustom = await httpRequestJson(app.baseUrl, 'POST', ep, {
      headers: { Authorization: `Bearer ${analystToken}` },
      body: { dbUrl: 'https://unverified.example/confirm-feed.json', includeFeed: true }
    });
    assert.equal(analystCustom.status, 403, `Expected analyst ${ep} custom dbUrl to return 403`);

    const adminBlackout = await httpRequestJson(app.baseUrl, 'POST', ep, {
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { dbUrl: 'https://verified.acme.test/confirm-feed.json', includeFeed: true }
    });
    assert.equal(adminBlackout.status, 423);
    assert.equal(adminBlackout.json.code, 'SCAN_BLACKOUT_WINDOW');

    const adminUnverified = await httpRequestJson(app.baseUrl, 'POST', ep, {
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { dbUrl: 'https://unverified.example/confirm-feed.json', includeFeed: true, overrideBlackout: true }
    });
    assert.equal(adminUnverified.status, 403);
    assert.equal(adminUnverified.json.code, 'DOMAIN_NOT_VERIFIED');
  }
  assert.equal(feedHits.length, 0);

  // 2c. POST /api/cves/db-sync/run requires admin:manage, and PUT /api/cves/db-sync/schedule + POST /api/cves/db-sync/run enforce blackout + domain verification
  const syncRunAnalyst = await httpRequestJson(app.baseUrl, 'POST', '/api/cves/db-sync/run', {
    headers: { Authorization: `Bearer ${analystToken}` },
    body: { provider: 'custom', dbUrl: 'https://unverified.example/sync-feed.json' }
  });
  assert.equal(syncRunAnalyst.status, 403);

  const syncRunAnalystDefault = await httpRequestJson(app.baseUrl, 'POST', '/api/cves/db-sync/run', {
    headers: { Authorization: `Bearer ${analystToken}` },
    body: { provider: 'osv', includeFeed: false }
  });
  assert.equal(syncRunAnalystDefault.status, 403);

  const schedUnverified = await httpRequestJson(app.baseUrl, 'PUT', '/api/cves/db-sync/schedule', {
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { enabled: true, interval: 'daily', provider: 'custom', dbUrl: 'https://unverified.example/sched.json', overrideBlackout: true }
  });
  assert.equal(schedUnverified.status, 403);
  assert.equal(schedUnverified.json.code, 'DOMAIN_NOT_VERIFIED');

  const syncRunBlackout = await httpRequestJson(app.baseUrl, 'POST', '/api/cves/db-sync/run', {
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { provider: 'custom', dbUrl: 'https://verified.acme.test/sync-feed.json' }
  });
  assert.equal(syncRunBlackout.status, 423);
  assert.equal(syncRunBlackout.json.code, 'SCAN_BLACKOUT_WINDOW');

  const syncRunUnverified = await httpRequestJson(app.baseUrl, 'POST', '/api/cves/db-sync/run', {
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { provider: 'custom', dbUrl: 'https://unverified.example/sync-feed.json', overrideBlackout: true }
  });
  assert.equal(syncRunUnverified.status, 403);
  assert.equal(syncRunUnverified.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(feedHits.length, 0);

  const syncRunVerified = await httpRequestJson(app.baseUrl, 'POST', '/api/cves/db-sync/run', {
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { provider: 'custom', dbUrl: 'https://verified.acme.test/sync-feed.json', overrideBlackout: true }
  });
  assert.equal(syncRunVerified.status, 200);
  assert.ok(feedHits.includes('https://verified.acme.test/sync-feed.json'));

  // 2d. Prove core/cve-audit.js default path (no fetchImpl) uses dialPinnedSourceIpRequest directly, NOT globalThis.fetch
  const localFeedHits = [];
  const localFeedServer = http.createServer((req, res) => {
    localFeedHits.push(req.headers.host);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(feedPayload));
  });
  await new Promise(resolve => localFeedServer.listen(0, '127.0.0.1', resolve));
  const feedPort = localFeedServer.address().port;
  t.after(() => new Promise(res => { localFeedServer.closeAllConnections?.(); localFeedServer.close(res); }));

  const origGlobalFetch = globalThis.fetch;
  const globalFetchCalls = [];
  globalThis.fetch = async (url, init) => {
    globalFetchCalls.push({ url, init });
    return new Response(JSON.stringify(feedPayload), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });
  };

  try {
    const feedResult = await fetchAdvisoryFeed({
      feedUrl: `http://pinned-cve-feed.example:${feedPort}/feed.json`,
      allowPrivate: true,
      dnsResolver: async () => ['127.0.0.1']
    });
    assert.equal(feedResult.status, 'synced');
    assert.equal(
      globalFetchCalls.length,
      0,
      'Expected globalThis.fetch NOT to be called when fetchImpl is omitted'
    );
    assert.deepEqual(
      localFeedHits,
      [`pinned-cve-feed.example:${feedPort}`],
      'Expected real local TCP server to be dialed via dialPinnedSourceIpRequest with logical Host header'
    );
  } finally {
    globalThis.fetch = origGlobalFetch;
  }
});

// ============================================================================
// C3-FINDING-3 FIXED: loginUrl, authSession.targetUrl, and loginSequence enforce guardrails
// ============================================================================

test('C3-FINDING-3 FIXED: POST /api/scan, POST /api/target-systems, POST /api/target-systems/:id/run, and /api/auth/sequences reject unverified domains in loginUrl, authSession.targetUrl, and loginSequence', async (t) => {
  const { secret, authStore, dbRepos, analystToken, adminToken } = createTenantFixture();
  const domainSvc = await createVerifiedDomainService('tenant-a', ['verified.acme.test']);

  const outboundRequests = [];
  const mockFetcher = async (url, init = {}) => {
    outboundRequests.push({ method: init.method || 'GET', url });
    return new Response('<html><body>Verified App</body></html>', {
      status: 200,
      headers: { 'Content-Type': 'text/html' }
    });
  };

  const releasedReservations = [];
  const dbReposWithScans = {
    ...dbRepos,
    scans: {
      async reserveTenantScanSlot() {
        return { allowed: true };
      },
      async releaseScanReservation(tenantId, scanId) {
        releasedReservations.push({ tenantId, scanId });
      },
      async saveScan() {}
    }
  };

  const app = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos: dbReposWithScans,
    domainVerificationService: domainSvc,
    dnsResolver: async () => ['93.184.216.34'],
    fetcher: mockFetcher,
    noiseGovernor: fastNoiseGovernor
  });
  t.after(() => app.close());

  const analystHeaders = { Authorization: `Bearer ${analystToken}` };
  const adminHeaders = { Authorization: `Bearer ${adminToken}` };

  // 3a. POST /api/scan with verified target + unverified loginUrl -> 403 DOMAIN_NOT_VERIFIED + reservation released
  outboundRequests.length = 0;
  releasedReservations.length = 0;
  const scanLoginUrlRes = await httpRequestJson(app.baseUrl, 'POST', '/api/scan', {
    headers: analystHeaders,
    body: {
      target: 'https://verified.acme.test/',
      loginUrl: 'https://unverified-victim.example/login',
      username: 'alice',
      password: 'Password123!',
      checks: ['headers'],
      oastMode: 'off',
      maxDepth: 0,
      noHistory: true
    }
  });
  assert.equal(scanLoginUrlRes.status, 403);
  assert.equal(scanLoginUrlRes.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(outboundRequests.length, 0);
  assert.equal(releasedReservations.length, 1);

  // 3b. POST /api/scan with verified target + unverified authSession.targetUrl -> 403 DOMAIN_NOT_VERIFIED
  outboundRequests.length = 0;
  releasedReservations.length = 0;
  const scanAuthTargetRes = await httpRequestJson(app.baseUrl, 'POST', '/api/scan', {
    headers: analystHeaders,
    body: {
      target: 'https://verified.acme.test/',
      authSession: {
        targetUrl: 'https://unverified-victim.example/app',
        username: 'alice',
        password: 'Password123!'
      },
      checks: ['headers'],
      oastMode: 'off',
      maxDepth: 0,
      noHistory: true
    }
  });
  assert.equal(scanAuthTargetRes.status, 403);
  assert.equal(scanAuthTargetRes.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(outboundRequests.length, 0);
  assert.equal(releasedReservations.length, 1);

  // 3c-1. POST /api/scan with standalone cross-origin loginSequence action pointing to unverified domain -> 403 DOMAIN_NOT_VERIFIED
  outboundRequests.length = 0;
  const scanSeqOnlyRes = await httpRequestJson(app.baseUrl, 'POST', '/api/scan', {
    headers: analystHeaders,
    body: {
      target: 'https://verified.acme.test/',
      loginSequence: {
        name: 'cross-origin-seq',
        targetUrl: 'https://verified.acme.test/',
        actions: [
          { step: 1, type: 'navigate', url: 'https://unverified-victim.example/sso-login' }
        ]
      },
      checks: ['headers'],
      oastMode: 'off',
      maxDepth: 0,
      noHistory: true
    }
  });
  assert.equal(scanSeqOnlyRes.status, 403);
  assert.equal(scanSeqOnlyRes.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(outboundRequests.length, 0);

  // 3c-2. POST /api/scan with loginSequence action pointing to unverified domain + authSession.targetUrl -> 403 DOMAIN_NOT_VERIFIED
  outboundRequests.length = 0;
  const scanSeqPairedRes = await httpRequestJson(app.baseUrl, 'POST', '/api/scan', {
    headers: analystHeaders,
    body: {
      target: 'https://verified.acme.test/',
      authSession: {
        targetUrl: 'https://unverified-victim.example/',
        loginSequence: {
          name: 'unverified-seq-paired',
          targetUrl: 'https://unverified-victim.example/',
          actions: [
            { step: 1, type: 'navigate', url: 'https://unverified-victim.example/sso-login' },
            { step: 2, type: 'custom_request', method: 'POST', url: 'https://unverified-victim.example/api/token', body: '{}' }
          ]
        }
      },
      checks: ['headers'],
      oastMode: 'off',
      maxDepth: 0,
      noHistory: true
    }
  });
  assert.equal(scanSeqPairedRes.status, 403);
  assert.equal(scanSeqPairedRes.json.code, 'DOMAIN_NOT_VERIFIED');
  assert.equal(outboundRequests.length, 0);

  // 3d-1. POST /api/target-systems rejects unverified loginUrl at creation
  const sysLoginOnlyRes = await httpRequestJson(app.baseUrl, 'POST', '/api/target-systems', {
    headers: analystHeaders,
    body: {
      name: 'Analyst System With Unverified LoginUrl',
      targetUrl: 'https://verified.acme.test/',
      loginUrl: 'https://unverified-victim.example/analyst-login',
      username: 'alice',
      oastMode: 'off',
      maxDepth: 0
    }
  });
  assert.equal(sysLoginOnlyRes.status, 403);
  assert.equal(sysLoginOnlyRes.json.code, 'DOMAIN_NOT_VERIFIED');

  // 3d-2. POST /api/auth/sequences and PUT /api/auth/sequences/:id reject unverified targetUrl / action URLs
  const seqSaveRes = await httpRequestJson(app.baseUrl, 'POST', '/api/auth/sequences', {
    headers: adminHeaders,
    body: {
      name: 'victim-saved-seq',
      targetUrl: 'https://unverified-victim.example/',
      actions: [
        { step: 1, type: 'navigate', url: 'https://unverified-victim.example/portal-login' }
      ]
    }
  });
  assert.equal(seqSaveRes.status, 403);
  assert.equal(seqSaveRes.json.code, 'DOMAIN_NOT_VERIFIED');

  const seqSaveActionUnverifiedRes = await httpRequestJson(app.baseUrl, 'POST', '/api/auth/sequences', {
    headers: adminHeaders,
    body: {
      name: 'verified-base-unverified-action',
      targetUrl: 'https://verified.acme.test/',
      actions: [
        { step: 1, type: 'navigate', url: 'https://unverified-victim.example/portal-login' }
      ]
    }
  });
  assert.equal(seqSaveActionUnverifiedRes.status, 403);
  assert.equal(seqSaveActionUnverifiedRes.json.code, 'DOMAIN_NOT_VERIFIED');

  const seqPutRes = await httpRequestJson(app.baseUrl, 'PUT', '/api/auth/sequences/seq_put_unverified', {
    headers: adminHeaders,
    body: {
      name: 'victim-put-seq',
      targetUrl: 'https://verified.acme.test/',
      actions: [
        { step: 1, type: 'navigate', url: 'https://unverified-victim.example/portal-login' }
      ]
    }
  });
  assert.equal(seqPutRes.status, 403);
  assert.equal(seqPutRes.json.code, 'DOMAIN_NOT_VERIFIED');

  // 3d-3. Defense-in-depth on POST /api/target-systems/:id/run: even if a legacy system or sequence exists (e.g. verification revoked),
  // launchTargetSystemScan blocks unverified loginUrl and saved sequence action URLs with 403 + releases DB reservation!
  const legacySeq = normalizeLoginSequence({
    sequenceId: 'legacy-unverified-seq',
    name: 'Legacy Seq',
    targetUrl: 'https://verified.acme.test/',
    actions: [{ step: 1, type: 'navigate', url: 'https://unverified-victim.example/legacy-portal' }]
  });
  legacySeq.tenantId = 'tenant-a';
  app.server.context.savedSequences.set(legacySeq.sequenceId, legacySeq);

  const legacySysLogin = normalizeTargetSystem({
    id: 'sys-legacy-login',
    name: 'Legacy Login System',
    targetUrl: 'https://verified.acme.test/',
    loginUrl: 'https://unverified-victim.example/legacy-login'
  });
  legacySysLogin.tenantId = 'tenant-a';
  app.server.context.targetSystems.set(legacySysLogin.id, legacySysLogin);

  const legacySysSeq = normalizeTargetSystem({
    id: 'sys-legacy-seq',
    name: 'Legacy Seq System',
    targetUrl: 'https://verified.acme.test/',
    sequenceId: legacySeq.sequenceId
  });
  legacySysSeq.tenantId = 'tenant-a';
  app.server.context.targetSystems.set(legacySysSeq.id, legacySysSeq);

  outboundRequests.length = 0;
  for (const sysId of ['sys-legacy-login', 'sys-legacy-seq']) {
    releasedReservations.length = 0;
    const runRes = await httpRequestJson(
      app.baseUrl,
      'POST',
      `/api/target-systems/${encodeURIComponent(sysId)}/run`,
      { headers: analystHeaders, body: { mode: 'full_profile', checks: ['headers'] } }
    );
    assert.equal(runRes.status, 403, `Expected 403 running ${sysId}`);
    assert.equal(runRes.json.code, 'DOMAIN_NOT_VERIFIED');
    assert.equal(outboundRequests.length, 0);
  }
});

// ============================================================================
// C3-FINDING-4 FIXED: /api/templates/run, /api/intruder/run, /api/autorize/run enforce blackout
// ============================================================================

test('C3-FINDING-4 FIXED: /api/templates/run, /api/intruder/run, and /api/autorize/run enforce active SECSCAN_SCAN_BLACKOUT_UTC (423)', async (t) => {
  const { secret, authStore, dbRepos, analystToken, adminToken } = createTenantFixture();
  const domainSvc = await createVerifiedDomainService('tenant-a', ['verified.acme.test']);

  const outboundHits = [];
  const mockFetcher = async (url) => {
    outboundHits.push(url);
    return new Response('<html><body>OK</body></html>', {
      status: 200,
      headers: { 'Content-Type': 'text/html' }
    });
  };

  const app = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    blackoutUtc: 'daily 00:00-24:00',
    authStore,
    tokenSecret: secret,
    dbRepos,
    domainVerificationService: domainSvc,
    dnsResolver: async () => ['93.184.216.34'],
    fetcher: mockFetcher,
    noiseGovernor: fastNoiseGovernor
  });
  t.after(() => app.close());

  const analystHeaders = { Authorization: `Bearer ${analystToken}` };
  const adminHeaders = { Authorization: `Bearer ${adminToken}` };

  const sampleTemplate = {
    id: 'c3-blackout-probe-tpl',
    info: { name: 'Blackout Probe', severity: 'low' },
    http: [
      {
        method: 'GET',
        path: ['{{BaseURL}}/health'],
        matchers: [{ type: 'status', status: [200] }]
      }
    ]
  };

  const endpoints = [
    {
      path: '/api/templates/run',
      baseBody: { targetUrl: 'https://verified.acme.test/', template: sampleTemplate }
    },
    {
      path: '/api/intruder/run',
      baseBody: { url: 'https://verified.acme.test/items/§1§', payloadSets: [['2']] }
    },
    {
      path: '/api/autorize/run',
      baseBody: {
        endpoints: ['https://verified.acme.test/api/admin'],
        primaryHeaders: { Authorization: 'Bearer admin' },
        secondaryHeaders: { Authorization: 'Bearer user' }
      }
    }
  ];

  for (const { path: ep, baseBody } of endpoints) {
    outboundHits.length = 0;

    // Non-admin analyst blocked even with overrideBlackout: true
    const analystRes = await httpRequestJson(app.baseUrl, 'POST', ep, {
      headers: analystHeaders,
      body: { ...baseBody, overrideBlackout: true }
    });
    assert.equal(analystRes.status, 423, `Expected 423 for analyst on ${ep}`);
    assert.equal(analystRes.json.code, 'SCAN_BLACKOUT_WINDOW');

    // Admin blocked without overrideBlackout: true
    const adminNoOverrideRes = await httpRequestJson(app.baseUrl, 'POST', ep, {
      headers: adminHeaders,
      body: baseBody
    });
    assert.equal(adminNoOverrideRes.status, 423, `Expected 423 for admin without override on ${ep}`);
    assert.equal(adminNoOverrideRes.json.code, 'SCAN_BLACKOUT_WINDOW');
    assert.equal(outboundHits.length, 0, `No outbound probes may fire on ${ep} during blackout`);

    // Admin WITH overrideBlackout: true succeeds
    const adminOverrideRes = await httpRequestJson(app.baseUrl, 'POST', ep, {
      headers: adminHeaders,
      body: { ...baseBody, overrideBlackout: true }
    });
    assert.equal(adminOverrideRes.status, 200, `Expected 200 for admin with overrideBlackout on ${ep}`);
    assert.ok(outboundHits.length > 0);
  }
});

// ============================================================================
// C3-FINDING-5 FIXED: Defense-in-depth allowedCidrs filtering in real-ip-finder & /api/real-ip
// ============================================================================

test('C3-FINDING-5 FIXED: discoverWebsiteRealIp enforces allowedCidrs filter alongside allowPrivate=true and POST /api/real-ip passes tenant allowedCidrs for non-admins', async (t) => {
  const { secret, authStore, dbRepos, analystToken, adminToken } = createTenantFixture({
    allowedCidrs: ['10.20.0.0/24']
  });
  const domainSvc = await createVerifiedDomainService('tenant-a', ['app.acme.test', 'cdn-app.acme.test']);

  const probedCandidates = [];
  const mockFetcher = async (url, init = {}) => {
    if (init?.sourceIp) {
      probedCandidates.push({ url, sourceIp: init.sourceIp });
      return new Response('<html><title>Origin Candidate</title><body>candidate ok</body></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html', Server: 'nginx' }
      });
    }
    return new Response('<html><title>Edge App</title><body>edge ok</body></html>', {
      status: 200,
      headers: {
        'Content-Type': 'text/html',
        Server: 'cloudflare',
        'CF-RAY': '9999-LAX',
        'X-Origin-IP': '127.0.0.1',
        'X-Backend-IP': '10.99.0.1',
        'X-Real-Server-IP': '10.20.0.50'
      }
    });
  };

  const dnsResolver = async (host, rrtype) => {
    if (host === 'app.acme.test' && (!rrtype || rrtype === 'A' || typeof rrtype === 'object')) return ['10.20.0.10'];
    if (host === 'cdn-app.acme.test' && (!rrtype || rrtype === 'A' || typeof rrtype === 'object')) return ['10.20.0.10'];
    if (host === 'origin.acme.test' && (!rrtype || rrtype === 'A' || typeof rrtype === 'object')) return ['10.99.0.1'];
    if (rrtype === 'TXT') return [['v=spf1 ip4:10.99.0.1 ip4:127.0.0.1 ip4:10.20.0.50 ~all']];
    return [];
  };

  const appStrict = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: true,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos,
    domainVerificationService: domainSvc,
    dnsResolver,
    fetcher: mockFetcher
  });
  t.after(() => appStrict.close());

  // 5a. POST /api/real-ip as non-admin analyst with allowPrivate=true on hostname in deployedMode:
  // Pre-DNS enforceOutboundRouteGuardrails blocks before any probing -> 403 PRIVATE_TARGET_FORBIDDEN
  probedCandidates.length = 0;
  const analystRes = await httpRequestJson(appStrict.baseUrl, 'POST', '/api/real-ip', {
    headers: { Authorization: `Bearer ${analystToken}` },
    body: { target: 'https://cdn-app.acme.test/', allowPrivate: true, verifyCandidates: true }
  });
  assert.equal(analystRes.status, 403);
  assert.equal(analystRes.json.code, 'PRIVATE_TARGET_FORBIDDEN');
  assert.equal(probedCandidates.length, 0);

  // 5b. Non-admin analyst passing out-of-CIDR IP literal (127.0.0.1) with requireDomainVerification=false is also blocked (403 PRIVATE_TARGET_FORBIDDEN)
  const appNoDv = await startApp({
    authEnabled: true,
    deployedMode: true,
    requireDomainVerification: false,
    allowPrivate: false,
    authStore,
    tokenSecret: secret,
    dbRepos,
    dnsResolver,
    fetcher: mockFetcher
  });
  t.after(() => appNoDv.close());

  probedCandidates.length = 0;
  const analystOutOfCidrIp = await httpRequestJson(appNoDv.baseUrl, 'POST', '/api/real-ip', {
    headers: { Authorization: `Bearer ${analystToken}` },
    body: { target: 'http://127.0.0.1:8080/', allowPrivate: true, verifyCandidates: true }
  });
  assert.equal(analystOutOfCidrIp.status, 403);
  assert.equal(analystOutOfCidrIp.json.code, 'PRIVATE_TARGET_FORBIDDEN');
  assert.equal(probedCandidates.length, 0);

  // 5c. Admin in deployedMode (exempt from allowedCidrs by design) can probe admin-permitted private IPs
  probedCandidates.length = 0;
  const adminRes = await httpRequestJson(appStrict.baseUrl, 'POST', '/api/real-ip', {
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { target: 'https://app.acme.test/', allowPrivate: true, verifyCandidates: true }
  });
  assert.equal(adminRes.status, 200);
  const adminProbedIps = new Set(probedCandidates.map(c => c.sourceIp));
  assert.ok(adminProbedIps.has('127.0.0.1'));
  assert.ok(adminProbedIps.has('10.99.0.1'));

  // 5d. Direct library call discoverWebsiteRealIp with allowedCidrs=['10.20.0.0/24'] blocks out-of-CIDR private/loopback IPs (both candidate filtering and IP-literal targets)
  probedCandidates.length = 0;
  const directReport = await discoverWebsiteRealIp('https://app.acme.test/', {
    allowPrivate: true,
    allowedCidrs: ['10.20.0.0/24'],
    rules: [],
    dnsResolver,
    fetchFn: mockFetcher,
    verifyCandidates: true
  });
  const directProbedIps = new Set(probedCandidates.map(c => c.sourceIp));
  assert.equal(directProbedIps.has('127.0.0.1'), false);
  assert.equal(directProbedIps.has('10.99.0.1'), false);
  assert.equal(directProbedIps.has('10.20.0.50'), true);
  assert.equal(directReport.candidates.find(c => c.ip === '127.0.0.1')?.blockedByPolicy, true);
  assert.equal(directReport.candidates.find(c => c.ip === '10.99.0.1')?.blockedByPolicy, true);
  assert.equal(directReport.candidates.find(c => c.ip === '10.20.0.50')?.blockedByPolicy, false);
  assert.notEqual(directReport.realIp, '127.0.0.1');
  assert.notEqual(directReport.realIp, '10.99.0.1');

  await assert.rejects(
    () => discoverWebsiteRealIp('http://127.0.0.1:8080/', {
      allowPrivate: true,
      allowedCidrs: ['10.20.0.0/24']
    }),
    err => err?.code === 'PRIVATE_TARGET_FORBIDDEN'
  );
});
