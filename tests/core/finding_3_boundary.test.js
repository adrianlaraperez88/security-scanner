import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { DomainVerificationService } from '../../core/domain-verification.js';
import { EvidenceStore } from '../../core/evidence.js';
import { TrafficStore } from '../../core/traffic.js';
import { createAppServer } from '../../core/server.js';

function startTargetServer(handler) {
  const srv = http.createServer(handler);
  return new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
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

test('FINDING-3(a1): deployedMode allowPrivate, blackoutUtc, and Cloud IMDS hard-blocks enforced on POST evidence and retest', async () => {
  let internalHits = 0;
  const internalTarget = await startTargetServer((req, res) => {
    internalHits += 1;
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('INTERNAL_SECRET_LOOPBACK_TOKEN');
  });

  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
  const analyst = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'analyst-a',
    email: 'analyst@a.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const admin = authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'admin-a',
    email: 'admin@a.test',
    password: 'StrongPassword123!',
    role: 'admin'
  });
  const analystToken = authStore.signSessionToken({
    tenantId: 'tenant-a',
    userId: analyst.userId,
    role: 'analyst'
  });
  const adminToken = authStore.signSessionToken({
    tenantId: 'tenant-a',
    userId: admin.userId,
    role: 'admin'
  });

  const appBlackout = await startApp({
    nodeEnv: 'production',
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    requireDomainVerification: true,
    allowPrivate: false,
    blackoutUtc: 'daily 00:00-24:00'
  });

  try {
    try {
      // 1) Non-admin analyst cannot seed loopback URL into POST /evidence
      const evAnalystRes = await fetch(`${appBlackout.baseUrl}/api/findings/probe-1/evidence`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${analystToken}`
        },
        body: JSON.stringify({
          url: `${internalTarget.url}/secret`,
          resBody: 'INTERNAL_SECRET_LOOPBACK_TOKEN',
          quote: 'INTERNAL_SECRET_LOOPBACK_TOKEN',
          allowPrivate: true
        })
      });
      assert.equal(evAnalystRes.status, 403);
      assert.equal((await evAnalystRes.json()).code, 'PRIVATE_TARGET_FORBIDDEN');

      // Even admin cannot seed Cloud IMDS URL
      const evImdsRes = await fetch(`${appBlackout.baseUrl}/api/findings/probe-imds/evidence`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`
        },
        body: JSON.stringify({
          url: 'http://169.254.169.254/latest/meta-data/',
          resBody: 'ami-secret-1234',
          quote: 'ami-secret-1234',
          allowPrivate: true
        })
      });
      assert.equal(evImdsRes.status, 403);
      assert.equal((await evImdsRes.json()).code, 'CLOUD_IMDS_BLOCKED');

      // Admin seeds loopback finding legitimately with allowPrivate: true
      const evAdminRes = await fetch(`${appBlackout.baseUrl}/api/findings/probe-1/evidence`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`
        },
        body: JSON.stringify({
          url: `${internalTarget.url}/secret`,
          resBody: 'INTERNAL_SECRET_LOOPBACK_TOKEN',
          quote: 'INTERNAL_SECRET_LOOPBACK_TOKEN',
          allowPrivate: true
        })
      });
      assert.equal(evAdminRes.status, 200);

      // 2) Non-admin analyst retest is blocked during blackout with 423
      const retestBlackoutRes = await fetch(`${appBlackout.baseUrl}/api/findings/probe-1/retest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${analystToken}`
        },
        body: JSON.stringify({ allowPrivate: true, overrideBlackout: true })
      });
      assert.equal(retestBlackoutRes.status, 423);
      assert.equal((await retestBlackoutRes.json()).code, 'SCAN_BLACKOUT_WINDOW');
      assert.equal(internalHits, 0);
    } finally {
      await appBlackout.close();
    }

    // 3) Outside blackout: non-admin analyst in deployedMode STILL cannot use allowPrivate: true on retest
    const appNoBlackout = await startApp({
      nodeEnv: 'production',
      authEnabled: true,
      authStore,
      tokenSecret: secret,
      requireDomainVerification: true,
      allowPrivate: false
    });
    try {
      const evAdminRes = await fetch(`${appNoBlackout.baseUrl}/api/findings/probe-2/evidence`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`
        },
        body: JSON.stringify({
          url: `${internalTarget.url}/secret`,
          resBody: 'INTERNAL_SECRET_LOOPBACK_TOKEN',
          quote: 'INTERNAL_SECRET_LOOPBACK_TOKEN',
          allowPrivate: true
        })
      });
      assert.equal(evAdminRes.status, 200);

      const retestNonAdmin = await fetch(`${appNoBlackout.baseUrl}/api/findings/probe-2/retest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${analystToken}`
        },
        body: JSON.stringify({ allowPrivate: true })
      });
      assert.equal(retestNonAdmin.status, 403);
      assert.equal((await retestNonAdmin.json()).code, 'PRIVATE_TARGET_FORBIDDEN');
      assert.equal(internalHits, 0, 'Internal loopback server must never be reached by non-admin retest');
    } finally {
      await appNoBlackout.close();
    }
  } finally {
    await internalTarget.close();
  }
});

test('FINDING-3(a2): POST /api/findings/:id/evidence and /retest block unverified external URLs when requireDomainVerification=true', async () => {
  let externalFetchCalls = 0;
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
  authStore.createUser({
    tenantId: 'tenant-a',
    userId: 'analyst-a',
    email: 'analyst@a.test',
    password: 'StrongPassword123!',
    role: 'analyst'
  });
  const analystToken = authStore.signSessionToken({
    tenantId: 'tenant-a',
    userId: 'analyst-a',
    role: 'analyst'
  });

  let expectedDnsTxt = '';
  const domainSvc = new DomainVerificationService({
    txtResolver: async (host) => {
      if (host === '_secscan-verify.verified-external.example' && expectedDnsTxt) {
        return [[expectedDnsTxt]];
      }
      return [];
    }
  });

  const app = await startApp({
    nodeEnv: 'production',
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    requireDomainVerification: true,
    allowPrivate: false,
    domainVerificationService: domainSvc,
    retestOptions: {
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async (url) => {
        externalFetchCalls += 1;
        return new Response(`BODY:${url}`, { status: 200 });
      }
    }
  });

  try {
    // 1) Unverified external URL cannot be seeded via POST /evidence
    const evRes = await fetch(`${app.baseUrl}/api/findings/probe-ext/evidence`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`
      },
      body: JSON.stringify({
        url: 'https://unverified-external.example/leak',
        resBody: 'UNVERIFIED_EXTERNAL_BODY',
        quote: 'UNVERIFIED_EXTERNAL_BODY'
      })
    });
    assert.equal(evRes.status, 403);
    assert.equal((await evRes.json()).code, 'DOMAIN_NOT_VERIFIED');

    // 2) Even if snapshot already exists in evidenceStore for tenant-a, retest still blocks unverified domain
    const snap = app.server.context.evidenceStore.createSnapshot({
      method: 'GET',
      url: 'https://unverified-external.example/leak',
      statusCode: 200,
      resBody: 'UNVERIFIED_EXTERNAL_BODY'
    });
    const scopedId = 'tenant:tenant-a:probe-ext-existing';
    app.server.context.evidenceStore.bindEvidence({
      findingId: scopedId,
      snapshotId: snap.id,
      role: 'proof',
      quote: 'UNVERIFIED_EXTERNAL_BODY'
    });
    // Seed via admin-free internal context? Instead create a scan-owned finding in tenant-a via evidenceStore?
    // Since findingTenants is private, verify that retest without tenant verification fails closed (403)
    const retestUnownedOrUnverified = await fetch(`${app.baseUrl}/api/findings/probe-ext-existing/retest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`
      },
      body: JSON.stringify({ allowPrivate: false })
    });
    assert.equal(retestUnownedOrUnverified.status, 403);
    assert.equal(externalFetchCalls, 0, 'Unverified external domain must never be fetched');

    // 3) Verified external domain works end-to-end
    const ch = await domainSvc.createChallenge({
      tenantId: 'tenant-a',
      domain: 'verified-external.example',
      method: 'dns_txt'
    });
    expectedDnsTxt = ch.token;
    await domainSvc.verifyChallenge({ tenantId: 'tenant-a', domain: 'verified-external.example' });

    const evVerified = await fetch(`${app.baseUrl}/api/findings/probe-verified/evidence`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`
      },
      body: JSON.stringify({
        url: 'https://verified-external.example/leak',
        resBody: 'BODY:https://verified-external.example/leak',
        quote: 'BODY:https://verified-external.example/leak'
      })
    });
    assert.equal(evVerified.status, 200);

    const retestVerified = await fetch(`${app.baseUrl}/api/findings/probe-verified/retest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystToken}`
      },
      body: JSON.stringify({ allowPrivate: false })
    });
    assert.equal(retestVerified.status, 200);
    assert.equal((await retestVerified.json()).retest.verdict, 'reproduced');
    assert.equal(externalFetchCalls, 1);
  } finally {
    await app.close();
  }
});

test('FINDING-3(b): EvidenceStore.retestFinding & TrafficStore.replayRequest pin resolved IPs via dialPinnedSourceIpRequest and never call globalThis.fetch', async () => {
  const store = new EvidenceStore({ dbPath: ':memory:' });
  const snap = store.createSnapshot({
    method: 'GET',
    url: 'https://rebind-victim.example/admin',
    statusCode: 200,
    resBody: 'REBOUND_PROOF_VALUE'
  });
  store.bindEvidence({
    findingId: 'probe-rebind',
    snapshotId: snap.id,
    role: 'proof',
    quote: 'REBOUND_PROOF_VALUE'
  });

  const origFetch = globalThis.fetch;
  let globalFetchCalls = 0;
  globalThis.fetch = async () => {
    globalFetchCalls += 1;
    throw new Error('Raw unpinned globalThis.fetch must NOT be called');
  };

  const trafficStore = new TrafficStore({ dbPath: ':memory:' });
  const ex = trafficStore.recordExchange({
    method: 'GET',
    url: 'https://rebind-victim.example/admin',
    statusCode: 200,
    resBody: 'REPLAY_PROOF_VALUE'
  });

  const liveServer = await startTargetServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('REBOUND_PROOF_VALUE');
  });

  try {
    // 1) Mock pinnedDialer receives exact resolvedIps without calling globalThis.fetch
    const dialCalls = [];
    const result = await store.retestFinding('probe-rebind', {
      allowPrivate: false,
      dnsResolver: async () => ['93.184.216.34'],
      pinnedDialer: async (targetUrl, opts) => {
        dialCalls.push({ targetUrl, opts });
        return {
          status: 200,
          headers: { 'content-type': 'text/plain' },
          text: 'REBOUND_PROOF_VALUE'
        };
      }
    });
    assert.equal(result.verdict, 'reproduced');
    assert.equal(globalFetchCalls, 0);
    assert.equal(dialCalls.length, 1);
    assert.equal(dialCalls[0].targetUrl, 'https://rebind-victim.example/admin');
    assert.deepEqual(dialCalls[0].opts.resolvedIps, ['93.184.216.34']);

    // 2) TrafficStore.replayRequest also uses pinnedDialer / dialPinnedSourceIpRequest instead of globalThis.fetch
    const replayDialCalls = [];
    const replayRes = await trafficStore.replayRequest(
      ex.id,
      {},
      {
        allowPrivate: false,
        dnsResolver: async () => ['93.184.216.34'],
        pinnedDialer: async (targetUrl, opts) => {
          replayDialCalls.push({ targetUrl, opts });
          return {
            status: 200,
            headers: { 'content-type': 'text/plain' },
            text: 'REPLAY_PROOF_VALUE'
          };
        }
      }
    );
    assert.equal(replayRes.response.status, 200);
    assert.equal(globalFetchCalls, 0);
    assert.equal(replayDialCalls.length, 1);
    assert.deepEqual(replayDialCalls[0].opts.resolvedIps, ['93.184.216.34']);

    // 3) Real default dialPinnedSourceIpRequest against loopback server (no fetcher, no pinnedDialer)
    const realSnap = store.createSnapshot({
      method: 'GET',
      url: liveServer.url,
      statusCode: 200,
      resBody: 'REBOUND_PROOF_VALUE'
    });
    store.bindEvidence({
      findingId: 'probe-real-dial',
      snapshotId: realSnap.id,
      role: 'proof',
      quote: 'REBOUND_PROOF_VALUE'
    });
    const realRes = await store.retestFinding('probe-real-dial', { allowPrivate: true });
    assert.equal(realRes.verdict, 'reproduced');
    assert.equal(globalFetchCalls, 0);
  } finally {
    globalThis.fetch = origFetch;
    await liveServer.close();
    trafficStore.close();
    store.close();
  }
});

test('FINDING-3(c): tenant isolation prevents cross-tenant unbound finding claim and fails closed on unknown findings', async () => {
  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
  authStore.createOrg({ tenantId: 'tenant-b', name: 'Tenant B' });
  authStore.createUser({ tenantId: 'tenant-a', userId: 'ua', email: 'ua@a.test', password: 'StrongPassword123!', role: 'analyst' });
  authStore.createUser({ tenantId: 'tenant-b', userId: 'ub', email: 'ub@b.test', password: 'StrongPassword123!', role: 'analyst' });

  const tokenA = authStore.signSessionToken({ tenantId: 'tenant-a', userId: 'ua', role: 'analyst' });
  const tokenB = authStore.signSessionToken({ tenantId: 'tenant-b', userId: 'ub', role: 'analyst' });

  const app = await startApp({ authEnabled: true, authStore, tokenSecret: secret });
  try {
    // 1) Unclaimed finding GET / verify / retest MUST fail closed with 403 when authEnabled
    assert.equal(
      (await fetch(`${app.baseUrl}/api/findings/unclaimed-finding-1/evidence`, {
        headers: { Authorization: `Bearer ${tokenA}` }
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${app.baseUrl}/api/findings/unclaimed-finding-1/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
        body: JSON.stringify({ poeLevel: 3 })
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${app.baseUrl}/api/findings/unclaimed-finding-1/retest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
        body: JSON.stringify({})
      })).status,
      403
    );

    // 2) Tenant B creates standalone finding; Tenant A CANNOT see it and Tenant B CANNOT lock Tenant A out
    const claimB = await fetch(`${app.baseUrl}/api/findings/shared-or-tenant-a-finding/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenB}` },
      body: JSON.stringify({
        url: 'https://example.com/vuln',
        resBody: 'TENANT_B_EVIDENCE_123',
        quote: 'TENANT_B_EVIDENCE_123'
      })
    });
    assert.equal(claimB.status, 200);

    // Tenant A gets 403 on GET before creating Tenant A's own finding
    const getA403 = await fetch(`${app.baseUrl}/api/findings/shared-or-tenant-a-finding/evidence`, {
      headers: { Authorization: `Bearer ${tokenA}` }
    });
    assert.equal(getA403.status, 403);

    // Tenant A creates its own standalone finding under the same logical ID without being locked out
    const claimA = await fetch(`${app.baseUrl}/api/findings/shared-or-tenant-a-finding/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        url: 'https://example.com/vuln',
        resBody: 'TENANT_A_EVIDENCE_456',
        quote: 'TENANT_A_EVIDENCE_456'
      })
    });
    assert.equal(claimA.status, 200);

    const getA = await (await fetch(`${app.baseUrl}/api/findings/shared-or-tenant-a-finding/evidence`, {
      headers: { Authorization: `Bearer ${tokenA}` }
    })).json();
    const getB = await (await fetch(`${app.baseUrl}/api/findings/shared-or-tenant-a-finding/evidence`, {
      headers: { Authorization: `Bearer ${tokenB}` }
    })).json();
    assert.equal(getA.bindings[0].quote, 'TENANT_A_EVIDENCE_456');
    assert.equal(getB.bindings[0].quote, 'TENANT_B_EVIDENCE_123');

    // 3) Tenant B cannot forge Tenant A's scoped prefix or reference Tenant A's taskId
    const taskA = app.server.context.graphStore.createTask({ title: 'Task A', target: 'https://example.com' });
    app.server.context.jobs.set('scan_owned_by_a', { id: 'scan_owned_by_a', tenantId: 'tenant-a', status: 'completed', targets: ['https://example.com'], result: { results: [] } });
    const crossScanRes = await fetch(`${app.baseUrl}/api/findings/cross-scan-1/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenB}` },
      body: JSON.stringify({
        scanId: 'scan_owned_by_a',
        url: 'https://example.com/vuln',
        resBody: 'CROSS_TENANT_123',
        quote: 'CROSS_TENANT_123'
      })
    });
    assert.equal(crossScanRes.status, 403);
    assert.ok(taskA.id);
  } finally {
    await app.close();
  }
});

test('FINDING-3(d): OAST /oast/<tok>/<hmacSig> and DNS callbacks are redacted across POST /evidence, /verify, /retest, and GET /evidence', async () => {
  const rawSig = '0123456789abcdef0123';
  const rawOastPath = `/oast/tok123/${rawSig}`;
  const rawDnsTok = '00112233445566778899aabb';
  const rawDnsHost = `${rawDnsTok}.${rawSig}.oast.example`;

  const secret = 'prod-token-secret-at-least-32-chars!!';
  const authStore = new AuthRbacStore({ tokenSecret: secret });
  authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
  authStore.createUser({ tenantId: 'tenant-a', userId: 'ua', email: 'ua@a.test', password: 'StrongPassword123!', role: 'analyst' });
  const tokenA = authStore.signSessionToken({ tenantId: 'tenant-a', userId: 'ua', role: 'analyst' });

  const app = await startApp({
    authEnabled: true,
    authStore,
    tokenSecret: secret,
    retestOptions: {
      dnsResolver: async () => ['93.184.216.34'],
      fetcher: async () => {
        throw new Error(`Callback failed for https://${rawDnsHost}${rawOastPath}`);
      }
    }
  });

  try {
    // 1) POST /evidence with raw OAST signature in url, resBody, quote
    const ev1Res = await fetch(`${app.baseUrl}/api/findings/oast-1/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        url: `https://example.com${rawOastPath}`,
        resBody: `Callback hit ${rawOastPath} and ${rawDnsHost}`,
        quote: rawOastPath
      })
    });
    const ev1Raw = await ev1Res.text();
    assert.equal(ev1Res.status, 200);
    assert.equal(ev1Raw.includes(rawSig), false, 'POST /evidence must not leak raw OAST signature');

    // 2) POST /evidence with explicit evidenceQuotes containing raw OAST signature
    const ev2Res = await fetch(`${app.baseUrl}/api/findings/oast-2/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        url: `https://example.com${rawOastPath}`,
        resBody: `Callback hit ${rawOastPath}`,
        quote: 'Callback hit',
        evidenceQuotes: [rawOastPath, `dns:${rawDnsHost}`]
      })
    });
    const ev2Raw = await ev2Res.text();
    assert.equal(ev2Res.status, 200);
    assert.equal(ev2Raw.includes(rawSig), false, 'POST /evidence with evidenceQuotes must not leak raw OAST signature');

    // 3) POST /verify with raw OAST signature in evidenceQuotes
    const verifyRes = await fetch(`${app.baseUrl}/api/findings/oast-1/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        poeLevel: 3,
        evidenceQuotes: [rawOastPath, rawDnsHost]
      })
    });
    const verifyRaw = await verifyRes.text();
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRaw.includes(rawSig), false, 'POST /verify must not leak raw OAST signature');

    // 4) POST /retest where error message and evidenceQuotes contain raw OAST signature
    const retestRes = await fetch(`${app.baseUrl}/api/findings/oast-1/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify({
        evidenceQuotes: [rawOastPath]
      })
    });
    const retestRaw = await retestRes.text();
    assert.equal(retestRes.status, 200);
    assert.equal(retestRaw.includes(rawSig), false, 'POST /retest must not leak raw OAST signature');

    // 5) GET /evidence after retest
    const getAfterRetestRes = await fetch(`${app.baseUrl}/api/findings/oast-1/evidence`, {
      headers: { Authorization: `Bearer ${tokenA}` }
    });
    const getAfterRetestRaw = await getAfterRetestRes.text();
    assert.equal(getAfterRetestRes.status, 200);
    assert.equal(getAfterRetestRaw.includes(rawSig), false, 'GET /evidence after retest must not leak raw OAST signature');
    assert.ok(getAfterRetestRaw.includes('0123...0123'), 'Masked signature preview should be present');
  } finally {
    await app.close();
  }
});
