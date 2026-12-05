import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  validateProductionStartup,
  isHostAndOriginAllowed,
  enforceScanDeploymentGuardrails,
  DeploymentGuardError
} from '../../core/deployment-guard.js';
import {
  DomainVerificationService,
  DomainVerificationError
} from '../../core/domain-verification.js';
import { AuthRbacStore } from '../../core/auth-rbac.js';
import { createAppServer } from '../../core/server.js';

function startLiveServer(options = {}) {
  const server = createAppServer({ inMemory: true, ...options });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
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

function parseSetCookies(res) {
  const rawList = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : [];
  const map = new Map();
  for (const raw of rawList) {
    const firstPart = raw.split(';')[0] || '';
    const eq = firstPart.indexOf('=');
    if (eq > 0) {
      map.set(firstPart.slice(0, eq).trim(), {
        value: firstPart.slice(eq + 1).trim(),
        raw
      });
    }
  }
  return map;
}

test('deployment-guard: validateProductionStartup enforces auth, >=32 char secrets, DATABASE_URL, and loopback-only unsafe override', () => {
  const strongSecret = 'A'.repeat(32);
  const strongVaultKey = 'B'.repeat(32);

  // Refuses NODE_ENV=production without SECSCAN_AUTH_ENABLED=1
  assert.throws(
    () =>
      validateProductionStartup({
        env: {
          NODE_ENV: 'production',
          HOST: '127.0.0.1',
          SECSCAN_TOKEN_SECRET: strongSecret,
          SECSCAN_VAULT_KEY: strongVaultKey,
          DATABASE_URL: 'postgres://u:p@localhost:5432/db'
        }
      }),
    (err) => err instanceof DeploymentGuardError && err.code === 'PRODUCTION_STARTUP_BLOCKED' && err.message.includes('SECSCAN_AUTH_ENABLED=1')
  );

  // Refuses short <32 char token/vault secrets
  assert.throws(
    () =>
      validateProductionStartup({
        env: {
          NODE_ENV: 'production',
          HOST: '127.0.0.1',
          SECSCAN_AUTH_ENABLED: '1',
          SECSCAN_TOKEN_SECRET: 'short-secret',
          SECSCAN_VAULT_KEY: 'too-short',
          DATABASE_URL: 'postgres://u:p@localhost:5432/db'
        }
      }),
    (err) =>
      err instanceof DeploymentGuardError &&
      err.message.includes('SECSCAN_TOKEN_SECRET') &&
      err.message.includes('SECSCAN_VAULT_KEY')
  );

  // Refuses missing DATABASE_URL in production
  assert.throws(
    () =>
      validateProductionStartup({
        env: {
          NODE_ENV: 'production',
          HOST: '127.0.0.1',
          SECSCAN_AUTH_ENABLED: '1',
          SECSCAN_TOKEN_SECRET: strongSecret,
          SECSCAN_VAULT_KEY: strongVaultKey
        }
      }),
    (err) => err instanceof DeploymentGuardError && err.message.includes('DATABASE_URL')
  );

  // Valid production startup succeeds
  const validProd = validateProductionStartup({
    env: {
      NODE_ENV: 'production',
      HOST: '0.0.0.0',
      SECSCAN_AUTH_ENABLED: '1',
      SECSCAN_TOKEN_SECRET: strongSecret,
      SECSCAN_VAULT_KEY: strongVaultKey,
      DATABASE_URL: 'postgres://u:p@db.internal:5432/secscan'
    }
  });
  assert.equal(validProd.ok, true);
  assert.equal(validProd.deployedMode, true);

  // SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH=1 allowed ONLY on loopback
  const unsafeLoopback = validateProductionStartup({
    env: {
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH: '1'
    }
  });
  assert.equal(unsafeLoopback.ok, true);
  assert.equal(unsafeLoopback.allowUnsafeLocalNoAuth, true);

  // Refused on 0.0.0.0 even when SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH=1
  assert.throws(
    () =>
      validateProductionStartup({
        env: {
          NODE_ENV: 'production',
          HOST: '0.0.0.0',
          SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH: '1'
        }
      }),
    (err) => err instanceof DeploymentGuardError && err.code === 'PRODUCTION_STARTUP_BLOCKED'
  );
});

test('deployment-guard: isHostAndOriginAllowed enforces configurable hosts/origins and rejects wildcards & mismatches', () => {
  const cfg = {
    allowedHosts: 'scanner.acme.internal:8443, api.acme.internal',
    allowedOrigins: 'https://scanner.acme.internal:8443, https://ui.acme.internal'
  };

  assert.equal(
    isHostAndOriginAllowed({ headers: { host: 'scanner.acme.internal:8443', origin: 'https://scanner.acme.internal:8443' } }, cfg),
    true
  );
  assert.equal(
    isHostAndOriginAllowed({ headers: { host: 'api.acme.internal', origin: 'https://ui.acme.internal' } }, cfg),
    true
  );
  // Loopback always allowed when origin matches host
  assert.equal(
    isHostAndOriginAllowed({ headers: { host: '127.0.0.1:4321', origin: 'http://127.0.0.1:4321' } }, cfg),
    true
  );
  // Mismatched origin rejected
  assert.equal(
    isHostAndOriginAllowed({ headers: { host: 'scanner.acme.internal:8443', origin: 'https://evil.example.com' } }, cfg),
    false
  );
  // Disallowed host rejected
  assert.equal(
    isHostAndOriginAllowed({ headers: { host: 'evil.example.com' } }, cfg),
    false
  );
  // Wildcards in host/origin headers or config rejected
  assert.equal(
    isHostAndOriginAllowed({ headers: { host: '*.acme.internal' } }, { allowedHosts: '*.acme.internal' }),
    false
  );
  assert.equal(
    isHostAndOriginAllowed(
      { headers: { host: 'api.acme.internal', origin: 'https://*.acme.internal' } },
      { allowedHosts: 'api.acme.internal', allowedOrigins: 'https://*.acme.internal' }
    ),
    false
  );
});

test('domain-verification: DNS TXT, HTTP .well-known, redirect rejection, apex parent matching, and expiry', async () => {
  let nowMs = 1_700_000_000_000;
  const txtRecords = new Map();
  const httpResponses = new Map();

  const service = new DomainVerificationService({
    now: () => nowMs,
    ttlMs: 60_000,
    txtResolver: async (host) => txtRecords.get(host) || [],
    fetcher: async (url) => httpResponses.get(url) || { status: 404, text: async () => '' }
  });

  // 1. DNS TXT challenge & verification
  const dnsChallenge = await service.createChallenge({
    tenantId: 'tenant-1',
    domain: 'Example.COM',
    method: 'dns_txt'
  });
  assert.equal(dnsChallenge.domain, 'example.com');
  assert.equal(dnsChallenge.dnsRecordName, '_secscan-verify.example.com');

  // Wrong token fails
  txtRecords.set('_secscan-verify.example.com', [['secscan-verify=wrong']]);
  await assert.rejects(
    () => service.verifyChallenge({ tenantId: 'tenant-1', domain: 'example.com' }),
    (err) => err instanceof DomainVerificationError && err.code === 'VERIFICATION_FAILED'
  );

  // Correct token verifies
  txtRecords.set('_secscan-verify.example.com', [[dnsChallenge.token]]);
  const verifiedDns = await service.verifyChallenge({ tenantId: 'tenant-1', domain: 'example.com' });
  assert.equal(verifiedDns.verified, true);
  assert.equal(verifiedDns.status, 'verified');

  // Apex parent domain matching: api.sub.example.com matches verified example.com for same tenant only
  assert.equal(await service.isDomainVerified('tenant-1', 'https://api.sub.example.com/v1'), true);
  assert.equal(await service.isDomainVerified('tenant-2', 'https://api.sub.example.com/v1'), false);

  // Expiry invalidates verification
  nowMs += 60_001;
  assert.equal(await service.isDomainVerified('tenant-1', 'example.com'), false);

  // 2. HTTP .well-known challenge & verification + 3xx redirect rejection
  const httpChallenge = await service.createChallenge({
    tenantId: 'tenant-1',
    domain: 'app.verified-site.example',
    method: 'http_well_known'
  });

  // 3xx redirect rejected
  httpResponses.set(httpChallenge.wellKnownUrl, {
    status: 302,
    text: async () => httpChallenge.token
  });
  await assert.rejects(
    () => service.verifyChallenge({ tenantId: 'tenant-1', domain: 'app.verified-site.example' }),
    (err) => err instanceof DomainVerificationError && /redirect/i.test(err.message)
  );

  // 200 OK with matching token succeeds
  httpResponses.set(httpChallenge.wellKnownUrl, {
    status: 200,
    text: async () => `# comment\n${httpChallenge.token}\n`
  });
  const verifiedHttp = await service.verifyChallenge({ tenantId: 'tenant-1', domain: 'app.verified-site.example' });
  assert.equal(verifiedHttp.verified, true);
  assert.equal(await service.isDomainVerified('tenant-1', 'app.verified-site.example'), true);
});

test('deployment-guard: enforceScanDeploymentGuardrails enforces verification, unconditional Cloud IMDS block, and quotas', async () => {
  const domainSvc = new DomainVerificationService({
    txtResolver: async () => [['secscan-verify=tok']]
  });

  // Unverified external domain -> 403 DOMAIN_NOT_VERIFIED
  await assert.rejects(
    () =>
      enforceScanDeploymentGuardrails({
        tenantId: 'acme',
        targets: ['https://unverified.example.com'],
        deployedMode: true,
        authEnabled: true,
        domainVerificationService: domainSvc
      }),
    (err) => err instanceof DeploymentGuardError && err.statusCode === 403 && err.code === 'DOMAIN_NOT_VERIFIED'
  );

  // Cloud IMDS unconditionally blocked EVEN when allowPrivate: true and caller is admin
  const imdsTargets = [
    'http://169.254.169.254/latest/meta-data/',
    'http://169.254.170.2/v2/credentials',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://metadata.azure.internal/metadata/instance',
    'http://[fd00:ec2::254]/latest/meta-data/'
  ];
  for (const imdsUrl of imdsTargets) {
    await assert.rejects(
      () =>
        enforceScanDeploymentGuardrails({
          tenantId: 'acme',
          principal: { role: 'admin' },
          targets: [imdsUrl],
          allowPrivate: true,
          deployedMode: true,
          authEnabled: true,
          requireDomainVerification: false
        }),
      (err) => err instanceof DeploymentGuardError && err.statusCode === 403 && err.code === 'CLOUD_IMDS_BLOCKED'
    );
  }

  // Concurrent scan cap -> 429 CONCURRENT_SCAN_LIMIT
  await assert.rejects(
    () =>
      enforceScanDeploymentGuardrails({
        tenantId: 'acme',
        targets: [],
        maxConcurrentScans: 2,
        activeScansCount: 2,
        requireDomainVerification: false
      }),
    (err) => err instanceof DeploymentGuardError && err.statusCode === 429 && err.code === 'CONCURRENT_SCAN_LIMIT'
  );

  // Daily quota -> 429 DAILY_SCAN_QUOTA_EXCEEDED
  await assert.rejects(
    () =>
      enforceScanDeploymentGuardrails({
        tenantId: 'acme',
        targets: [],
        maxConcurrentScans: 5,
        activeScansCount: 0,
        dailyScanQuota: 10,
        dailyScansCount: 10,
        requireDomainVerification: false
      }),
    (err) => err instanceof DeploymentGuardError && err.statusCode === 429 && err.code === 'DAILY_SCAN_QUOTA_EXCEEDED'
  );
});

test('server e2e: auth, cookies+CSRF, refresh reuse detection, JTI revocation, lockout, RBAC, verify, blackout, repo audit', async (t) => {
  const tokenSecret = 'test-secret-key-at-least-32-chars-long!!';
  const authStore = new AuthRbacStore({ tokenSecret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'admin_1',
    email: 'admin@acme.test',
    password: 'AdminPassword!123',
    role: 'admin'
  });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'analyst_1',
    email: 'analyst@acme.test',
    password: 'AnalystPassword!123',
    role: 'analyst'
  });

  const tmpRepoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-repo-e2e-'));
  fs.writeFileSync(path.join(tmpRepoDir, 'Dockerfile'), 'FROM node:latest\n', 'utf8');
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-outside-e2e-'));

  let expectedDnsToken = '';
  const domainVerificationService = new DomainVerificationService({
    txtResolver: async (host) => {
      if (host === '_secscan-verify.verified.example.com' && expectedDnsToken) {
        return [[expectedDnsToken]];
      }
      return [];
    }
  });
  const live = await startLiveServer({
    authEnabled: true,
    authStore,
    tokenSecret,
    blackoutUtc: 'daily 00:00-24:00',
    repoAuditRoot: tmpRepoDir,
    domainVerificationService
  });
  t.after(async () => {
    await live.close();
    fs.rmSync(tmpRepoDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  });

  // 1. Public endpoints /healthz and /api/auth/status
    const healthRes = await fetch(`${live.baseUrl}/healthz`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');
    assert.equal(healthJson.authEnabled, true);

    const statusRes = await fetch(`${live.baseUrl}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.authEnabled, true);

    // 2. /api/auth/demo-login returns 404 when authEnabled
    const demoRes = await fetch(`${live.baseUrl}/api/auth/demo-login`);
    assert.equal(demoRes.status, 404);

    // 3. POST /api/auth/login sets secscan_session (HttpOnly; SameSite=Strict) + secscan_csrf cookies & returns tokens
    const loginRes = await fetch(`${live.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tenantId: 'acme',
        email: 'admin@acme.test',
        password: 'AdminPassword!123'
      })
    });
    assert.equal(loginRes.status, 200);
    const loginJson = await loginRes.json();
    assert.ok(loginJson.accessToken);
    assert.ok(loginJson.refreshToken);
    assert.ok(loginJson.csrfToken);

    const cookies = parseSetCookies(loginRes);
    const sessCookie = cookies.get('secscan_session');
    const csrfCookie = cookies.get('secscan_csrf');
    assert.ok(sessCookie, 'Expected secscan_session cookie');
    assert.match(sessCookie.raw, /HttpOnly/i);
    assert.match(sessCookie.raw, /SameSite=Strict/i);
    assert.ok(csrfCookie, 'Expected secscan_csrf cookie');
    assert.match(csrfCookie.raw, /SameSite=Strict/i);

    const cookieHeader = `secscan_session=${sessCookie.value}; secscan_csrf=${csrfCookie.value}`;

    // 4. Cookie auth requires matching X-CSRF-Token on POST (missing/mismatched -> 403)
    const missingCsrfRes = await fetch(`${live.baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieHeader
      },
      body: JSON.stringify({ email: 'new@acme.test', password: 'Password!12345', role: 'viewer' })
    });
    assert.equal(missingCsrfRes.status, 403);

    const badCsrfRes = await fetch(`${live.baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieHeader,
        'X-CSRF-Token': 'wrong-csrf-token'
      },
      body: JSON.stringify({ email: 'new@acme.test', password: 'Password!12345', role: 'viewer' })
    });
    assert.equal(badCsrfRes.status, 403);

    // 5. Admin POST/GET/PATCH /api/auth/users with valid cookie + CSRF
    const createUserRes = await fetch(`${live.baseUrl}/api/auth/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieHeader,
        'X-CSRF-Token': csrfCookie.value
      },
      body: JSON.stringify({
        userId: 'viewer_1',
        email: 'viewer@acme.test',
        password: 'ViewerPassword!123',
        role: 'viewer'
      })
    });
    assert.equal(createUserRes.status, 201);

    const listUsersRes = await fetch(`${live.baseUrl}/api/auth/users`, {
      headers: { Authorization: `Bearer ${loginJson.accessToken}` }
    });
    assert.equal(listUsersRes.status, 200);
    const listUsersJson = await listUsersRes.json();
    assert.ok(listUsersJson.users.some(u => u.userId === 'viewer_1'));

    const patchUserRes = await fetch(`${live.baseUrl}/api/auth/users/viewer_1`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginJson.accessToken}`
      },
      body: JSON.stringify({ role: 'runner' })
    });
    assert.equal(patchUserRes.status, 200);
    const patchUserJson = await patchUserRes.json();
    assert.equal(patchUserJson.user.role, 'runner');

    // 6. Admin POST/GET/DELETE /api/auth/api-keys
    const createKeyRes = await fetch(`${live.baseUrl}/api/auth/api-keys`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginJson.accessToken}`
      },
      body: JSON.stringify({ name: 'ci-runner', role: 'runner' })
    });
    assert.equal(createKeyRes.status, 201);
    const createKeyJson = await createKeyRes.json();
    const keyId = createKeyJson.apiKey.keyId;

    const listKeysRes = await fetch(`${live.baseUrl}/api/auth/api-keys`, {
      headers: { Authorization: `Bearer ${loginJson.accessToken}` }
    });
    assert.equal(listKeysRes.status, 200);
    assert.ok((await listKeysRes.json()).apiKeys.some(k => k.keyId === keyId));

    const delKeyRes = await fetch(`${live.baseUrl}/api/auth/api-keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${loginJson.accessToken}` }
    });
    assert.equal(delKeyRes.status, 200);

    // 7. POST /api/auth/refresh rotates refresh token and revokes family on reuse
    const refresh1Res = await fetch(`${live.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: loginJson.refreshToken })
    });
    assert.equal(refresh1Res.status, 200);
    const refresh1Json = await refresh1Res.json();
    assert.ok(refresh1Json.refreshToken);
    assert.notEqual(refresh1Json.refreshToken, loginJson.refreshToken);

    // Reuse old refresh token -> rejected & family revoked
    const reuseRes = await fetch(`${live.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: loginJson.refreshToken })
    });
    assert.equal(reuseRes.status, 401);

    // Rotated refresh token from compromised family is also rejected now
    const afterRevokeRes = await fetch(`${live.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: refresh1Json.refreshToken })
    });
    assert.equal(afterRevokeRes.status, 401);

    // 8. POST /api/auth/logout revokes jti immediately (subsequent call returns 401)
    const adminBearer = refresh1Json.accessToken;
    const meBeforeLogout = await fetch(`${live.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${adminBearer}` }
    });
    assert.equal(meBeforeLogout.status, 200);

    const logoutRes = await fetch(`${live.baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminBearer}`
      },
      body: JSON.stringify({})
    });
    assert.equal(logoutRes.status, 200);

    const meAfterLogout = await fetch(`${live.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${adminBearer}` }
    });
    assert.equal(meAfterLogout.status, 401);

    // Fresh admin login for remaining checks
    const adminLogin2 = await fetch(`${live.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'acme', email: 'admin@acme.test', password: 'AdminPassword!123' })
    });
    const adminToken2 = (await adminLogin2.json()).accessToken;

    // 9. Domain verification endpoints /api/targets/verify/challenge & /api/targets/verify/check
    const challengeRes = await fetch(`${live.baseUrl}/api/targets/verify/challenge`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({ domain: 'verified.example.com', method: 'dns_txt' })
    });
    assert.equal(challengeRes.status, 201);
    const challengeJson = await challengeRes.json();
    expectedDnsToken = challengeJson.challenge.token;

    const verifyCheckRes = await fetch(`${live.baseUrl}/api/targets/verify/check`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({ domain: 'verified.example.com', method: 'dns_txt' })
    });
    assert.equal(verifyCheckRes.status, 200);
    assert.equal((await verifyCheckRes.json()).verified, true);

    // 10. Scan blackout window returns 423, and admin overrideBlackout: true succeeds past blackout gate
    const blackoutRes = await fetch(`${live.baseUrl}/api/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({})
    });
    assert.equal(blackoutRes.status, 423);
    assert.equal((await blackoutRes.json()).code, 'SCAN_BLACKOUT_WINDOW');

    const overrideRes = await fetch(`${live.baseUrl}/api/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({ overrideBlackout: true })
    });
    // Passed blackout gate (423) cleanly into target validation (400 No target URLs provided)
    assert.equal(overrideRes.status, 400);

    // 11. POST /api/repo/audit rejects path traversal outside root (403) & scans valid root
    const travRes = await fetch(`${live.baseUrl}/api/repo/audit`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({ repoPath: '../../etc' })
    });
    assert.equal(travRes.status, 403);

    const outsideRes = await fetch(`${live.baseUrl}/api/repo/audit`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({ repoPath: outsideDir })
    });
    assert.equal(outsideRes.status, 403);

    const okRepoRes = await fetch(`${live.baseUrl}/api/repo/audit`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken2}`
      },
      body: JSON.stringify({ repoPath: '.' })
    });
    assert.equal(okRepoRes.status, 200);
    const okRepoJson = await okRepoRes.json();
    assert.ok(okRepoJson.findings.some(f => f.id === 'iac-docker-latest-tag'));

    // 12. Login brute-force lockout triggers 429 after repeated failures (default maxAttempts=5)
    for (let i = 0; i < 5; i += 1) {
      const failRes = await fetch(`${live.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantId: 'acme',
          email: 'analyst@acme.test',
          password: 'WrongPassword!'
        })
      });
      assert.equal(failRes.status, 401);
    }
    const lockedRes = await fetch(`${live.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tenantId: 'acme',
        email: 'analyst@acme.test',
        password: 'AnalystPassword!123'
      })
    });
    assert.equal(lockedRes.status, 429);
    assert.ok(lockedRes.headers.get('retry-after'));
});

test('server e2e: GET /api/auth/audit returns entries with valid SHA-256 chain integrity', async (t) => {
  const tokenSecret = 'test-secret-key-at-least-32-chars-long!!';
  const authStore = new AuthRbacStore({ tokenSecret });
  authStore.createOrg({ tenantId: 'acme', name: 'Acme Corp' });
  authStore.createUser({
    tenantId: 'acme',
    userId: 'admin_1',
    email: 'admin@acme.test',
    password: 'AdminPassword!123',
    role: 'admin'
  });
  const live = await startLiveServer({
    authEnabled: true,
    authStore,
    tokenSecret
  });
  t.after(() => live.close());

  const loginRes = await fetch(`${live.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      tenantId: 'acme',
      email: 'admin@acme.test',
      password: 'AdminPassword!123'
    })
  });
  assert.equal(loginRes.status, 200);
  const { accessToken } = await loginRes.json();

  const auditRes = await fetch(`${live.baseUrl}/api/auth/audit`, {
    headers: { Authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(2000)
  });
  assert.equal(auditRes.status, 200);
  const auditJson = await auditRes.json();
  assert.equal(auditJson.integrity.valid, true);
  assert.ok(Array.isArray(auditJson.entries) && auditJson.entries.length > 0);
});

test('server e2e: POST /api/scan 429 rate-limit rejection releases pending tenant scan slot', async (t) => {
  const live = await startLiveServer({
    authEnabled: false,
    allowPrivate: false,
    env: {
      SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT: '2',
      SECSCAN_DAILY_SCAN_QUOTA: '100'
    }
  });
  t.after(() => live.close());

  // Trigger 12 rapid invalid-relay scan calls: first 10 hit validation (400), calls 11-12 hit scan rate limit (429).
  // None of the 429s may leak pendingTenantScans (maxConcurrent=2 would otherwise lock out call #13).
  for (let i = 0; i < 12; i += 1) {
    const res = await fetch(`${live.baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: 'https://example.com',
        oastMode: 'remote-relay',
        oastRelay: 'http://127.0.0.1:9999/oast'
      })
    });
    assert.equal(res.status, i < 10 ? 400 : 429);
  }

  // Subsequent scan call is still rate-limited with 429 (NOT 429 CONCURRENT_SCAN_LIMIT from leaked slot).
  const checkRes = await fetch(`${live.baseUrl}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target: 'https://example.com',
      oastMode: 'remote-relay',
      oastRelay: 'http://127.0.0.1:9999/oast'
    })
  });
  assert.equal(checkRes.status, 429);
  const checkJson = await checkRes.json();
  assert.notEqual(checkJson.code, 'CONCURRENT_SCAN_LIMIT');
  assert.match(checkJson.error, /Rate limit exceeded/i);
});
