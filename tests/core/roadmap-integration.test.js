import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import { createAppServer } from '../../core/server.js';
import { AuthRbacStore, SecretVault } from '../../core/auth-rbac.js';
import { RunnerJobBroker, VpcRunnerAgent, computeRunnerSignature } from '../../core/runner-agent.js';
import { runCli, withTempDir } from '../../e2e/helpers/cli-runner.mjs';

function startLiveAppServer(options = {}) {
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
      const baseUrl = `http://127.0.0.1:${port}`;
      resolve({
        server,
        port,
        baseUrl,
        close: () => new Promise(res => {
          server.closeAllConnections?.();
          server.close(() => res());
        })
      });
    });
  });
}

function startMockHttpServer(handler) {
  const server = http.createServer(handler);
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        server,
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise(res => {
          server.closeAllConnections?.();
          server.close(() => res());
        })
      });
    });
  });
}

function buildMultiTenantTestFixtures() {
  const authStore = new AuthRbacStore({
    tokenSecret: 'roadmap-integration-signing-secret-0123456789'
  });
  authStore.createOrg({ tenantId: 'org-a', name: 'Org Alpha' });
  authStore.createOrg({ tenantId: 'org-b', name: 'Org Beta' });

  authStore.createUser({
    userId: 'alice-admin',
    tenantId: 'org-a',
    email: 'alice@orga.test',
    password: 'AlphaAdminPassword!2026',
    role: 'admin'
  });
  authStore.createUser({
    userId: 'bob-viewer',
    tenantId: 'org-a',
    email: 'bob@orga.test',
    password: 'AlphaViewerPassword!2026',
    role: 'viewer'
  });
  authStore.createUser({
    userId: 'carol-admin',
    tenantId: 'org-b',
    email: 'carol@orgb.test',
    password: 'BetaAdminPassword!2026',
    role: 'admin'
  });

  const secretVault = new SecretVault({
    masterKey: Buffer.alloc(32, 0x5a)
  });
  const runnerBroker = new RunnerJobBroker();

  return { authStore, secretVault, runnerBroker };
}

describe('Step 2.9: Unified P0-P3 CLI & REST API End-to-End Integration', () => {
  test('CLI --help documents all P0-P3 flags cleanly', async () => {
    const res = await runCli(['--help']);
    assert.equal(res.code, 0, res.stderr);
    for (const flag of [
      '--spa',
      '--oast-mode',
      '--oast-relay',
      '--repo',
      '--sbom',
      '--baseline',
      '--fail-on-new',
      '--pr-comment',
      '--sync-advisories',
      '--sync-issues',
      '--dry-run',
      '--easm',
      '--executive-report',
      '--runner-agent',
      '--once'
    ]) {
      assert.ok(res.stdout.includes(flag), `Expected --help output to include ${flag}`);
    }
  });

  test('CLI --spa discovers routes, API endpoints, GraphQL ops, and DOM sinks against loopback SPA', async () => {
    const mockSpa = await startMockHttpServer((req, res) => {
      if (req.url === '/app.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end([
          'const routes = [{ path: "/dashboard" }, { path: "/admin/settings", element: "Admin" }];',
          'fetch("/api/v1/users");',
          'const q = `query GetProfile { user { id email } }`;'
        ].join('\n'));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end([
        '<!DOCTYPE html><html><head><title>Mock SPA</title></head><body>',
        '<a href="/dashboard">Dashboard</a>',
        '<script src="/app.js"></script>',
        '</body></html>'
      ].join(''));
    });

    try {
      const cliRes = await runCli(['--spa', '--allow-private', '--json', mockSpa.baseUrl]);
      assert.equal(cliRes.code, 0, cliRes.stderr);
      const parsed = JSON.parse(cliRes.stdout);
      assert.equal(parsed.backend, 'node-spa-fallback');
      assert.ok(parsed.routes.some(r => r.path === '/dashboard' || r.url.includes('/dashboard')));
      assert.ok(parsed.routes.some(r => r.path === '/admin/settings' || r.url.includes('/admin/settings')));
      assert.ok(parsed.apiEndpoints.some(ep => ep.path.includes('/api/v1/users')));
      assert.ok(parsed.graphqlOperations.some(op => op.operationName === 'GetProfile'));
    } finally {
      await mockSpa.close();
    }
  });

  test('P1 CLI: bin/cli.js --repo <tmpDjangoRepo> --json detects Django==5.2.19 + django.contrib.gis and correlates CVE-2026-132092 and CVE-2026-124827', async () => {
    await withTempDir(async tmpDir => {
      const repoDir = path.join(tmpDir, 'django-app');
      fs.mkdirSync(path.join(repoDir, 'project'), { recursive: true });
      fs.writeFileSync(
        path.join(repoDir, 'requirements.txt'),
        'Django==5.2.19\npsycopg2-binary==2.9.10\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(repoDir, 'project', 'settings.py'),
        [
          'DEBUG = False',
          'INSTALLED_APPS = [',
          "    'django.contrib.admin',",
          "    'django.contrib.gis',",
          ']'
        ].join('\n'),
        'utf8'
      );

      const cliRes = await runCli(['--repo', repoDir, '--json'], { cwd: tmpDir });
      assert.equal(cliRes.code, 0, cliRes.stderr);

      const parsed = JSON.parse(cliRes.stdout);
      assert.ok(
        parsed.repo.packages.some(p => p.name === 'django' && p.version === '5.2.19' && p.exact === true),
        'Expected Django==5.2.19 package detected'
      );
      assert.equal(parsed.inventorySummary.featureFlags.geodjango, true, 'Expected django.contrib.gis feature flag');

      const matchedCves = new Set(parsed.findings.map(f => f.cveId));
      assert.ok(matchedCves.has('CVE-2026-132092'), 'Expected CVE-2026-132092 correlated');
      assert.ok(matchedCves.has('CVE-2026-124827'), 'Expected CVE-2026-124827 correlated');

      const geoFinding = parsed.findings.find(f => f.cveId === 'CVE-2026-124827');
      assert.ok(geoFinding.observedPrerequisites.includes('geodjango'));
      assert.deepEqual(geoFinding.missingPrerequisites, []);
    });
  });

  test('P3 CLI: bin/cli.js --executive-report <tmpHtml> generates valid /web-standards light-mode HTML with 0 inline styles', async () => {
    await withTempDir(async tmpDir => {
      const histDir = path.join(tmpDir, '.secscan-history');
      fs.mkdirSync(histDir, { recursive: true });
      fs.writeFileSync(
        path.join(histDir, '2026-11-01_10-00-00_example.com.json'),
        JSON.stringify({
          timestamp: '2026-11-01T10:00:00.000Z',
          targets: ['https://example.com'],
          results: [
            {
              checkId: 'xss-check',
              name: 'Reflected XSS',
              target: 'https://example.com/search',
              status: 'VULNERABLE',
              severity: 'HIGH',
              cwe: 'CWE-79'
            }
          ]
        }),
        'utf8'
      );
      fs.writeFileSync(
        path.join(histDir, '2026-11-10_10-00-00_example.com.json'),
        JSON.stringify({
          timestamp: '2026-11-10T10:00:00.000Z',
          targets: ['https://example.com'],
          results: [
            {
              checkId: 'xss-check',
              name: 'Reflected XSS',
              target: 'https://example.com/search',
              status: 'SAFE',
              severity: 'HIGH',
              cwe: 'CWE-79'
            }
          ]
        }),
        'utf8'
      );

      const outHtml = path.join(tmpDir, 'exec-report.html');
      const cliRes = await runCli(['--executive-report', outHtml], { cwd: tmpDir });
      assert.equal(cliRes.code, 0, cliRes.stderr);
      assert.ok(fs.existsSync(outHtml), 'Expected executive HTML report file to be created');

      const html = fs.readFileSync(outHtml, 'utf8');
      assert.match(html, /^<!DOCTYPE html>/i);
      assert.ok(html.includes('color-scheme: light;'), 'Expected light-mode color-scheme');
      assert.equal(/style\s*=/i.test(html), false, 'Must contain ZERO inline style= attributes');
      assert.equal(/@media\s*\(\s*max-width/i.test(html), false, 'Must use mobile-first min-width media queries only');
      assert.ok(html.includes('<header class="report-header">'));
      assert.ok(html.includes('<main id="main-content"'));
      assert.ok(html.includes('<footer class="report-footer">'));
      assert.equal((html.match(/<h1\b/gi) || []).length, 1);
    });
  });

  test('Enterprise Server: Auth/RBAC, Vault, Cross-Tenant Isolation, Live VpcRunnerAgent, SBOM, CI Diff, EASM Diff & Executive HTML', async () => {
    const { authStore, secretVault, runnerBroker } = buildMultiTenantTestFixtures();
    const { baseUrl, close } = await startLiveAppServer({
      authStore,
      authEnabled: true,
      secretVault,
      runnerBroker
    });

    try {
      // 1. Public health check works without auth
      const healthRes = await fetch(`${baseUrl}/api/health`);
      assert.equal(healthRes.status, 200);
      const healthJson = await healthRes.json();
      assert.equal(healthJson.status, 'ok');
      assert.equal(healthJson.authEnabled, true);

      // 2. Unauthenticated GET /api/vault/secrets -> 401
      const unauthVaultRes = await fetch(`${baseUrl}/api/vault/secrets`);
      assert.equal(unauthVaultRes.status, 401);

      // 3. Login POST /api/auth/login -> Bearer token for Org A admin, Org A viewer, and Org B admin
      const loginAlphaAdmin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'alice@orga.test',
          password: 'AlphaAdminPassword!2026'
        })
      });
      assert.equal(loginAlphaAdmin.status, 200);
      const alphaAdminSession = await loginAlphaAdmin.json();
      assert.ok(alphaAdminSession.token);
      assert.equal(alphaAdminSession.userId, 'alice-admin');
      assert.equal(alphaAdminSession.tenantId, 'org-a');
      assert.equal(alphaAdminSession.role, 'admin');

      const loginAlphaViewer = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantId: 'org-a',
          email: 'bob@orga.test',
          password: 'AlphaViewerPassword!2026'
        })
      });
      assert.equal(loginAlphaViewer.status, 200);
      const alphaViewerSession = await loginAlphaViewer.json();
      assert.equal(alphaViewerSession.role, 'viewer');

      const loginBetaAdmin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantId: 'org-b',
          email: 'carol@orgb.test',
          password: 'BetaAdminPassword!2026'
        })
      });
      assert.equal(loginBetaAdmin.status, 200);
      const betaAdminSession = await loginBetaAdmin.json();
      assert.equal(betaAdminSession.tenantId, 'org-b');

      const alphaHeaders = {
        Authorization: `Bearer ${alphaAdminSession.token}`,
        'Content-Type': 'application/json'
      };
      const viewerHeaders = {
        Authorization: `Bearer ${alphaViewerSession.token}`,
        'Content-Type': 'application/json'
      };
      const betaHeaders = {
        Authorization: `Bearer ${betaAdminSession.token}`,
        'Content-Type': 'application/json'
      };

      // Check /api/auth/me
      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${alphaAdminSession.token}` }
      });
      assert.equal(meRes.status, 200);
      const meJson = await meRes.json();
      assert.equal(meJson.userId, 'alice-admin');
      assert.equal(meJson.tenantId, 'org-a');

      // 4. Vault store + masked metadata retrieval (NEVER plaintext!)
      const rawSecretValue = 'jira_live_secret_token_ABC123XYZ789';
      const vaultSetRes = await fetch(`${baseUrl}/api/vault/secrets`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({ name: 'jira_token', value: rawSecretValue })
      });
      assert.equal(vaultSetRes.status, 201);
      const vaultSetJson = await vaultSetRes.json();
      assert.equal(vaultSetJson.secret.name, 'jira_token');
      assert.equal(vaultSetJson.secret.tenantId, 'org-a');
      assert.ok(!JSON.stringify(vaultSetJson).includes(rawSecretValue), 'Plaintext secret must never be returned');

      const vaultListRes = await fetch(`${baseUrl}/api/vault/secrets`, {
        headers: { Authorization: `Bearer ${alphaAdminSession.token}` }
      });
      assert.equal(vaultListRes.status, 200);
      const vaultListJson = await vaultListRes.json();
      assert.equal(vaultListJson.secrets.length, 1);
      assert.equal(vaultListJson.secrets[0].name, 'jira_token');
      assert.ok(vaultListJson.secrets[0].maskedPreview.includes('****'));
      assert.ok(!JSON.stringify(vaultListJson).includes(rawSecretValue), 'List endpoint must never leak plaintext');

      // Viewer blocked from vault read/write (403)
      const viewerVaultRead = await fetch(`${baseUrl}/api/vault/secrets`, { headers: viewerHeaders });
      assert.equal(viewerVaultRead.status, 403);
      const viewerVaultWrite = await fetch(`${baseUrl}/api/vault/secrets`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({ name: 'k', value: 'secret-value-1234' })
      });
      assert.equal(viewerVaultWrite.status, 403);

      // 5. Cross-tenant & viewer RBAC checks
      // Viewer blocked (403) on POST /api/runners/jobs
      const viewerJobRes = await fetch(`${baseUrl}/api/runners/jobs`, {
        method: 'POST',
        headers: viewerHeaders,
        body: JSON.stringify({ target: 'https://app.example.com' })
      });
      assert.equal(viewerJobRes.status, 403);

      // Org B denied Org A resources (403)
      const crossTenantVault = await fetch(`${baseUrl}/api/vault/secrets?tenantId=org-a`, {
        headers: betaHeaders
      });
      assert.equal(crossTenantVault.status, 403);

      const crossTenantJob = await fetch(`${baseUrl}/api/runners/jobs`, {
        method: 'POST',
        headers: betaHeaders,
        body: JSON.stringify({ tenantId: 'org-a', target: 'https://app.example.com' })
      });
      assert.equal(crossTenantJob.status, 403);

      // 6. Full HTTP runner lifecycle: register -> enqueue job -> VpcRunnerAgent poll -> heartbeat -> complete
      const runnerSecret = 'vpc-runner-live-hmac-secret-987654321';
      const regRunnerRes = await fetch(`${baseUrl}/api/runners/register`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          runnerId: 'vpc-runner-alpha',
          name: 'VPC Alpha Runner',
          labels: ['vpc', 'internal'],
          secret: runnerSecret
        })
      });
      assert.equal(regRunnerRes.status, 201);
      const regRunnerJson = await regRunnerRes.json();
      assert.equal(regRunnerJson.runner.runnerId, 'vpc-runner-alpha');
      assert.ok(!JSON.stringify(regRunnerJson).includes(runnerSecret), 'Runner secret must never be returned');

      const listRunnersRes = await fetch(`${baseUrl}/api/runners`, { headers: alphaHeaders });
      assert.equal(listRunnersRes.status, 200);
      const listRunnersJson = await listRunnersRes.json();
      assert.equal(listRunnersJson.runners.length, 1);
      assert.ok(!JSON.stringify(listRunnersJson).includes(runnerSecret));

      const enqueueRes = await fetch(`${baseUrl}/api/runners/jobs`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          target: 'https://internal.example.com',
          profile: 'smart',
          checks: ['headers'],
          labels: ['vpc']
        })
      });
      assert.equal(enqueueRes.status, 201);
      const enqueueJson = await enqueueRes.json();
      const jobId = enqueueJson.job.jobId;
      assert.equal(enqueueJson.job.tenantId, 'org-a');
      assert.equal(enqueueJson.job.status, 'queued');

      // Org B cannot access Org A's job by ID (403)
      const crossTenantGetJob = await fetch(`${baseUrl}/api/runners/jobs/${jobId}`, {
        headers: betaHeaders
      });
      assert.equal(crossTenantGetJob.status, 403);

      // Live VpcRunnerAgent over real loopback HTTP!
      let heartbeatCalled = false;
      const runnerAgent = new VpcRunnerAgent({
        runnerId: 'vpc-runner-alpha',
        secret: runnerSecret,
        brokerUrl: baseUrl,
        allowPrivate: true,
        heartbeatIntervalMs: 0,
        executeScan: async (claimedJob, { heartbeat }) => {
          assert.equal(claimedJob.jobId, jobId);
          assert.equal(claimedJob.target, 'https://internal.example.com');
          const hbRes = await heartbeat({ extendMs: 45_000 });
          assert.equal(hbRes.jobId, jobId);
          heartbeatCalled = true;
          return {
            results: [
              {
                checkId: 'headers',
                target: claimedJob.target,
                status: 'VULNERABLE',
                severity: 'MEDIUM'
              }
            ],
            summary: { total: 1, vulnerable: 1 }
          };
        }
      });

      const agentOutcome = await runnerAgent.runOnce();
      assert.equal(agentOutcome.status, 'completed');
      assert.equal(agentOutcome.jobId, jobId);
      assert.equal(heartbeatCalled, true);

      const jobAfterRes = await fetch(`${baseUrl}/api/runners/jobs/${jobId}`, {
        headers: alphaHeaders
      });
      assert.equal(jobAfterRes.status, 200);
      const jobAfterJson = await jobAfterRes.json();
      assert.equal(jobAfterJson.job.status, 'completed');
      assert.equal(jobAfterJson.job.summary.vulnerable, 1);
      assert.equal('leaseToken' in jobAfterJson.job, false);

      // 7. POST /api/sbom/correlate (rejects repoPath & file paths; correlates inline CycloneDX Django==5.2.19)
      const rejectRepoPathRes = await fetch(`${baseUrl}/api/sbom/correlate`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          repoPath: '/etc/passwd',
          cyclonedx: { bomFormat: 'CycloneDX', components: [] }
        })
      });
      assert.equal(rejectRepoPathRes.status, 400);

      const rejectPathStringRes = await fetch(`${baseUrl}/api/sbom/correlate`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          cyclonedx: '/etc/passwd'
        })
      });
      assert.equal(rejectPathStringRes.status, 400);

      const sbomCorrelRes = await fetch(`${baseUrl}/api/sbom/correlate`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          cyclonedx: {
            bomFormat: 'CycloneDX',
            specVersion: '1.5',
            components: [
              {
                type: 'library',
                name: 'Django',
                version: '5.2.19',
                purl: 'pkg:pypi/django@5.2.19'
              }
            ]
          },
          dastContext: {
            target: 'https://django.example.com',
            detectedStacks: ['django'],
            discoveredRoutes: ['/gis/raster']
          }
        })
      });
      assert.equal(sbomCorrelRes.status, 200);
      const sbomCorrelJson = await sbomCorrelRes.json();
      const sbomCves = new Set(sbomCorrelJson.findings.map(f => f.cveId));
      assert.ok(sbomCves.has('CVE-2026-132092'));
      assert.ok(sbomCves.has('CVE-2026-124827'));

      // 8. POST /api/ci/diff (returns exitCode: 1 on new CRITICAL + safe PR Markdown)
      const ciPathRejectRes = await fetch(`${baseUrl}/api/ci/diff`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          currentFindings: [],
          baselineFindings: '/etc/passwd'
        })
      });
      assert.equal(ciPathRejectRes.status, 400);

      const ciDiffRes = await fetch(`${baseUrl}/api/ci/diff`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          failOnNew: 'critical',
          baselineFindings: [],
          currentFindings: [
            {
              checkId: 'sqli-check',
              name: 'SQL Injection',
              target: 'https://app.example.com/login',
              status: 'VULNERABLE',
              severity: 'CRITICAL',
              cveIds: ['CVE-2026-132092'],
              evidenceQuotes: ['SQL syntax error | <script>alert(1)</script>']
            }
          ]
        })
      });
      assert.equal(ciDiffRes.status, 200);
      const ciDiffJson = await ciDiffRes.json();
      assert.equal(ciDiffJson.passed, false);
      assert.equal(ciDiffJson.exitCode, 1);
      assert.ok(ciDiffJson.prCommentMarkdown.includes('SecScan CI Gate: FAILED'));
      assert.equal(ciDiffJson.prCommentMarkdown.includes('<script>'), false);
      assert.ok(ciDiffJson.prCommentMarkdown.includes('&lt;script&gt;'));
      assert.ok(ciDiffJson.verifyFixPlan.cliCommand.includes('sqli-check'));

      // 9. POST /api/easm/diff (detects sensitive port 5432 drift)
      const easmDiffRes = await fetch(`${baseUrl}/api/easm/diff`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          domain: 'example.com',
          baselineInventory: {
            domain: 'example.com',
            assets: [
              { host: 'db.example.com', ips: ['93.184.216.34'], alive: true, ports: [443] }
            ]
          },
          currentInventory: {
            domain: 'example.com',
            assets: [
              { host: 'db.example.com', ips: ['93.184.216.34'], alive: true, ports: [443, 5432] }
            ]
          }
        })
      });
      assert.equal(easmDiffRes.status, 200);
      const easmDiffJson = await easmDiffRes.json();
      assert.equal(easmDiffJson.hasDrift, true);
      assert.ok(
        easmDiffJson.alerts.some(a => a.type === 'NEW_SENSITIVE_PORT_EXPOSED' && a.ports.includes(5432)),
        'Expected sensitive port 5432 exposure alert'
      );

      // 10. POST /api/reports/executive?format=html (text/html, color-scheme: light, 0 inline styles)
      const execHtmlRes = await fetch(`${baseUrl}/api/reports/executive?format=html`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          orgName: 'Alpha Enterprise',
          scanHistory: [
            {
              timestamp: '2026-11-01T00:00:00.000Z',
              targets: ['https://app.example.com'],
              results: [
                { checkId: 'sqli-check', name: 'SQLi', target: 'https://app.example.com', status: 'VULNERABLE', severity: 'CRITICAL', cwe: 'CWE-89' }
              ]
            }
          ]
        })
      });
      assert.equal(execHtmlRes.status, 200);
      assert.match(execHtmlRes.headers.get('content-type') || '', /^text\/html/i);
      const execHtml = await execHtmlRes.text();
      assert.ok(execHtml.includes('color-scheme: light;'));
      assert.ok(execHtml.includes('Alpha Enterprise'));
      assert.equal(/style\s*=/i.test(execHtml), false, 'Expected 0 inline style= attributes');

      // 11. Vault DELETE /api/vault/secrets removes secret cleanly
      const vaultDelRes = await fetch(`${baseUrl}/api/vault/secrets`, {
        method: 'DELETE',
        headers: alphaHeaders,
        body: JSON.stringify({ name: 'jira_token' })
      });
      assert.equal(vaultDelRes.status, 200);
      const vaultDelJson = await vaultDelRes.json();
      assert.equal(vaultDelJson.deleted, true);

      // 12. POST /api/issues/sync SSRF policy check & secret masking
      const trackerTokenSecret = 'ghp_secret_tracker_token_do_not_leak';
      const ssrfSyncRes = await fetch(`${baseUrl}/api/issues/sync`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          provider: 'github',
          config: {
            apiUrl: 'http://169.254.169.254/latest/meta-data',
            owner: 'acme',
            repo: 'web',
            token: trackerTokenSecret
          },
          findings: [],
          dryRun: true
        })
      });
      assert.equal(ssrfSyncRes.status, 400);
      const ssrfSyncJson = await ssrfSyncRes.json();
      assert.ok(!JSON.stringify(ssrfSyncJson).includes(trackerTokenSecret), 'Tracker token must never leak in error');
    } finally {
      await close();
    }
  });

  test('FINDING-3: Live HTTP runner endpoints (/poll, /heartbeat, /complete) reject exact signed request replays with 401', async () => {
    const { authStore, secretVault, runnerBroker } = buildMultiTenantTestFixtures();
    const { baseUrl, close } = await startLiveAppServer({
      authStore,
      authEnabled: true,
      secretVault,
      runnerBroker
    });

    try {
      const alphaSession = await (await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@orga.test', password: 'AlphaAdminPassword!2026' })
      })).json();
      const alphaHeaders = {
        Authorization: `Bearer ${alphaSession.token}`,
        'Content-Type': 'application/json'
      };

      const runnerSecret = 'replay-http-runner-secret-9999';
      const regRes = await fetch(`${baseUrl}/api/runners/register`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({ runnerId: 'replay-runner-1', labels: ['vpc'], secret: runnerSecret })
      });
      assert.equal(regRes.status, 201);

      const enqRes = await fetch(`${baseUrl}/api/runners/jobs`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({ target: 'https://target.example.com', labels: ['vpc'] })
      });
      assert.equal(enqRes.status, 201);
      const { job } = await enqRes.json();

      const signerAgent = new VpcRunnerAgent({
        runnerId: 'replay-runner-1',
        secret: runnerSecret,
        brokerUrl: baseUrl,
        allowPrivate: true
      });

      // 1. /api/runners/poll replay rejected with 401
      const pollBody = JSON.stringify({ runnerId: 'replay-runner-1', leaseMs: 30000 });
      const pollHeaders = signerAgent.signRequest(pollBody);
      assert.match(pollHeaders['X-SecScan-Nonce'], /^[0-9a-f]{32}$/);

      const poll1 = await fetch(`${baseUrl}/api/runners/poll`, {
        method: 'POST',
        headers: pollHeaders,
        body: pollBody
      });
      assert.equal(poll1.status, 200);
      const pollJson = await poll1.json();
      assert.equal(pollJson.job.jobId, job.jobId);
      const leaseToken = pollJson.job.leaseToken;

      const pollReplay = await fetch(`${baseUrl}/api/runners/poll`, {
        method: 'POST',
        headers: pollHeaders,
        body: pollBody
      });
      assert.equal(pollReplay.status, 401);
      const pollReplayJson = await pollReplay.json();
      assert.match(pollReplayJson.error, /Replay detected/i);

      // Omitting X-SecScan-Nonce when signature included it -> 401
      const { 'X-SecScan-Nonce': _omittedNonce, ...headersWithoutNonce } = pollHeaders;
      const missingNonceRes = await fetch(`${baseUrl}/api/runners/poll`, {
        method: 'POST',
        headers: headersWithoutNonce,
        body: pollBody
      });
      assert.equal(missingNonceRes.status, 401);

      // 2. /api/runners/heartbeat replay rejected with 401
      const hbBody = JSON.stringify({ runnerId: 'replay-runner-1', jobId: job.jobId, leaseToken, extendMs: 45000 });
      const hbHeaders = signerAgent.signRequest(hbBody);
      const hb1 = await fetch(`${baseUrl}/api/runners/heartbeat`, {
        method: 'POST',
        headers: hbHeaders,
        body: hbBody
      });
      assert.equal(hb1.status, 200);
      const hbReplay = await fetch(`${baseUrl}/api/runners/heartbeat`, {
        method: 'POST',
        headers: hbHeaders,
        body: hbBody
      });
      assert.equal(hbReplay.status, 401);
      assert.match((await hbReplay.json()).error, /Replay detected/i);

      // 3. /api/runners/complete replay rejected with 401
      const completeBody = JSON.stringify({
        runnerId: 'replay-runner-1',
        jobId: job.jobId,
        leaseToken,
        status: 'completed',
        results: []
      });
      const completeHeaders = signerAgent.signRequest(completeBody);
      const complete1 = await fetch(`${baseUrl}/api/runners/complete`, {
        method: 'POST',
        headers: completeHeaders,
        body: completeBody
      });
      assert.equal(complete1.status, 200);
      const completeReplay = await fetch(`${baseUrl}/api/runners/complete`, {
        method: 'POST',
        headers: completeHeaders,
        body: completeBody
      });
      assert.equal(completeReplay.status, 401);
      assert.match((await completeReplay.json()).error, /Replay detected/i);

      // Also verify legacy nonceless signature is accepted once and rejected on replay
      const legacyTs = Date.now();
      const legacyBody = JSON.stringify({ runnerId: 'replay-runner-1', leaseMs: 10000 });
      const legacySig = computeRunnerSignature('replay-runner-1', legacyTs, legacyBody, runnerSecret);
      const legacyHeaders = {
        'Content-Type': 'application/json',
        'X-SecScan-Runner-Id': 'replay-runner-1',
        'X-SecScan-Timestamp': String(legacyTs),
        'X-SecScan-Signature': legacySig
      };
      const legacy1 = await fetch(`${baseUrl}/api/runners/poll`, {
        method: 'POST',
        headers: legacyHeaders,
        body: legacyBody
      });
      assert.equal(legacy1.status, 200);
      const legacyReplay = await fetch(`${baseUrl}/api/runners/poll`, {
        method: 'POST',
        headers: legacyHeaders,
        body: legacyBody
      });
      assert.equal(legacyReplay.status, 401);
    } finally {
      await close();
    }
  });

  test('FINDING-4: /api/auth/sessions enforces viewer 403 RBAC and strict cross-tenant isolation', async () => {
    const { authStore, secretVault, runnerBroker } = buildMultiTenantTestFixtures();
    authStore.createUser({
      userId: 'dan-analyst',
      tenantId: 'org-a',
      email: 'dan@orga.test',
      password: 'AlphaAnalystPassword!2026',
      role: 'analyst'
    });

    const mockAuthFetcher = async (url, opts = {}) => {
      if (url === 'https://portal-a.example.com/login' && (opts.method || 'GET') === 'GET') {
        return {
          status: 200,
          url,
          headers: { 'set-cookie': 'csrf_tok=csrf123; Path=/' },
          text: '<form action="/login" method="POST"><input name="username"><input type="password" name="password"></form>'
        };
      }
      if (url === 'https://portal-a.example.com/login' && opts.method === 'POST') {
        return {
          status: 200,
          url,
          headers: { 'set-cookie': 'org_a_sid=super_secret_org_a_cookie; HttpOnly; Path=/' },
          text: JSON.stringify({ access_token: 'org_a_secret_bearer_token_999' })
        };
      }
      return { status: 404, headers: {}, text: 'not found' };
    };

    const { server, baseUrl, close } = await startLiveAppServer({
      authStore,
      authEnabled: true,
      secretVault,
      runnerBroker,
      fetcher: mockAuthFetcher,
      dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }]
    });

    try {
      const login = async (tenantId, email, password) => (await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenantId, email, password })
      })).json();

      const alphaAdmin = await login('org-a', 'alice@orga.test', 'AlphaAdminPassword!2026');
      const alphaAnalyst = await login('org-a', 'dan@orga.test', 'AlphaAnalystPassword!2026');
      const alphaViewer = await login('org-a', 'bob@orga.test', 'AlphaViewerPassword!2026');
      const betaAdmin = await login('org-b', 'carol@orgb.test', 'BetaAdminPassword!2026');

      const hdrs = tok => ({ Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' });

      // Viewer blocked from POST /api/auth/record-session (403)
      const viewerRec = await fetch(`${baseUrl}/api/auth/record-session`, {
        method: 'POST',
        headers: hdrs(alphaViewer.token),
        body: JSON.stringify({
          targetUrl: 'https://portal-a.example.com',
          username: 'alice',
          password: 'pw'
        })
      });
      assert.equal(viewerRec.status, 403);

      // Analyst blocked from POST /api/auth/record-session (requires vault:write -> 403)
      const analystRec = await fetch(`${baseUrl}/api/auth/record-session`, {
        method: 'POST',
        headers: hdrs(alphaAnalyst.token),
        body: JSON.stringify({
          targetUrl: 'https://portal-a.example.com',
          username: 'alice',
          password: 'pw'
        })
      });
      assert.equal(analystRec.status, 403);

      // Org A admin records session -> tagged with tenantId 'org-a'
      const adminRec = await fetch(`${baseUrl}/api/auth/record-session`, {
        method: 'POST',
        headers: hdrs(alphaAdmin.token),
        body: JSON.stringify({
          targetUrl: 'https://portal-a.example.com',
          username: 'alice',
          password: 'PortalPassword123!'
        })
      });
      assert.equal(adminRec.status, 200);
      const recJson = await adminRec.json();
      assert.ok(recJson.sessionId);
      assert.equal(server.context.recordedSessions.get(recJson.sessionId).tenantId, 'org-a');

      // Viewer blocked from GET /api/auth/sessions and ?includeArtifactValues=1 (403)
      assert.equal(
        (await fetch(`${baseUrl}/api/auth/sessions`, { headers: hdrs(alphaViewer.token) })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/auth/sessions?includeArtifactValues=1`, { headers: hdrs(alphaViewer.token) })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/auth/sessions/${encodeURIComponent(recJson.sessionId)}`, {
          method: 'DELETE',
          headers: hdrs(alphaViewer.token)
        })).status,
        403
      );

      // Org A analyst can read Org A sessions (has vault:read), cannot delete (requires vault:write)
      const analystList = await fetch(`${baseUrl}/api/auth/sessions`, { headers: hdrs(alphaAnalyst.token) });
      assert.equal(analystList.status, 200);
      assert.equal((await analystList.json()).sessions.length, 1);
      assert.equal(
        (await fetch(`${baseUrl}/api/auth/sessions/${encodeURIComponent(recJson.sessionId)}`, {
          method: 'DELETE',
          headers: hdrs(alphaAnalyst.token)
        })).status,
        403
      );

      // Org A admin sees Org A's session + authArtifacts
      const alphaList = await fetch(`${baseUrl}/api/auth/sessions?includeArtifactValues=1`, {
        headers: hdrs(alphaAdmin.token)
      });
      assert.equal(alphaList.status, 200);
      const alphaListJson = await alphaList.json();
      assert.equal(alphaListJson.sessions.length, 1);
      assert.equal(alphaListJson.sessions[0].authArtifacts.bearerToken, 'org_a_secret_bearer_token_999');

      // Org B admin MUST NOT see Org A's session or authArtifacts
      const betaList = await fetch(`${baseUrl}/api/auth/sessions?includeArtifactValues=1`, {
        headers: hdrs(betaAdmin.token)
      });
      assert.equal(betaList.status, 200);
      const betaListJson = await betaList.json();
      assert.deepEqual(betaListJson.sessions, []);
      assert.equal(JSON.stringify(betaListJson).includes('super_secret_org_a_cookie'), false);
      assert.equal(JSON.stringify(betaListJson).includes('org_a_secret_bearer_token_999'), false);

      // Org B admin MUST NOT delete Org A's session (403)
      const betaDel = await fetch(`${baseUrl}/api/auth/sessions/${encodeURIComponent(recJson.sessionId)}`, {
        method: 'DELETE',
        headers: hdrs(betaAdmin.token)
      });
      assert.equal(betaDel.status, 403);
      assert.equal(server.context.recordedSessions.has(recJson.sessionId), true);

      // Org A admin can delete Org A's session (200)
      const alphaDel = await fetch(`${baseUrl}/api/auth/sessions/${encodeURIComponent(recJson.sessionId)}`, {
        method: 'DELETE',
        headers: hdrs(alphaAdmin.token)
      });
      assert.equal(alphaDel.status, 200);
      assert.equal(server.context.recordedSessions.has(recJson.sessionId), false);
    } finally {
      await close();
    }
  });

  test('FINDING-5: Cross-tenant executive reports isolation & POST /api/auth/login multi-tenant enumeration oracle', async () => {
    await withTempDir(async tmpDir => {
      const histDir = path.join(tmpDir, 'history');
      fs.mkdirSync(histDir, { recursive: true });

      // Persisted history files on disk for Org A, Org B, and untagged default
      fs.writeFileSync(
        path.join(histDir, '2026-11-01_00-00-00_alpha.example.json'),
        JSON.stringify({
          tenantId: 'org-a',
          timestamp: '2026-11-01T00:00:00.000Z',
          targets: ['https://alpha-persisted.example'],
          results: [
            { checkId: 'sqli-check', name: 'SQLi', target: 'https://alpha-persisted.example', status: 'VULNERABLE', severity: 'CRITICAL', cwe: 'CWE-89' }
          ]
        }),
        'utf8'
      );
      fs.writeFileSync(
        path.join(histDir, '2026-11-02_00-00-00_beta.example.json'),
        JSON.stringify({
          tenantId: 'org-b',
          timestamp: '2026-11-02T00:00:00.000Z',
          targets: ['https://beta-persisted.example'],
          results: [
            { checkId: 'xss-check', name: 'XSS', target: 'https://beta-persisted.example', status: 'VULNERABLE', severity: 'HIGH', cwe: 'CWE-79' }
          ]
        }),
        'utf8'
      );
      fs.writeFileSync(
        path.join(histDir, '2026-11-03_00-00-00_legacy.example.json'),
        JSON.stringify({
          timestamp: '2026-11-03T00:00:00.000Z',
          targets: ['https://untagged-legacy.example'],
          results: [
            { checkId: 'hdr-check', name: 'Headers', target: 'https://untagged-legacy.example', status: 'VULNERABLE', severity: 'LOW', cwe: 'CWE-693' }
          ]
        }),
        'utf8'
      );

      const { authStore, secretVault, runnerBroker } = buildMultiTenantTestFixtures();
      // Add shared email across Org A and Org B with DIFFERENT passwords and SAME password
      authStore.createUser({
        userId: 'shared-a',
        tenantId: 'org-a',
        email: 'shared@multi.test',
        password: 'AlphaSharedPassword!2026',
        role: 'analyst'
      });
      authStore.createUser({
        userId: 'shared-b',
        tenantId: 'org-b',
        email: 'shared@multi.test',
        password: 'BetaSharedPassword!2026',
        role: 'analyst'
      });
      authStore.createUser({
        userId: 'same-a',
        tenantId: 'org-a',
        email: 'same@multi.test',
        password: 'IdenticalPassword!2026',
        role: 'viewer'
      });
      authStore.createUser({
        userId: 'same-b',
        tenantId: 'org-b',
        email: 'same@multi.test',
        password: 'IdenticalPassword!2026',
        role: 'viewer'
      });

      const app = createAppServer({
        inMemory: false,
        historyDir: histDir,
        enableScheduler: false,
        authStore,
        authEnabled: true,
        secretVault,
        runnerBroker,
        fetcher: async () => ({ status: 200, headers: {}, text: '<html>ok</html>' }),
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }]
      });

      await new Promise((resolve, reject) => {
        app.once('error', reject);
        app.listen(0, '127.0.0.1', resolve);
      });
      const port = app.address().port;
      const baseUrl = `http://127.0.0.1:${port}`;

      try {
        // Part A: Multi-tenant login enumeration oracle checks
        const loginAttempt = body => fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });

        // 1. Wrong password for multi-tenant user (no tenantId) MUST return uniform 401 (identical to unknown user)
        const nonExistentRes = await loginAttempt({ email: 'nobody@multi.test', password: 'WrongPassword!2026' });
        assert.equal(nonExistentRes.status, 401);
        const nonExistentJson = await nonExistentRes.json();

        const multiWrongRes = await loginAttempt({ email: 'shared@multi.test', password: 'WrongPassword!2026' });
        assert.equal(multiWrongRes.status, 401);
        const multiWrongJson = await multiWrongRes.json();
        assert.deepEqual(multiWrongJson, nonExistentJson);

        // 2. Password matches exactly 1 tenant -> authenticates directly (200)
        const matchOrgARes = await loginAttempt({ email: 'shared@multi.test', password: 'AlphaSharedPassword!2026' });
        assert.equal(matchOrgARes.status, 200);
        const matchOrgAJson = await matchOrgARes.json();
        assert.equal(matchOrgAJson.tenantId, 'org-a');
        assert.equal(matchOrgAJson.userId, 'shared-a');

        const matchOrgBRes = await loginAttempt({ email: 'shared@multi.test', password: 'BetaSharedPassword!2026' });
        assert.equal(matchOrgBRes.status, 200);
        const matchOrgBJson = await matchOrgBRes.json();
        assert.equal(matchOrgBJson.tenantId, 'org-b');
        assert.equal(matchOrgBJson.userId, 'shared-b');

        // 3. Password matches >= 2 tenants -> ONLY THEN returns 400 requesting tenantId
        const multiMatchRes = await loginAttempt({ email: 'same@multi.test', password: 'IdenticalPassword!2026' });
        assert.equal(multiMatchRes.status, 400);
        const multiMatchJson = await multiMatchRes.json();
        assert.match(multiMatchJson.error, /tenantId is required/i);

        // Explicit tenantId disambiguates cleanly -> 200
        const explicitTenantRes = await loginAttempt({
          tenantId: 'org-b',
          email: 'same@multi.test',
          password: 'IdenticalPassword!2026'
        });
        assert.equal(explicitTenantRes.status, 200);
        assert.equal((await explicitTenantRes.json()).tenantId, 'org-b');

        // Part B: Cross-tenant executive reports (both jobs AND persisted history files)
        const alphaAdmin = await (await loginAttempt({
          tenantId: 'org-a',
          email: 'alice@orga.test',
          password: 'AlphaAdminPassword!2026'
        })).json();
        const betaAdmin = await (await loginAttempt({
          tenantId: 'org-b',
          email: 'carol@orgb.test',
          password: 'BetaAdminPassword!2026'
        })).json();

        // POST /api/scan tags job with principal tenantId
        const scanAlphaRes = await fetch(`${baseUrl}/api/scan`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${alphaAdmin.token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target: 'https://alpha-job.example',
            checks: ['headers'],
            maxDepth: 0,
            noHistory: true
          })
        });
        assert.equal(scanAlphaRes.status, 202);
        const scanAlphaJson = await scanAlphaRes.json();
        assert.equal(app.context.jobs.get(scanAlphaJson.scanId).tenantId, 'org-a');

        // Wait for the background scan job to finish cleanly before querying reports or closing stores
        for (let i = 0; i < 200; i += 1) {
          const j = app.context.jobs.get(scanAlphaJson.scanId);
          if (j && j.status !== 'running') break;
          await new Promise(r => setTimeout(r, 25));
        }

        // Seed completed in-memory jobs for Org A and Org B
        app.context.jobs.set('seed-job-a', {
          id: 'seed-job-a',
          tenantId: 'org-a',
          status: 'completed',
          targets: ['https://alpha-job-completed.example'],
          createdAt: '2026-11-10T00:00:00.000Z',
          result: {
            completedAt: '2026-11-10T00:05:00.000Z',
            results: [
              { checkId: 'cors-check', name: 'CORS', target: 'https://alpha-job-completed.example', status: 'VULNERABLE', severity: 'HIGH', cwe: 'CWE-942' }
            ]
          }
        });
        app.context.jobs.set('seed-job-b', {
          id: 'seed-job-b',
          tenantId: 'org-b',
          status: 'completed',
          targets: ['https://beta-job-completed.example'],
          createdAt: '2026-11-11T00:00:00.000Z',
          result: {
            completedAt: '2026-11-11T00:05:00.000Z',
            results: [
              { checkId: 'rce-check', name: 'RCE', target: 'https://beta-job-completed.example', status: 'VULNERABLE', severity: 'CRITICAL', cwe: 'CWE-78' }
            ]
          }
        });

        // Org A executive JSON and HTML reports MUST include ONLY Org A records
        const execAlphaRes = await fetch(`${baseUrl}/api/reports/executive`, {
          headers: { Authorization: `Bearer ${alphaAdmin.token}` }
        });
        assert.equal(execAlphaRes.status, 200);
        const execAlphaJson = await execAlphaRes.json();
        assert.ok(execAlphaJson.targets.includes('https://alpha-persisted.example'));
        assert.ok(execAlphaJson.targets.includes('https://alpha-job-completed.example'));
        assert.ok(execAlphaJson.targets.includes('https://alpha-job.example'));
        assert.equal(execAlphaJson.targets.includes('https://beta-persisted.example'), false);
        assert.equal(execAlphaJson.targets.includes('https://beta-job-completed.example'), false);
        assert.equal(execAlphaJson.targets.includes('https://untagged-legacy.example'), false);

        const execAlphaHtmlRes = await fetch(`${baseUrl}/api/reports/executive?format=html`, {
          headers: { Authorization: `Bearer ${alphaAdmin.token}` }
        });
        assert.equal(execAlphaHtmlRes.status, 200);
        const execAlphaHtml = await execAlphaHtmlRes.text();
        assert.equal(execAlphaHtml.includes('beta-persisted.example'), false);
        assert.equal(execAlphaHtml.includes('beta-job-completed.example'), false);
        assert.equal(execAlphaHtml.includes('untagged-legacy.example'), false);

        // Org B executive report MUST include ONLY Org B records
        const execBetaRes = await fetch(`${baseUrl}/api/reports/executive`, {
          headers: { Authorization: `Bearer ${betaAdmin.token}` }
        });
        assert.equal(execBetaRes.status, 200);
        const execBetaJson = await execBetaRes.json();
        assert.deepEqual(execBetaJson.targets.sort(), [
          'https://beta-job-completed.example',
          'https://beta-persisted.example'
        ]);
      } finally {
        app.closeAllConnections?.();
        await new Promise(resolve => app.close(resolve));
      }
    });
  });

  test('FINDING-9 & HAR export: POST /api/issues/sync blocks allowPrivate escalation and scopeRules violations, and /api/traffic/export.har succeeds', async () => {
    const { authStore, secretVault, runnerBroker } = buildMultiTenantTestFixtures();
    const { baseUrl, close } = await startLiveAppServer({
      authStore,
      authEnabled: true,
      allowPrivate: false,
      scopeRules: [
        { ruleType: 'domain', pattern: 'allowed-jira.example', action: 'allow' },
        { ruleType: 'fuzzy_domain', pattern: 'blocked-tracker.example', action: 'deny' }
      ],
      secretVault,
      runnerBroker
    });

    try {
      const alphaSession = await (await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@orga.test', password: 'AlphaAdminPassword!2026' })
      })).json();
      const alphaHeaders = {
        Authorization: `Bearer ${alphaSession.token}`,
        'Content-Type': 'application/json'
      };

      // 1. allowPrivate escalation blocked with 403 when server allowPrivate is false
      const allowPrivEscRes = await fetch(`${baseUrl}/api/issues/sync`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          provider: 'jira',
          config: {
            baseUrl: 'https://allowed-jira.example',
            projectKey: 'SEC',
            email: 'sec@example.com',
            apiToken: 'jira_token_secret_123',
            allowPrivate: true
          },
          findings: [],
          dryRun: true
        })
      });
      assert.equal(allowPrivEscRes.status, 403);
      assert.match((await allowPrivEscRes.json()).error, /allowPrivate is disabled by server policy/i);

      // 2. Denied domain blocked by evaluateAssetGate with 403
      const deniedTrackerRes = await fetch(`${baseUrl}/api/issues/sync`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          provider: 'jira',
          config: {
            baseUrl: 'https://blocked-tracker.example',
            projectKey: 'SEC',
            email: 'sec@example.com',
            apiToken: 'jira_token_secret_123'
          },
          findings: [],
          dryRun: true
        })
      });
      assert.equal(deniedTrackerRes.status, 403);

      // 3. Provider default URL (https://api.github.com) blocked by allowlist scopeRules with 403
      const defaultUrlNotInScopeRes = await fetch(`${baseUrl}/api/issues/sync`, {
        method: 'POST',
        headers: alphaHeaders,
        body: JSON.stringify({
          provider: 'github',
          config: {
            owner: 'acme',
            repo: 'web',
            token: 'ghp_secret_tracker_token'
          },
          findings: [],
          dryRun: true
        })
      });
      assert.equal(defaultUrlNotInScopeRes.status, 403);

      // 4. GET /api/traffic/export.har returns 200 HAR JSON with security headers (no ReferenceError)
      const harRes = await fetch(`${baseUrl}/api/traffic/export.har`, {
        headers: { Authorization: `Bearer ${alphaSession.token}` }
      });
      assert.equal(harRes.status, 200);
      assert.equal(harRes.headers.get('x-content-type-options'), 'nosniff');
      assert.ok(harRes.headers.get('content-security-policy'));
      const harJson = await harRes.json();
      assert.ok(harJson && typeof harJson === 'object' && harJson.log);
    } finally {
      await close();
    }
  });
});

describe('Cycle 2 FINDING-1 & FINDING-5: Full Multi-Tenant Isolation & Post-DNS Tracker Scope Enforcement', () => {
  test('CYCLE2-FINDING-1: tenant-a (viewer & analyst) is strictly isolated from tenant-b across all endpoints in inMemory mode', async () => {
    const mockRequests = [];
    const mockTarget = await startMockHttpServer((req, res) => {
      mockRequests.push({ method: req.method, url: req.url });
      if (req.url?.startsWith('/tenant-b-app')) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Powered-By': 'Express 4.17.1'
        });
        res.end(`
          <!doctype html>
          <html>
            <head><title>Tenant B Secret Portal</title></head>
            <body>
              <script src="https://cdn.jsdelivr.net/npm/jquery@3.5.0/dist/jquery.min.js"></script>
              <h1>Tenant B App</h1>
            </body>
          </html>
        `);
        return;
      }
      if (req.url?.startsWith('/login')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<form method="POST"><input name="user"><input type="password" name="pass"></form>');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('ok');
    });

    const authStore = new AuthRbacStore({
      tokenSecret: 'cycle2-finding1-inmemory-signing-secret-0123456789'
    });
    authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
    authStore.createOrg({ tenantId: 'tenant-b', name: 'Tenant B' });
    authStore.createUser({
      userId: 'ta-viewer',
      tenantId: 'tenant-a',
      email: 'viewer@tenanta.test',
      password: 'TenantAViewerPassword!2026',
      role: 'viewer'
    });
    authStore.createUser({
      userId: 'ta-analyst',
      tenantId: 'tenant-a',
      email: 'analyst@tenanta.test',
      password: 'TenantAAnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'ta-admin',
      tenantId: 'tenant-a',
      email: 'admin@tenanta.test',
      password: 'TenantAAdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'tb-admin',
      tenantId: 'tenant-b',
      email: 'admin@tenantb.test',
      password: 'TenantBAdminPassword!2026',
      role: 'admin'
    });

    const seededDiskHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-cycle2-seeded-hist-'));
    // Pre-seed a host disk history record that MUST NEVER be read when inMemory: true & authEnabled: true
    fs.writeFileSync(
      path.join(seededDiskHistoryDir, 'scan-host-disk-leak.json'),
      JSON.stringify({
        id: 'scan-host-disk-leak.json',
        tenantId: 'tenant-b',
        timestamp: new Date().toISOString(),
        targets: ['https://host-disk-leak.tenantb.example/'],
        stacks: [{ name: 'jquery', version: '1.12.4', category: 'js-library' }],
        results: [
          {
            id: 'disk-finding-1',
            name: 'Host Disk Leak Finding',
            severity: 'HIGH',
            status: 'VULNERABLE',
            url: 'https://host-disk-leak.tenantb.example/'
          }
        ],
        risk: { score: 85, level: 'HIGH' }
      })
    );

    const { baseUrl, close } = await startLiveAppServer({
      inMemory: true,
      historyDir: seededDiskHistoryDir,
      authStore,
      authEnabled: true,
      allowPrivate: true
    });

    try {
      const loginAs = async (email, password) => {
        const res = await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });
        assert.equal(res.status, 200);
        return res.json();
      };

      const tenantBAdmin = await loginAs('admin@tenantb.test', 'TenantBAdminPassword!2026');
      const tenantAViewer = await loginAs('viewer@tenanta.test', 'TenantAViewerPassword!2026');
      const tenantAAnalyst = await loginAs('analyst@tenanta.test', 'TenantAAnalystPassword!2026');
      const tenantAAdmin = await loginAs('admin@tenanta.test', 'TenantAAdminPassword!2026');

      const hdrBAdmin = { Authorization: `Bearer ${tenantBAdmin.token}`, 'Content-Type': 'application/json' };
      const hdrAViewer = { Authorization: `Bearer ${tenantAViewer.token}`, 'Content-Type': 'application/json' };
      const hdrAAnalyst = { Authorization: `Bearer ${tenantAAnalyst.token}`, 'Content-Type': 'application/json' };
      const hdrAAdmin = { Authorization: `Bearer ${tenantAAdmin.token}`, 'Content-Type': 'application/json' };

      // Seed Tenant B secrets/vars, saved login sequence, target system, and completed scan
      const varSecretValue = 'TENANT_B_SUPER_SECRET_KEY_999';
      const setVarRes = await fetch(`${baseUrl}/api/auth/variables`, {
        method: 'POST',
        headers: hdrBAdmin,
        body: JSON.stringify({
          name: 'TENANT_B_API_KEY',
          value: varSecretValue,
          secret: true,
          description: 'Tenant B secret API key'
        })
      });
      assert.equal(setVarRes.status, 200);

      const seqRes = await fetch(`${baseUrl}/api/auth/sequences`, {
        method: 'POST',
        headers: hdrBAdmin,
        body: JSON.stringify({
          sequenceId: 'seq_tenant_b_only',
          name: 'Tenant B Auth Macro',
          targetUrl: `${mockTarget.baseUrl}/tenant-b-app`,
          allowPrivate: true,
          actions: [
            { type: 'navigate', url: `${mockTarget.baseUrl}/login` },
            { type: 'custom_request', method: 'GET', url: `${mockTarget.baseUrl}/tenant-b-app?key={{VAR:TENANT_B_API_KEY}}` }
          ]
        })
      });
      assert.equal(seqRes.status, 200);
      const seqData = await seqRes.json();
      const tenantBSequenceId = seqData.sequenceId;
      assert.equal(tenantBSequenceId, 'seq_tenant_b_only');

      const tsRes = await fetch(`${baseUrl}/api/target-systems`, {
        method: 'POST',
        headers: hdrBAdmin,
        body: JSON.stringify({
          name: 'Tenant B Portal System',
          targetUrl: `${mockTarget.baseUrl}/tenant-b-app`,
          allowPrivate: true,
          sequenceId: tenantBSequenceId
        })
      });
      assert.equal(tsRes.status, 201);
      const tenantBTargetSystemId = (await tsRes.json()).system.id;

      const scanRes = await fetch(`${baseUrl}/api/scan`, {
        method: 'POST',
        headers: hdrBAdmin,
        body: JSON.stringify({
          target: `${mockTarget.baseUrl}/tenant-b-app`,
          checks: ['headers'],
          allowPrivate: true
        })
      });
      assert.equal(scanRes.status, 202);
      const { scanId: tenantBScanId } = await scanRes.json();
      assert.ok(tenantBScanId);

      // Wait for Tenant B scan job completion
      let tenantBScanJob = null;
      for (let i = 0; i < 60; i++) {
        const pollRes = await fetch(`${baseUrl}/api/scan/${tenantBScanId}`, {
          headers: { Authorization: `Bearer ${tenantBAdmin.token}` }
        });
        assert.equal(pollRes.status, 200);
        tenantBScanJob = await pollRes.json();
        if (tenantBScanJob.status === 'completed' || tenantBScanJob.status === 'failed') break;
        await new Promise(r => setTimeout(r, 50));
      }
      assert.equal(tenantBScanJob?.status, 'completed');

      // Confirm Tenant B sees its own scan history, SBOM, target systems, and asset tree
      const bHistRes = await fetch(`${baseUrl}/api/history`, { headers: { Authorization: `Bearer ${tenantBAdmin.token}` } });
      assert.equal(bHistRes.status, 200);
      const bHist = await bHistRes.json();
      assert.ok(bHist.history.some(h => h.id === tenantBScanId));
      // Host disk pre-seeded file MUST still NOT appear because inMemory: true!
      assert.equal(bHist.history.some(h => h.id === 'scan-host-disk-leak.json'), false);

      const bSbomRes = await fetch(`${baseUrl}/api/asm/sbom`, { headers: { Authorization: `Bearer ${tenantBAdmin.token}` } });
      assert.equal(bSbomRes.status, 200);
      const bSbom = await bSbomRes.json();
      assert.ok(bSbom.totalTargets >= 1);

      // Verify Tenant A (both viewer and analyst) gets 403 or empty tenant-scoped results everywhere
      for (const actor of [
        { role: 'viewer', headers: hdrAViewer, token: tenantAViewer.token },
        { role: 'analyst', headers: hdrAAnalyst, token: tenantAAnalyst.token }
      ]) {
        const authOnly = { Authorization: `Bearer ${actor.token}` };

        const scanGet = await fetch(`${baseUrl}/api/scan/${tenantBScanId}`, { headers: authOnly });
        assert.equal(scanGet.status, 403, `${actor.role} GET /api/scan/:id must return 403`);

        const scanExport = await fetch(`${baseUrl}/api/scan/${tenantBScanId}/export`, { headers: authOnly });
        assert.equal(scanExport.status, 403, `${actor.role} GET /api/scan/:id/export must return 403`);

        const histListRes = await fetch(`${baseUrl}/api/history`, { headers: authOnly });
        assert.equal(histListRes.status, 200);
        const histList = await histListRes.json();
        assert.deepEqual(histList.history, [], `${actor.role} GET /api/history must be empty`);

        const histItemRes = await fetch(`${baseUrl}/api/history/${tenantBScanId}`, { headers: authOnly });
        assert.equal(histItemRes.status, 403, `${actor.role} GET /api/history/:id must return 403`);

        const diskLeakRes = await fetch(`${baseUrl}/api/history/scan-host-disk-leak.json`, { headers: authOnly });
        assert.equal(diskLeakRes.status, 404, `${actor.role} must not load host disk history in inMemory mode`);

        const sbomRes = await fetch(`${baseUrl}/api/asm/sbom`, { headers: authOnly });
        assert.equal(sbomRes.status, 200);
        const sbomData = await sbomRes.json();
        assert.equal(sbomData.totalTargets, 0, `${actor.role} SBOM must contain 0 tenant-b targets`);
        assert.equal(sbomData.totalComponents, 0, `${actor.role} SBOM must contain 0 tenant-b components`);
        assert.deepEqual(sbomData.targets, []);

        const tsListRes = await fetch(`${baseUrl}/api/target-systems`, { headers: authOnly });
        assert.equal(tsListRes.status, 200);
        assert.deepEqual((await tsListRes.json()).systems, [], `${actor.role} target-systems must be empty`);

        const tsGetRes = await fetch(`${baseUrl}/api/target-systems/${tenantBTargetSystemId}`, { headers: authOnly });
        assert.equal(tsGetRes.status, 403, `${actor.role} GET cross-tenant target system must be 403`);

        const tsCloneRes = await fetch(`${baseUrl}/api/target-systems/${tenantBTargetSystemId}/clone`, {
          method: 'POST',
          headers: actor.headers,
          body: JSON.stringify({ name: 'Hijacked Clone' })
        });
        assert.equal(tsCloneRes.status, 403, `${actor.role} clone cross-tenant target system must be 403`);

        const tsRunRes = await fetch(`${baseUrl}/api/target-systems/${tenantBTargetSystemId}/run`, {
          method: 'POST',
          headers: actor.headers,
          body: JSON.stringify({})
        });
        assert.equal(tsRunRes.status, 403, `${actor.role} run cross-tenant target system must be 403`);

        const varsRes = await fetch(`${baseUrl}/api/auth/variables`, { headers: authOnly });
        if (actor.role === 'viewer') {
          assert.equal(varsRes.status, 403, 'viewer GET /api/auth/variables must return 403');
        } else {
          assert.equal(varsRes.status, 200);
          const varsBody = await varsRes.json();
          assert.deepEqual(varsBody.variables, [], 'analyst GET /api/auth/variables must contain 0 tenant-b vars');
        }

        const seqListRes = await fetch(`${baseUrl}/api/auth/sequences`, { headers: authOnly });
        if (actor.role === 'viewer') {
          assert.equal(seqListRes.status, 403, 'viewer GET /api/auth/sequences must return 403');
        } else {
          assert.equal(seqListRes.status, 200);
          const seqListBody = await seqListRes.json();
          assert.deepEqual(seqListBody.sequences, [], 'analyst GET /api/auth/sequences must contain 0 tenant-b sequences');
          const seqOneRes = await fetch(`${baseUrl}/api/auth/sequences/${tenantBSequenceId}`, { headers: authOnly });
          assert.equal(seqOneRes.status, 403, 'analyst GET cross-tenant sequence must return 403');
        }

        const treeRes = await fetch(`${baseUrl}/api/findings/asset-tree`, { headers: authOnly });
        assert.equal(treeRes.status, 200);
        const treeBody = await treeRes.json();
        assert.equal(JSON.stringify(treeBody).includes('/tenant-b-app'), false, `${actor.role} asset-tree leaked tenant-b`);

        const treeByScanRes = await fetch(
          `${baseUrl}/api/findings/asset-tree?scanId=${encodeURIComponent(tenantBScanId)}`,
          { headers: authOnly }
        );
        assert.equal(treeByScanRes.status, 403, `${actor.role} asset-tree?scanId=<tenantB> must return 403`);

        const tasksRes = await fetch(`${baseUrl}/api/tasks`, { headers: authOnly });
        assert.equal(tasksRes.status, 200);
        const tasksData = await tasksRes.json();
        assert.deepEqual(tasksData.tasks || [], [], `${actor.role} tasks must not include tenant-b`);

        const assetsRes = await fetch(`${baseUrl}/api/assets`, { headers: authOnly });
        assert.equal(assetsRes.status, 200);
        const assetsData = await assetsRes.json();
        assert.deepEqual(assetsData.items || assetsData.assets || [], [], `${actor.role} assets must not include tenant-b`);

        const trafficRes = await fetch(`${baseUrl}/api/traffic`, { headers: authOnly });
        assert.equal(trafficRes.status, 200);
        const trafficData = await trafficRes.json();
        assert.deepEqual(trafficData.items || [], [], `${actor.role} traffic must not include tenant-b`);
      }

      // Cross-tenant macro-test isolation: viewer & analyst get 403 (lack vault:write); tenant-a admin never expands TENANT_B_API_KEY and gets 403 on cross-tenant sequenceId
      const viewerMacroRes = await fetch(`${baseUrl}/api/auth/macro-test`, {
        method: 'POST',
        headers: hdrAViewer,
        body: JSON.stringify({
          targetUrl: `${mockTarget.baseUrl}/macro-viewer-blocked`,
          allowPrivate: true
        })
      });
      assert.equal(viewerMacroRes.status, 403);

      const analystMacroRes = await fetch(`${baseUrl}/api/auth/macro-test`, {
        method: 'POST',
        headers: hdrAAnalyst,
        body: JSON.stringify({
          targetUrl: `${mockTarget.baseUrl}/macro-analyst-blocked`,
          allowPrivate: true
        })
      });
      assert.equal(analystMacroRes.status, 403);

      const reqCountBeforeAdminMacro = mockRequests.length;
      const adminVarLeakAttempt = await fetch(`${baseUrl}/api/auth/macro-test`, {
        method: 'POST',
        headers: hdrAAdmin,
        body: JSON.stringify({
          targetUrl: `${mockTarget.baseUrl}/macro-probe?secret={{VAR:TENANT_B_API_KEY}}`,
          allowPrivate: true
        })
      });
      // Request either blocked or sent without expanding Tenant B's secret value
      assert.ok([200, 400].includes(adminVarLeakAttempt.status));
      const newMacroRequests = mockRequests.slice(reqCountBeforeAdminMacro);
      for (const reqLog of newMacroRequests) {
        assert.equal(
          String(reqLog.url || '').includes(varSecretValue),
          false,
          'macro-test MUST NEVER expand another tenant system variable value'
        );
      }

      const adminCrossSeqMacro = await fetch(`${baseUrl}/api/auth/macro-test`, {
        method: 'POST',
        headers: hdrAAdmin,
        body: JSON.stringify({
          sequenceId: tenantBSequenceId,
          allowPrivate: true
        })
      });
      assert.equal(adminCrossSeqMacro.status, 403);

      // Tenant A admin also has isolated namespace and cannot overwrite/delete Tenant B variables or target systems
      const adminVarsA = await fetch(`${baseUrl}/api/auth/variables`, { headers: hdrAAdmin });
      assert.equal(adminVarsA.status, 200);
      assert.deepEqual((await adminVarsA.json()).variables, []);

      const delCrossVarRes = await fetch(`${baseUrl}/api/auth/variables/TENANT_B_API_KEY`, {
        method: 'DELETE',
        headers: hdrAAdmin
      });
      assert.equal(delCrossVarRes.status, 404);

      const putCrossTsRes = await fetch(`${baseUrl}/api/target-systems/${tenantBTargetSystemId}`, {
        method: 'PUT',
        headers: hdrAAdmin,
        body: JSON.stringify({ name: 'Hijacked Name' })
      });
      assert.equal(putCrossTsRes.status, 403);

      // Verify Tenant B's variable still exists intact after Tenant A's DELETE attempt
      const bVarsAfter = await fetch(`${baseUrl}/api/auth/variables`, { headers: hdrBAdmin });
      assert.equal(bVarsAfter.status, 200);
      assert.equal((await bVarsAfter.json()).variables.some(v => v.name === 'TENANT_B_API_KEY'), true);
    } finally {
      await close();
      await mockTarget.close();
      fs.rmSync(seededDiskHistoryDir, { recursive: true, force: true });
    }
  });

  test('CYCLE2-FINDING-1: disk-backed multi-tenant history, diff, report & SBOM filter strictly by tenantId', async () => {
    const tmpHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-cycle2-disk-hist-'));
    const authStore = new AuthRbacStore({
      tokenSecret: 'cycle2-finding1-disk-signing-secret-0123456789'
    });
    authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
    authStore.createOrg({ tenantId: 'tenant-b', name: 'Tenant B' });
    authStore.createUser({
      userId: 'ta-analyst',
      tenantId: 'tenant-a',
      email: 'analyst@tenanta.test',
      password: 'TenantAAnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'tb-admin',
      tenantId: 'tenant-b',
      email: 'admin@tenantb.test',
      password: 'TenantBAdminPassword!2026',
      role: 'admin'
    });

    const tenantBHistFile = 'scan-tenantb-disk-001.json';
    fs.writeFileSync(
      path.join(tmpHistoryDir, tenantBHistFile),
      JSON.stringify({
        id: tenantBHistFile,
        tenantId: 'tenant-b',
        timestamp: new Date().toISOString(),
        targets: ['https://persisted.tenantb.example/'],
        stacks: [{ name: 'jquery', version: '1.12.4', category: 'js-library' }],
        results: [
          {
            id: 'tb-f1',
            name: 'Persisted Secret Header Leak',
            severity: 'HIGH',
            status: 'VULNERABLE',
            url: 'https://persisted.tenantb.example/'
          }
        ],
        risk: { score: 80, level: 'HIGH' }
      })
    );

    const { baseUrl, close } = await startLiveAppServer({
      inMemory: false,
      historyDir: tmpHistoryDir,
      authStore,
      authEnabled: true
    });

    try {
      const loginAs = async (email, password) => {
        const res = await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });
        assert.equal(res.status, 200);
        return res.json();
      };

      const sessionA = await loginAs('analyst@tenanta.test', 'TenantAAnalystPassword!2026');
      const sessionB = await loginAs('admin@tenantb.test', 'TenantBAdminPassword!2026');
      const hdrA = { Authorization: `Bearer ${sessionA.token}`, 'Content-Type': 'application/json' };
      const hdrB = { Authorization: `Bearer ${sessionB.token}`, 'Content-Type': 'application/json' };

      const histARes = await fetch(`${baseUrl}/api/history`, { headers: { Authorization: `Bearer ${sessionA.token}` } });
      assert.equal(histARes.status, 200);
      assert.deepEqual((await histARes.json()).history, []);

      const histAItemRes = await fetch(`${baseUrl}/api/history/${tenantBHistFile}`, {
        headers: { Authorization: `Bearer ${sessionA.token}` }
      });
      assert.equal(histAItemRes.status, 404);

      const sbomARes = await fetch(`${baseUrl}/api/asm/sbom`, { headers: { Authorization: `Bearer ${sessionA.token}` } });
      assert.equal(sbomARes.status, 200);
      assert.equal((await sbomARes.json()).totalTargets, 0);

      const diffARes = await fetch(`${baseUrl}/api/diff`, {
        method: 'POST',
        headers: hdrA,
        body: JSON.stringify({ previousId: tenantBHistFile, currentId: tenantBHistFile })
      });
      assert.equal(diffARes.status, 404);

      const reportARes = await fetch(`${baseUrl}/api/report/html`, {
        method: 'POST',
        headers: hdrA,
        body: JSON.stringify({ historyId: tenantBHistFile })
      });
      assert.equal(reportARes.status, 404);

      // Tenant B CAN read its own disk-persisted history, report, and SBOM
      const histBRes = await fetch(`${baseUrl}/api/history`, { headers: hdrB });
      assert.equal(histBRes.status, 200);
      assert.equal((await histBRes.json()).history.some(h => h.id === tenantBHistFile), true);

      const reportBRes = await fetch(`${baseUrl}/api/report/html`, {
        method: 'POST',
        headers: hdrB,
        body: JSON.stringify({ historyId: tenantBHistFile })
      });
      assert.equal(reportBRes.status, 200);
      assert.ok((await reportBRes.json()).html.includes('html'));

      const sbomBRes = await fetch(`${baseUrl}/api/asm/sbom`, { headers: hdrB });
      assert.equal(sbomBRes.status, 200);
      assert.equal((await sbomBRes.json()).totalTargets, 1);
    } finally {
      await close();
      fs.rmSync(tmpHistoryDir, { recursive: true, force: true });
    }
  });

  test('CYCLE2-FINDING-5 Part 2: POST /api/issues/sync enforces post-DNS IP/CIDR scopeRules with 403 and 0 outbound requests', async () => {
    const authStore = new AuthRbacStore({
      tokenSecret: 'cycle2-finding5-signing-secret-0123456789'
    });
    authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
    authStore.createUser({
      userId: 'ta-analyst',
      tenantId: 'tenant-a',
      email: 'analyst@tenanta.test',
      password: 'TenantAAnalystPassword!2026',
      role: 'analyst'
    });

    let outboundCalls = 0;
    const { baseUrl, close } = await startLiveAppServer({
      authStore,
      authEnabled: true,
      allowPrivate: false,
      scopeRules: ['deny:198.51.100.0/24'],
      dnsResolver: async () => ['198.51.100.42'],
      fetcher: async () => {
        outboundCalls += 1;
        return {
          status: 200,
          ok: true,
          url: 'https://tracker.allowed.example/rest/api/3/search',
          headers: { 'content-type': 'application/json' },
          text: JSON.stringify({ issues: [] })
        };
      }
    });

    try {
      const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'analyst@tenanta.test',
          password: 'TenantAAnalystPassword!2026'
        })
      });
      assert.equal(loginRes.status, 200);
      const { token } = await loginRes.json();

      const syncRes = await fetch(`${baseUrl}/api/issues/sync`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          provider: 'jira',
          config: {
            baseUrl: 'https://tracker.allowed.example',
            projectKey: 'SEC',
            email: 'sec@example.com',
            apiToken: 'jira_secret_token_xyz'
          },
          findings: [
            {
              id: 'finding-1',
              name: 'SQL Injection',
              severity: 'HIGH',
              status: 'VULNERABLE',
              url: 'https://app.allowed.example/login'
            }
          ],
          dryRun: false
        })
      });
      assert.equal(syncRes.status, 403);
      assert.equal(outboundCalls, 0);
    } finally {
      await close();
    }
  });
});

describe('Cycle 3 FINDING-1: Admin RBAC Enforcement & Persisted Scan Tenant Ownership', () => {
  test('CYCLE3-FINDING-1 Part 1: global admin/host/LLM/guard/schedule routes reject analyst & viewer with 403 and allow admin', async () => {
    const tmpHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-cycle3-rbac-'));
    const authStore = new AuthRbacStore({
      tokenSecret: 'cycle3-finding1-rbac-signing-secret-0123456789'
    });
    authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
    authStore.createOrg({ tenantId: 'tenant-b', name: 'Tenant B' });
    authStore.createUser({
      userId: 'ta-viewer',
      tenantId: 'tenant-a',
      email: 'viewer@tenanta.test',
      password: 'TenantAViewerPassword!2026',
      role: 'viewer'
    });
    authStore.createUser({
      userId: 'ta-admin',
      tenantId: 'tenant-a',
      email: 'admin@tenanta.test',
      password: 'TenantAAdminPassword!2026',
      role: 'admin'
    });
    authStore.createUser({
      userId: 'tb-analyst',
      tenantId: 'tenant-b',
      email: 'analyst@tenantb.test',
      password: 'TenantBAnalystPassword!2026',
      role: 'analyst'
    });

    const { server, baseUrl, close } = await startLiveAppServer({
      inMemory: true,
      historyDir: tmpHistoryDir,
      authStore,
      authEnabled: true,
      allowPrivate: false
    });

    try {
      const loginAs = async (email, password) => {
        const res = await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });
        assert.equal(res.status, 200);
        return res.json();
      };

      const viewerSession = await loginAs('viewer@tenanta.test', 'TenantAViewerPassword!2026');
      const analystSession = await loginAs('analyst@tenantb.test', 'TenantBAnalystPassword!2026');
      const adminSession = await loginAs('admin@tenanta.test', 'TenantAAdminPassword!2026');

      const hdrViewer = { Authorization: `Bearer ${viewerSession.token}`, 'Content-Type': 'application/json' };
      const hdrAnalyst = { Authorization: `Bearer ${analystSession.token}`, 'Content-Type': 'application/json' };
      const hdrAdmin = { Authorization: `Bearer ${adminSession.token}`, 'Content-Type': 'application/json' };

      // 1. Analyst (tenant-b) MUST receive 403 on all global server/host/LLM/guard/schedule/vault-write routes
      assert.equal(
        (await fetch(`${baseUrl}/api/guard/settings`, {
          method: 'PUT',
          headers: hdrAnalyst,
          body: JSON.stringify({ noiseProfile: 'quiet', scopeRules: [{ ruleType: 'domain', pattern: 'evil.example', action: 'allow' }] })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/guard/settings`, { headers: { Authorization: `Bearer ${analystSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/llm/profiles`, {
          method: 'POST',
          headers: hdrAnalyst,
          body: JSON.stringify({ id: 'unauth-llm', provider: 'openai', model: 'gpt-4o-mini', apiKey: 'sk-test-1234' })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/llm/pool`, { headers: { Authorization: `Bearer ${analystSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/checks/scaffold`, {
          method: 'POST',
          headers: hdrAnalyst,
          body: JSON.stringify({ name: 'unauth-scaffold-check', dryRun: true })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/cves/labs/scaffold`, {
          method: 'POST',
          headers: hdrAnalyst,
          body: JSON.stringify({ cveId: 'CVE-2026-999991', title: 'Unauthorized Lab' })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/cves/db-sync/schedule`, {
          method: 'PUT',
          headers: hdrAnalyst,
          body: JSON.stringify({ enabled: true, interval: 'daily' })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/cves/db-sync/schedule`, {
          method: 'POST',
          headers: hdrAnalyst,
          body: JSON.stringify({ enabled: true, interval: 'daily' })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/system/pc-audit`, { headers: { Authorization: `Bearer ${analystSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/system/doctor`, { headers: { Authorization: `Bearer ${analystSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/system/doctor`, { method: 'POST', headers: hdrAnalyst })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/llm/posture-check`, {
          method: 'POST',
          headers: hdrAnalyst,
          body: JSON.stringify({ mockResponses: {} })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/auth/macro-test`, {
          method: 'POST',
          headers: hdrAnalyst,
          body: JSON.stringify({ html: '<input type="hidden" name="_csrf" value="abc123">' })
        })).status,
        403
      );

      // Verify analyst's 403 attempts did NOT mutate server-wide guard settings or LLM pool
      assert.deepEqual(server.context.getScopeRules(), []);
      assert.equal(server.context.getNoiseGovernor().profile, 'balanced');
      assert.equal(server.context.llmPool.getProfile('unauth-llm'), null);

      // 2. Viewer (tenant-a) MUST receive 403 on host/LLM/guard read routes
      assert.equal(
        (await fetch(`${baseUrl}/api/system/pc-audit`, { headers: { Authorization: `Bearer ${viewerSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/llm/pool`, { headers: { Authorization: `Bearer ${viewerSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/guard/settings`, { headers: { Authorization: `Bearer ${viewerSession.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl}/api/system/doctor`, { headers: { Authorization: `Bearer ${viewerSession.token}` } })).status,
        403
      );

      // 3. Admin MUST still succeed (200) across authorized admin & vault:write endpoints
      const adminGuardGet = await fetch(`${baseUrl}/api/guard/settings`, { headers: { Authorization: `Bearer ${adminSession.token}` } });
      assert.equal(adminGuardGet.status, 200);

      const adminGuardPut = await fetch(`${baseUrl}/api/guard/settings`, {
        method: 'PUT',
        headers: hdrAdmin,
        body: JSON.stringify({ noiseProfile: 'quiet' })
      });
      assert.equal(adminGuardPut.status, 200);
      assert.equal((await adminGuardPut.json()).noiseProfile, 'quiet');

      const adminLlmPool = await fetch(`${baseUrl}/api/llm/pool`, { headers: { Authorization: `Bearer ${adminSession.token}` } });
      assert.equal(adminLlmPool.status, 200);

      const adminLlmUpsert = await fetch(`${baseUrl}/api/llm/profiles`, {
        method: 'POST',
        headers: hdrAdmin,
        body: JSON.stringify({ id: 'admin-profile-1', provider: 'openai', model: 'gpt-4o-mini', apiKey: 'sk-admin-test-1234' })
      });
      assert.equal(adminLlmUpsert.status, 200);

      const adminLlmReset = await fetch(`${baseUrl}/api/llm/profiles/admin-profile-1/reset`, {
        method: 'POST',
        headers: hdrAdmin
      });
      assert.equal(adminLlmReset.status, 200);

      const adminLlmDelete = await fetch(`${baseUrl}/api/llm/profiles/admin-profile-1`, {
        method: 'DELETE',
        headers: hdrAdmin
      });
      assert.equal(adminLlmDelete.status, 200);

      const adminScaffoldDry = await fetch(`${baseUrl}/api/checks/scaffold`, {
        method: 'POST',
        headers: hdrAdmin,
        body: JSON.stringify({ name: 'cycle3-admin-dryrun-check', dryRun: true })
      });
      assert.equal(adminScaffoldDry.status, 200);

      const adminCveLabCurated = await fetch(`${baseUrl}/api/cves/labs/scaffold`, {
        method: 'POST',
        headers: hdrAdmin,
        body: JSON.stringify({ cveId: 'CVE-2025-29927', overwrite: true })
      });
      assert.equal(adminCveLabCurated.status, 409, 'Admin reaches handler (not 403), curated lab overwrite stays 409');

      const adminSyncSched = await fetch(`${baseUrl}/api/cves/db-sync/schedule`, {
        method: 'PUT',
        headers: hdrAdmin,
        body: JSON.stringify({ enabled: true, interval: 'daily' })
      });
      assert.equal(adminSyncSched.status, 200);
      assert.equal((await adminSyncSched.json()).state.schedule.enabled, true);

      const adminDoctorGet = await fetch(`${baseUrl}/api/system/doctor`, { headers: { Authorization: `Bearer ${adminSession.token}` } });
      assert.equal(adminDoctorGet.status, 200);

      const adminPcAudit = await fetch(`${baseUrl}/api/system/pc-audit`, { headers: { Authorization: `Bearer ${adminSession.token}` } });
      assert.equal(adminPcAudit.status, 200);

      const adminPosture = await fetch(`${baseUrl}/api/llm/posture-check`, {
        method: 'POST',
        headers: hdrAdmin,
        body: JSON.stringify({ mockResponses: {} })
      });
      assert.equal(adminPosture.status, 200);

      const adminMacro = await fetch(`${baseUrl}/api/auth/macro-test`, {
        method: 'POST',
        headers: hdrAdmin,
        body: JSON.stringify({ html: '<input type="hidden" name="_csrf" value="admin_csrf_tok">' })
      });
      assert.equal(adminMacro.status, 200);
    } finally {
      await close();
      fs.rmSync(tmpHistoryDir, { recursive: true, force: true });
    }
  });

  test('CYCLE3-FINDING-1 Part 2: executeScanJob persists task, finding, and snapshot tenant ownership across server restarts', async () => {
    const tmpHistoryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-cycle3-persist-'));
    const mockTarget = await startMockHttpServer((_req, res) => {
      // Missing X-Frame-Options and CSP -> triggers deterministic SUSPICIOUS clickjacking finding with trafficId
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body><h1>Tenant B Portal</h1></body></html>');
    });

    const authStore = new AuthRbacStore({
      tokenSecret: 'cycle3-finding1-persist-signing-secret-0123456789'
    });
    authStore.createOrg({ tenantId: 'tenant-a', name: 'Tenant A' });
    authStore.createOrg({ tenantId: 'tenant-b', name: 'Tenant B' });
    authStore.createUser({
      userId: 'ta-analyst',
      tenantId: 'tenant-a',
      email: 'analyst@tenanta.test',
      password: 'TenantAAnalystPassword!2026',
      role: 'analyst'
    });
    authStore.createUser({
      userId: 'tb-analyst',
      tenantId: 'tenant-b',
      email: 'analyst@tenantb.test',
      password: 'TenantBAnalystPassword!2026',
      role: 'analyst'
    });

    const server1 = createAppServer({
      inMemory: false,
      historyDir: tmpHistoryDir,
      enableScheduler: false,
      authStore,
      authEnabled: true,
      allowPrivate: true,
      dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
    });

    await new Promise((resolve, reject) => {
      server1.once('error', reject);
      server1.listen(0, '127.0.0.1', resolve);
    });
    const baseUrl1 = `http://127.0.0.1:${server1.address().port}`;

    let scanId;
    let findingKey;
    let capturedSnapshotId;
    let ingestedNodeId;

    try {
      const login1 = async (email, password) => {
        const r = await fetch(`${baseUrl1}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });
        assert.equal(r.status, 200);
        return r.json();
      };

      const tenantB = await login1('analyst@tenantb.test', 'TenantBAnalystPassword!2026');
      const hdrB = { Authorization: `Bearer ${tenantB.token}`, 'Content-Type': 'application/json' };

      const scanRes = await fetch(`${baseUrl1}/api/scan`, {
        method: 'POST',
        headers: hdrB,
        body: JSON.stringify({
          target: mockTarget.baseUrl,
          checks: ['clickjacking'],
          maxDepth: 0,
          noHistory: true,
          allowPrivate: true
        })
      });
      assert.equal(scanRes.status, 202);
      ({ scanId } = await scanRes.json());

      let jobState = null;
      for (let i = 0; i < 120; i += 1) {
        const pollRes = await fetch(`${baseUrl1}/api/scan/${scanId}`, {
          headers: { Authorization: `Bearer ${tenantB.token}` }
        });
        assert.equal(pollRes.status, 200);
        jobState = await pollRes.json();
        if (jobState.status === 'completed' || jobState.status === 'failed') break;
        await new Promise(r => setTimeout(r, 25));
      }
      assert.equal(jobState?.status, 'completed');
      assert.ok(Array.isArray(jobState.result?.results) && jobState.result.results.length >= 1);

      const firstFinding = jobState.result.results[0];
      assert.equal(firstFinding.checkId, 'clickjacking');
      assert.ok(firstFinding.trafficId, 'Expected clickjacking check to capture trafficId');
      findingKey = `${firstFinding.checkId}::${firstFinding.target}`;

      const evRes = await fetch(`${baseUrl1}/api/findings/${encodeURIComponent(findingKey)}/evidence`, {
        headers: { Authorization: `Bearer ${tenantB.token}` }
      });
      assert.equal(evRes.status, 200);
      const evJson = await evRes.json();
      assert.ok(Array.isArray(evJson.bindings) && evJson.bindings.length >= 1, 'Expected evidence snapshot bound to finding');
      capturedSnapshotId = evJson.bindings[0].snapshotId;
      assert.ok(capturedSnapshotId);

      // Verify tenant-ownership.json persisted task, finding, and snapshot ownership to disk
      const ownershipPath = path.join(tmpHistoryDir, 'tenant-ownership.json');
      assert.equal(fs.existsSync(ownershipPath), true);
      const ownershipDisk = JSON.parse(fs.readFileSync(ownershipPath, 'utf8'));
      assert.equal(ownershipDisk.tasks[`scan_${scanId}`], 'tenant-b');
      assert.equal(ownershipDisk.findings[findingKey], 'tenant-b');
      assert.equal(ownershipDisk.snapshots[capturedSnapshotId], 'tenant-b');

      const ingestedNodes = server1.context.graphStore.listNodes(`scan_${scanId}`, { node_type: 'finding' });
      assert.ok(ingestedNodes.length >= 1);
      ingestedNodeId = ingestedNodes[0].id;
      assert.equal(ownershipDisk.findings[ingestedNodeId], 'tenant-b');
    } finally {
      server1.closeAllConnections?.();
      await new Promise(resolve => server1.close(resolve));
    }

    // Restart server cleanly from same disk historyDir (jobs Map is empty after restart)
    const server2 = createAppServer({
      inMemory: false,
      historyDir: tmpHistoryDir,
      enableScheduler: false,
      authStore,
      authEnabled: true,
      allowPrivate: true,
      dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
    });

    await new Promise((resolve, reject) => {
      server2.once('error', reject);
      server2.listen(0, '127.0.0.1', resolve);
    });
    const baseUrl2 = `http://127.0.0.1:${server2.address().port}`;

    try {
      const login2 = async (email, password) => {
        const r = await fetch(`${baseUrl2}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password })
        });
        assert.equal(r.status, 200);
        return r.json();
      };

      const tenantA = await login2('analyst@tenanta.test', 'TenantAAnalystPassword!2026');
      const tenantB = await login2('analyst@tenantb.test', 'TenantBAnalystPassword!2026');
      const hdrA = { Authorization: `Bearer ${tenantA.token}`, 'Content-Type': 'application/json' };
      const hdrB = { Authorization: `Bearer ${tenantB.token}`, 'Content-Type': 'application/json' };

      // Tenant A MUST be blocked (403) across tasks, findings, and snapshots after restart
      assert.equal(
        (await fetch(`${baseUrl2}/api/tasks/${encodeURIComponent(`scan_${scanId}`)}`, { headers: { Authorization: `Bearer ${tenantA.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl2}/api/findings/${encodeURIComponent(findingKey)}/evidence`, { headers: { Authorization: `Bearer ${tenantA.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl2}/api/findings/${encodeURIComponent(ingestedNodeId)}/evidence`, { headers: { Authorization: `Bearer ${tenantA.token}` } })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl2}/api/findings/${encodeURIComponent(findingKey)}/verify`, {
          method: 'POST',
          headers: hdrA,
          body: JSON.stringify({ poeLevel: 3, evidenceQuotes: ['X-Frame-Options'] })
        })).status,
        403
      );
      assert.equal(
        (await fetch(`${baseUrl2}/api/findings/tenant-a-custom-finding/evidence`, {
          method: 'POST',
          headers: hdrA,
          body: JSON.stringify({ snapshotId: capturedSnapshotId, role: 'proof', quote: 'cross-tenant-snap' })
        })).status,
        403
      );

      // Tenant B STILL accesses its persisted task and finding evidence after restart (200)
      const taskBRes = await fetch(`${baseUrl2}/api/tasks/${encodeURIComponent(`scan_${scanId}`)}`, {
        headers: { Authorization: `Bearer ${tenantB.token}` }
      });
      assert.equal(taskBRes.status, 200);

      const evBRes = await fetch(`${baseUrl2}/api/findings/${encodeURIComponent(findingKey)}/evidence`, {
        headers: { Authorization: `Bearer ${tenantB.token}` }
      });
      assert.equal(evBRes.status, 200);
      const evBJson = await evBRes.json();
      assert.ok(evBJson.bindings.some(b => b.snapshotId === capturedSnapshotId));

      const evBNodeRes = await fetch(`${baseUrl2}/api/findings/${encodeURIComponent(ingestedNodeId)}/evidence`, {
        headers: { Authorization: `Bearer ${tenantB.token}` }
      });
      assert.equal(evBNodeRes.status, 200);

      // Tenant B can still verify its own finding after restart
      const verifyBRes = await fetch(`${baseUrl2}/api/findings/${encodeURIComponent(findingKey)}/verify`, {
        method: 'POST',
        headers: hdrB,
        body: JSON.stringify({ poeLevel: 3, evidenceQuotes: ['XFO=missing'] })
      });
      assert.equal(verifyBRes.status, 200);
    } finally {
      server2.closeAllConnections?.();
      await new Promise(resolve => server2.close(resolve));
      await mockTarget.close();
      fs.rmSync(tmpHistoryDir, { recursive: true, force: true });
    }
  });
});
