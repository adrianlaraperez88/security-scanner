import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import {
  EasmError,
  MAX_SNAPSHOT_BYTES,
  validateRootDomain,
  discoverSubdomainsViaCt,
  buildAssetInventory,
  diffAssetInventories,
  saveEasmSnapshot,
  loadLatestEasmSnapshot
} from '../../core/easm-monitor.js';

import {
  computeExecutiveMetrics,
  renderExecutiveHtmlReport
} from '../../core/executive-report.js';

test('easm-monitor: validateRootDomain accepts valid domains and rejects unsafe inputs', () => {
  assert.equal(validateRootDomain('Example.COM'), 'example.com');
  assert.equal(validateRootDomain('  api.sub-domain.example.co.uk  '), 'api.sub-domain.example.co.uk');
  assert.equal(validateRootDomain('xn--bcher-kva.example'), 'xn--bcher-kva.example');

  const invalidInputs = [
    '',
    '   ',
    null,
    undefined,
    '127.0.0.1',
    '192.168.1.10',
    '::1',
    '[::1]',
    '*.example.com',
    'https://example.com',
    'http://example.com/path',
    'example.com/admin',
    '../evil',
    'foo..example.com',
    'example.com\n',
    'example\x00.com',
    'localhost',
    'api.localhost',
    'db.internal',
    'printer.local',
    'singlelabel',
    '123.456',
    `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(60)}.example.com` // > 253 chars
  ];

  for (const bad of invalidInputs) {
    assert.throws(
      () => validateRootDomain(bad),
      err => err instanceof EasmError && err.statusCode === 400,
      `Expected EasmError(400) for invalid domain: ${String(bad)}`
    );
  }
});

test('easm-monitor: discoverSubdomainsViaCt filters strictly, strips wildcards, caps maxAssets, and blocks SSRF/redirects/oversized payloads', async () => {
  const ctPayload = [
    { name_value: '*.api.example.com\nadmin.example.com\nexample.com', common_name: 'api.example.com' },
    { name_value: 'evil.com\nnotexample.com\nfoo.attacker.example.com.evil.org', common_name: 'evil.org' },
    { name_value: 'staging.example.com\nstaging.example.com', common_name: '*.staging.example.com' }
  ];

  const mockFetcher = async (url, init) => {
    assert.equal(init.redirect, 'manual');
    assert.ok(url.startsWith('https://crt.sh/'));
    return new Response(JSON.stringify(ctPayload), {
      status: 200,
      headers: { 'content-type': 'application/json' }
    });
  };

  const res = await discoverSubdomainsViaCt('example.com', { fetcher: mockFetcher });
  assert.equal(res.domain, 'example.com');
  assert.deepEqual(res.subdomains, [
    'admin.example.com',
    'api.example.com',
    'example.com',
    'staging.example.com'
  ]);
  assert.equal(res.truncated, false);

  // maxAssets capping
  const capped = await discoverSubdomainsViaCt('example.com', { fetcher: mockFetcher, maxAssets: 2 });
  assert.equal(capped.subdomains.length, 2);
  assert.equal(capped.totalDiscovered, 4);
  assert.equal(capped.truncated, true);

  // Block SSRF endpoint URLs (IP literal / metadata / http)
  await assert.rejects(
    () => discoverSubdomainsViaCt('example.com', {
      endpoint: 'http://169.254.169.254/latest/meta-data',
      fetcher: mockFetcher
    }),
    err => err instanceof EasmError && err.statusCode === 403
  );

  // Block DNS rebinding to private IP via dnsResolver
  await assert.rejects(
    () => discoverSubdomainsViaCt('example.com', {
      fetcher: mockFetcher,
      dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
    }),
    err => err instanceof EasmError && err.statusCode === 403
  );

  // Block HTTP 302 redirects
  await assert.rejects(
    () => discoverSubdomainsViaCt('example.com', {
      fetcher: async () => ({
        status: 302,
        ok: false,
        headers: new Headers({ location: 'http://127.0.0.1/' })
      })
    }),
    err => err instanceof EasmError && err.statusCode === 403 && err.code === 'SSRF_REDIRECT_BLOCKED'
  );

  // Block payloads exceeding 5 MiB cap
  await assert.rejects(
    () => discoverSubdomainsViaCt('example.com', {
      fetcher: async () => new Response('[]', {
        status: 200,
        headers: { 'content-length': String(6 * 1024 * 1024) }
      })
    }),
    err => err instanceof EasmError && err.statusCode === 413
  );
});

test('easm-monitor: buildAssetInventory, diffAssetInventories, and atomic snapshot persistence', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-easm-test-'));
  try {
    const baselineInv = await buildAssetInventory('example.com', {
      subdomains: ['www.example.com', 'api.example.com', 'old.example.com'],
      capturedAt: '2026-11-01T00:00:00.000Z',
      dnsResolver: {
        resolve4: async host => {
          if (host === 'www.example.com') return ['93.184.216.34'];
          if (host === 'api.example.com') return ['93.184.216.35'];
          throw new Error('ENOTFOUND');
        },
        resolve6: async () => []
      },
      metadataByHost: {
        'www.example.com': {
          ports: [443],
          tlsIssuer: 'DigiCert',
          tlsExpiresAt: '2027-01-01T00:00:00Z',
          services: ['https']
        },
        'api.example.com': {
          ports: [443],
          tlsIssuer: 'Let\'s Encrypt',
          tlsExpiresAt: '2027-02-01T00:00:00Z',
          services: ['https']
        }
      }
    });

    assert.equal(baselineInv.summary.totalAssets, 3);
    assert.equal(baselineInv.summary.aliveCount, 2);
    assert.equal(baselineInv.summary.danglingCount, 1);

    const savedPath = saveEasmSnapshot(baselineInv, { baseDir: tmpDir });
    assert.ok(fs.existsSync(savedPath));
    const loadedBaseline = loadLatestEasmSnapshot('example.com', { baseDir: tmpDir });
    assert.deepEqual(loadedBaseline, baselineInv);

    // Current inventory introduces staging subdomain, exposes 5432 & 6379, changes TLS issuer, and removes old.example.com
    const currentInv = await buildAssetInventory('example.com', {
      subdomains: ['www.example.com', 'api.example.com', 'staging.example.com'],
      capturedAt: '2026-11-15T00:00:00.000Z',
      dnsResolver: {
        resolve4: async host => {
          if (host === 'www.example.com') return ['93.184.216.34'];
          if (host === 'api.example.com') return ['93.184.216.35'];
          if (host === 'staging.example.com') return ['93.184.216.40'];
          throw new Error('ENOTFOUND');
        },
        resolve6: async () => []
      },
      metadataByHost: {
        'www.example.com': {
          ports: [443],
          tlsIssuer: 'ZeroSSL',
          tlsExpiresAt: '2027-05-01T00:00:00Z',
          services: ['https']
        },
        'api.example.com': {
          ports: [443, 5432],
          tlsIssuer: 'Let\'s Encrypt',
          tlsExpiresAt: '2027-02-01T00:00:00Z',
          services: ['https', 'postgresql']
        },
        'staging.example.com': {
          ports: [443, 6379],
          tlsIssuer: 'Self-Signed',
          services: ['https', 'redis']
        }
      }
    });

    saveEasmSnapshot(currentInv, { baseDir: tmpDir });
    const latest = loadLatestEasmSnapshot('example.com', { baseDir: tmpDir });
    assert.equal(latest.capturedAt, '2026-11-15T00:00:00.000Z');

    const diff = diffAssetInventories(currentInv, loadedBaseline);
    assert.equal(diff.hasDrift, true);
    assert.equal(diff.addedAssets.length, 1);
    assert.equal(diff.addedAssets[0].host, 'staging.example.com');
    assert.equal(diff.removedAssets.length, 1);
    assert.equal(diff.removedAssets[0].host, 'old.example.com');
    assert.equal(diff.tlsChanges.length, 1);
    assert.equal(diff.tlsChanges[0].previousIssuer, 'DigiCert');
    assert.equal(diff.tlsChanges[0].currentIssuer, 'ZeroSSL');

    const highAlerts = diff.alerts.filter(a => a.severity === 'HIGH');
    assert.ok(highAlerts.some(a => a.type === 'NEW_SENSITIVE_SUBDOMAIN' && a.host === 'staging.example.com'));
    assert.ok(highAlerts.some(a => a.type === 'NEW_SENSITIVE_PORT_EXPOSED' && a.host === 'api.example.com' && a.ports.includes(5432)));
    assert.ok(highAlerts.some(a => a.type === 'NEW_SENSITIVE_PORT_EXPOSED' && a.host === 'staging.example.com' && a.ports.includes(6379)));
    assert.ok(diff.riskScoreDelta > 0);

    // Path traversal blocked in snapshot save/load
    assert.throws(
      () => loadLatestEasmSnapshot('../evil', { baseDir: tmpDir }),
      err => err instanceof EasmError && err.statusCode === 400
    );
    assert.throws(
      () => saveEasmSnapshot({ domain: '../evil', assets: [] }, { baseDir: tmpDir }),
      err => err instanceof EasmError && err.statusCode === 400
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('executive-report: computeExecutiveMetrics computes riskTrend, MTTR, SLA breaches, and compliance readiness', () => {
  const scanHistory = [
    {
      timestamp: '2026-11-01T00:00:00.000Z',
      targets: ['https://app.example.com'],
      stacks: ['Node.js / Express'],
      results: [
        {
          checkId: 'sqli-check',
          name: 'SQL Injection',
          target: 'https://app.example.com/login',
          status: 'VULNERABLE',
          severity: 'CRITICAL',
          cwe: 'CWE-89',
          cveIds: ['CVE-2026-0001']
        },
        {
          checkId: 'jwt-security',
          name: 'Weak JWT Signing',
          target: 'https://app.example.com/api',
          status: 'VULNERABLE',
          severity: 'HIGH',
          cwe: 'CWE-347'
        },
        {
          checkId: 'security-headers',
          name: 'Missing CSP Header',
          target: 'https://app.example.com/',
          status: 'SUSPICIOUS',
          severity: 'MEDIUM',
          cwe: 'CWE-16'
        }
      ]
    },
    {
      timestamp: '2026-11-03T00:00:00.000Z',
      targets: ['https://app.example.com'],
      stacks: ['Node.js / Express'],
      results: [
        {
          checkId: 'sqli-check',
          name: 'SQL Injection',
          target: 'https://app.example.com/login',
          status: 'SAFE',
          severity: 'CRITICAL',
          cwe: 'CWE-89'
        },
        {
          checkId: 'jwt-security',
          name: 'Weak JWT Signing',
          target: 'https://app.example.com/api',
          status: 'VULNERABLE',
          severity: 'HIGH',
          cwe: 'CWE-347'
        },
        {
          checkId: 'security-headers',
          name: 'Missing CSP Header',
          target: 'https://app.example.com/',
          status: 'SUSPICIOUS',
          severity: 'MEDIUM',
          cwe: 'CWE-16'
        }
      ]
    },
    {
      timestamp: '2026-11-11T00:00:00.000Z',
      targets: ['https://app.example.com'],
      stacks: ['Node.js / Express'],
      results: [
        {
          checkId: 'sqli-check',
          name: 'SQL Injection',
          target: 'https://app.example.com/login',
          status: 'SAFE',
          severity: 'CRITICAL',
          cwe: 'CWE-89'
        },
        {
          checkId: 'jwt-security',
          name: 'Weak JWT Signing',
          target: 'https://app.example.com/api',
          status: 'VULNERABLE',
          severity: 'HIGH',
          cwe: 'CWE-347'
        },
        {
          checkId: 'security-headers',
          name: 'Missing CSP Header',
          target: 'https://app.example.com/',
          status: 'SUSPICIOUS',
          severity: 'MEDIUM',
          cwe: 'CWE-16'
        }
      ]
    }
  ];

  const metrics = computeExecutiveMetrics(scanHistory);
  assert.equal(metrics.totalScans, 3);
  assert.equal(metrics.uniqueTargets, 1);
  assert.equal(metrics.riskTrend, 'IMPROVING');
  assert.equal(metrics.trendSeries.length, 3);
  assert.equal(metrics.openBySeverity.CRITICAL, 0);
  assert.equal(metrics.openBySeverity.HIGH, 1);
  assert.equal(metrics.openBySeverity.MEDIUM, 1);

  // sqli-check opened Nov 1, fixed Nov 3 => 48 hours MTTR
  assert.equal(metrics.mttrHoursBySeverity.CRITICAL, 48);
  assert.equal(metrics.mttrHoursBySeverity.HIGH, null);

  // jwt-security HIGH persisted 10 days (Nov 1 -> Nov 11) > 7d SLA => breach!
  // security-headers MEDIUM persisted 10 days <= 30d SLA => compliant!
  assert.equal(metrics.slaBreaches.length, 1);
  assert.equal(metrics.slaBreaches[0].checkId, 'jwt-security');
  assert.equal(metrics.slaBreaches[0].overdueDays, 3);
  assert.equal(metrics.slaCompliancePct, 50);

  // Compliance readiness covers all 5 frameworks
  const fwNames = metrics.complianceReadiness.frameworks.map(f => f.framework);
  assert.deepEqual(fwNames, ['PCI-DSS v4.0', 'ISO 27001:2022', 'SOC 2', 'HIPAA', 'NIST SP 800-53']);
  assert.ok(metrics.complianceReadiness.overallReadinessPct > 0 && metrics.complianceReadiness.overallReadinessPct < 100);
  assert.ok(metrics.topRecurringChecks.length >= 2);
  const ecoNames = metrics.topVulnerableEcosystems.map(e => e.ecosystem);
  assert.ok(ecoNames.includes('Auth / Identity'));
  assert.ok(ecoNames.includes('Node.js / Express'));
});

test('executive-report: renderExecutiveHtmlReport enforces strict /web-standards and XSS escaping', () => {
  const xssPayload = '<script>alert(1)</script>';
  const metrics = computeExecutiveMetrics([
    {
      timestamp: '2026-11-01T00:00:00.000Z',
      targets: [`https://app.example.com/?q=${xssPayload}`],
      results: [
        {
          checkId: `xss-${xssPayload}`,
          name: `Reflected XSS ${xssPayload}`,
          title: `XSS Finding ${xssPayload}`,
          target: `https://app.example.com/?q=${xssPayload}`,
          status: 'VULNERABLE',
          severity: 'CRITICAL',
          cwe: 'CWE-79',
          cve: `CVE-2026-${xssPayload}`
        }
      ]
    },
    {
      timestamp: '2026-11-10T00:00:00.000Z',
      targets: [`https://app.example.com/?q=${xssPayload}`],
      results: [
        {
          checkId: `xss-${xssPayload}`,
          name: `Reflected XSS ${xssPayload}`,
          title: `XSS Finding ${xssPayload}`,
          target: `https://app.example.com/?q=${xssPayload}`,
          status: 'VULNERABLE',
          severity: 'CRITICAL',
          cwe: 'CWE-79',
          cve: `CVE-2026-${xssPayload}`
        }
      ]
    }
  ]);

  const html = renderExecutiveHtmlReport(metrics, {
    orgName: `Acme Corp ${xssPayload}`
  });

  // Strict /web-standards checks
  assert.match(html, /^<!DOCTYPE html>/i);
  assert.match(html, /<html lang="en">/);
  assert.match(html, /<meta charset="UTF-8">/);
  assert.match(html, /<meta name="viewport" content="width=device-width, initial-scale=1\.0">/);
  assert.equal(/style\s*=/i.test(html), false, 'Must have ZERO inline style= attributes');
  assert.equal(/@media\s*\(\s*max-width/i.test(html), false, 'Must have ZERO @media (max-width queries');
  assert.ok(html.includes('color-scheme: light;'));
  assert.ok(html.includes('--color-primary: #2563eb;'));
  assert.ok(html.includes('@media (min-width: 640px)'));
  assert.ok(html.includes('@media (min-width: 1024px)'));
  assert.ok(html.includes('@media print'));
  assert.ok(html.includes('<header class="report-header">'));
  assert.ok(html.includes('<main id="main-content"'));
  assert.ok(html.includes('<footer class="report-footer">'));

  // Single <h1>
  const h1Matches = html.match(/<h1\b/gi) || [];
  assert.equal(h1Matches.length, 1);

  // XSS escaping verification
  assert.equal(html.includes(xssPayload), false, 'Raw XSS payload must never appear unescaped in HTML');
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
});

test('FINDING-8: easm-monitor discoverSubdomainsViaCt uses pinnedDialer / dialPinnedSourceIpRequest when no custom fetcher is supplied and never calls globalThis.fetch', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error('globalThis.fetch must not be called when using pinned IP dialing');
  };

  try {
    const dialCalls = [];
    const resPinned = await discoverSubdomainsViaCt('example.com', {
      dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
      pinnedDialer: async (url, opts) => {
        dialCalls.push({ url, opts });
        assert.deepEqual(opts.resolvedIps, ['93.184.216.34']);
        assert.equal(opts.pinnedIp, '93.184.216.34');
        assert.equal(opts.tlsRejectUnauthorized, true);
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          text: JSON.stringify([{ name_value: 'api.example.com\nadmin.example.com' }])
        };
      }
    });
    assert.equal(dialCalls.length, 1);
    assert.deepEqual(resPinned.subdomains, ['admin.example.com', 'api.example.com']);

    // Even when fetcher: globalThis.fetch is passed explicitly, pinnedDialer is used instead of globalThis.fetch
    const resExplicitGlobal = await discoverSubdomainsViaCt('example.com', {
      fetcher: globalThis.fetch,
      dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
      pinnedDialer: async (_url, opts) => {
        assert.deepEqual(opts.resolvedIps, ['93.184.216.34']);
        return { status: 200, headers: {}, text: '[]' };
      }
    });
    assert.deepEqual(resExplicitGlobal.subdomains, []);

    // Live dialPinnedSourceIpRequest against local HTTP server (no fetcher, no pinnedDialer)
    let mode = 'ok';
    let observedHost = '';
    const server = http.createServer((req, res) => {
      observedHost = req.headers.host || '';
      if (mode === 'redirect') {
        res.writeHead(302, { Location: 'http://169.254.169.254/' });
        res.end();
        return;
      }
      if (mode === 'oversized') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify([{ name_value: `${'a'.repeat(4096)}.example.com` }]));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([{ name_value: 'portal.example.com' }]));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
      const endpoint = `http://ct-pinned.local:${port}/?q=example.com`;
      const liveRes = await discoverSubdomainsViaCt('example.com', {
        endpoint,
        allowPrivate: true,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
      });
      assert.equal(observedHost, `ct-pinned.local:${port}`);
      assert.deepEqual(liveRes.subdomains, ['portal.example.com']);

      mode = 'redirect';
      await assert.rejects(
        () => discoverSubdomainsViaCt('example.com', {
          endpoint,
          allowPrivate: true,
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
        }),
        err => err instanceof EasmError && err.statusCode === 403 && err.code === 'SSRF_REDIRECT_BLOCKED'
      );

      mode = 'oversized';
      await assert.rejects(
        () => discoverSubdomainsViaCt('example.com', {
          endpoint,
          allowPrivate: true,
          maxBytes: 1024,
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }]
        }),
        err => err instanceof EasmError && err.statusCode === 413 && err.code === 'PAYLOAD_TOO_LARGE'
      );
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('FINDING-10: easm-monitor snapshot persistence rejects symlinks, realpath escapes, >10 MiB files, and prototype pollution keys', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-easm-f10-'));
  try {
    const baseDir = path.join(tmpDir, 'snapshots');
    const outsideDir = path.join(tmpDir, 'outside');
    fs.mkdirSync(baseDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    // 1. Prototype pollution keys rejected on loadLatestEasmSnapshot (top-level and nested) and saveEasmSnapshot
    const domainDir = path.join(baseDir, 'proto.example.com');
    fs.mkdirSync(domainDir, { recursive: true });
    const protoFile = path.join(domainDir, '2026-12-01T00-00-00-000Z_000001.json');
    fs.writeFileSync(protoFile, '{"domain":"proto.example.com","__proto__":{"polluted":true}}', 'utf8');
    assert.throws(
      () => loadLatestEasmSnapshot('proto.example.com', { baseDir }),
      err => err instanceof EasmError && err.statusCode === 400 && err.code === 'UNSAFE_SNAPSHOT_PAYLOAD'
    );

    fs.writeFileSync(
      protoFile,
      '{"domain":"proto.example.com","assets":[{"host":"a.proto.example.com","constructor":{"prototype":{"x":1}}}]}',
      'utf8'
    );
    assert.throws(
      () => loadLatestEasmSnapshot('proto.example.com', { baseDir }),
      err => err instanceof EasmError && err.statusCode === 400 && err.code === 'UNSAFE_SNAPSHOT_PAYLOAD'
    );

    const parsedProtoObj = JSON.parse('{"domain":"proto.example.com","__proto__":{"polluted":true}}');
    assert.throws(
      () => saveEasmSnapshot(parsedProtoObj, { baseDir }),
      err => err instanceof EasmError && err.statusCode === 400 && err.code === 'UNSAFE_SNAPSHOT_PAYLOAD'
    );

    // 2. Snapshot > MAX_SNAPSHOT_BYTES (10 MiB) rejected via stat.size BEFORE fs.readFileSync
    const bigDomainDir = path.join(baseDir, 'huge.example.com');
    fs.mkdirSync(bigDomainDir, { recursive: true });
    const bigFile = path.join(bigDomainDir, '2026-12-01T00-00-00-000Z_000001.json');
    fs.writeFileSync(bigFile, '{"domain":"huge.example.com"}', 'utf8');

    const origStat = fs.lstatSync;
    const origReadFile = fs.readFileSync;
    let readCalledForBig = false;
    t.mock.method(fs, 'lstatSync', (p) => {
      const st = origStat.call(fs, p);
      if (path.resolve(p) === path.resolve(bigFile)) {
        return {
          isSymbolicLink: () => false,
          isFile: () => true,
          isDirectory: () => false,
          size: MAX_SNAPSHOT_BYTES + 1
        };
      }
      return st;
    });
    t.mock.method(fs, 'readFileSync', (p, enc) => {
      if (path.resolve(p) === path.resolve(bigFile)) {
        readCalledForBig = true;
      }
      return origReadFile.call(fs, p, enc);
    });

    assert.throws(
      () => loadLatestEasmSnapshot('huge.example.com', { baseDir }),
      err => err instanceof EasmError && err.statusCode === 413 && err.code === 'SNAPSHOT_TOO_LARGE'
    );
    assert.equal(readCalledForBig, false, 'Must reject >10 MiB snapshot via stat.size before calling readFileSync');
    t.mock.restoreAll();

    // 3. Symlink rejection on both domainDir and snapshot JSON file + realpathSync escape check
    const outsideSnap = path.join(outsideDir, 'secret.json');
    fs.writeFileSync(outsideSnap, '{"domain":"sym.example.com","assets":[]}', 'utf8');

    const symFileDomainDir = path.join(baseDir, 'symfile.example.com');
    fs.mkdirSync(symFileDomainDir, { recursive: true });
    const symFilePath = path.join(symFileDomainDir, '2026-12-01T00-00-00-000Z_000001.json');

    let createdFileSymlink = false;
    try {
      fs.symlinkSync(outsideSnap, symFilePath);
      createdFileSymlink = true;
    } catch (err) {
      if (err.code !== 'EPERM' && err.code !== 'EACCES') throw err;
    }

    if (createdFileSymlink) {
      assert.throws(
        () => loadLatestEasmSnapshot('symfile.example.com', { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403
      );
    } else {
      fs.writeFileSync(symFilePath, '{"domain":"symfile.example.com"}', 'utf8');
      const origLstat2 = fs.lstatSync;
      t.mock.method(fs, 'lstatSync', (p) => {
        if (path.resolve(p) === path.resolve(symFilePath)) {
          return { isSymbolicLink: () => true, isFile: () => false, isDirectory: () => false, size: 32 };
        }
        return origLstat2.call(fs, p);
      });
      assert.throws(
        () => loadLatestEasmSnapshot('symfile.example.com', { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      t.mock.restoreAll();
    }

    // Domain directory symlink / realpath escape check
    const symDomainDir = path.join(baseDir, 'symdir.example.com');
    let createdDirSymlink = false;
    try {
      fs.symlinkSync(outsideDir, symDomainDir);
      createdDirSymlink = true;
    } catch (err) {
      if (err.code !== 'EPERM' && err.code !== 'EACCES') throw err;
    }

    if (createdDirSymlink) {
      assert.throws(
        () => loadLatestEasmSnapshot('symdir.example.com', { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403
      );
      assert.throws(
        () => saveEasmSnapshot({ domain: 'symdir.example.com', assets: [] }, { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403
      );
    } else {
      fs.mkdirSync(symDomainDir, { recursive: true });
      const origLstat3 = fs.lstatSync;
      t.mock.method(fs, 'lstatSync', (p) => {
        if (path.resolve(p) === path.resolve(symDomainDir)) {
          return { isSymbolicLink: () => true, isFile: () => false, isDirectory: () => false };
        }
        return origLstat3.call(fs, p);
      });
      assert.throws(
        () => loadLatestEasmSnapshot('symdir.example.com', { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      assert.throws(
        () => saveEasmSnapshot({ domain: 'symdir.example.com', assets: [] }, { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      t.mock.restoreAll();

      // Also verify realpathSync escape check directly (even if lstatSync reports non-symlink)
      const escapeSnapDir = path.join(baseDir, 'escape.example.com');
      fs.mkdirSync(escapeSnapDir, { recursive: true });
      const escapeSnapFile = path.join(escapeSnapDir, '2026-12-01T00-00-00-000Z_000001.json');
      fs.writeFileSync(escapeSnapFile, '{"domain":"escape.example.com"}', 'utf8');
      const origRealpath = fs.realpathSync;
      t.mock.method(fs, 'realpathSync', (p) => {
        if (path.resolve(p) === path.resolve(escapeSnapFile)) {
          return outsideSnap;
        }
        return origRealpath.call(fs, p);
      });
      assert.throws(
        () => loadLatestEasmSnapshot('escape.example.com', { baseDir }),
        err => err instanceof EasmError && err.statusCode === 403 && err.code === 'PATH_TRAVERSAL_BLOCKED'
      );
      t.mock.restoreAll();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
