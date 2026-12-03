import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  TRIAGE_STATUSES,
  SUPPRESSING_STATUSES,
  TriageValidationError,
  computeTriageFingerprint,
  isSuppressionActive,
  validateInlineTriageRecords,
  normalizeTriageLookupMap,
  FindingsTriageStore
} from '../../core/findings-triage.js';

import {
  fingerprintFinding,
  diffScanAgainstBaseline,
  diffFindings,
  evaluateCiGate,
  formatPrCommentMarkdown,
  renderPrCommentMarkdown
} from '../../core/ci-gate.js';

import {
  computeExecutiveMetrics,
  buildExecutiveSummary,
  renderExecutiveHtmlReport,
  generateExecutiveReport
} from '../../core/executive-report.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-triage-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('constants and computeTriageFingerprint: deterministic normalization across scans and strict validation', () => {
  assert.deepEqual(TRIAGE_STATUSES, ['open', 'in_progress', 'accepted_risk', 'false_positive', 'fixed']);
  assert.deepEqual(SUPPRESSING_STATUSES, ['accepted_risk', 'false_positive']);
  assert.equal(Object.isFrozen(TRIAGE_STATUSES), true);
  assert.equal(Object.isFrozen(SUPPRESSING_STATUSES), true);

  const f1 = {
    checkId: 'CORS',
    target: 'https://Example.COM:443/api/users/?token=secret123&api_key=xyz',
    path: '/v1/profile/',
    endpoint: 'https://Example.COM/api/users/?auth=999',
    parameter: 'Callback',
    cveId: 'cve-2024-4577'
  };
  const f2 = {
    name: 'cors',
    url: 'https://example.com/api/users',
    path: '/v1/profile',
    endpoint: 'https://example.com/api/users/',
    parameter: 'callback',
    cveIds: ['CVE-2024-4577']
  };

  const fp1 = computeTriageFingerprint(f1);
  const fp2 = computeTriageFingerprint(f2);
  assert.match(fp1, /^trg_[0-9a-f]{24}$/);
  assert.equal(fp1, fp2);

  // Distinct across parameter, path, endpoint, or CVE changes
  const diffParam = computeTriageFingerprint({ ...f1, parameter: 'redirect_uri' });
  const diffPath = computeTriageFingerprint({ ...f1, path: '/v2/profile' });
  const diffCve = computeTriageFingerprint({ ...f1, cveId: 'CVE-2025-29927' });
  assert.equal(new Set([fp1, diffParam, diffPath, diffCve]).size, 4);

  // Accepts caller-provided valid fingerprint matching /^[a-zA-Z0-9._:-]{6,128}$/
  assert.equal(computeTriageFingerprint({ fingerprint: 'custom.fp:2026-01' }), 'custom.fp:2026-01');
  assert.equal(computeTriageFingerprint('trg_123456'), 'trg_123456');

  // Rejects invalid/empty finding and forbidden fingerprint keys
  for (const bad of [{}, null, '', 'short', 'bad/fp', '__proto__', { fingerprint: 'x' }]) {
    assert.throws(
      () => computeTriageFingerprint(bad),
      (err) => err instanceof TriageValidationError && err.statusCode === 400
    );
  }
});

test('isSuppressionActive: honors suppressing statuses and expiration boundary', () => {
  const t0 = Date.parse('2026-12-01T12:00:00.000Z');
  const futureIso = '2026-12-02T12:00:00.000Z';
  const pastIso = '2026-12-01T11:59:59.999Z';
  const exactIso = '2026-12-01T12:00:00.000Z';

  assert.equal(isSuppressionActive({ status: 'accepted_risk', expiresAt: null }, t0), true);
  assert.equal(isSuppressionActive({ status: 'false_positive', expiresAt: futureIso }, t0), true);
  assert.equal(isSuppressionActive({ status: 'accepted_risk', expiresAt: exactIso }, t0), false);
  assert.equal(isSuppressionActive({ status: 'false_positive', expiresAt: pastIso }, t0), false);
  assert.equal(isSuppressionActive({ status: 'accepted_risk', expiresAt: 'not-a-date' }, t0), false);
  assert.equal(isSuppressionActive({ status: 'open', expiresAt: futureIso }, t0), false);
  assert.equal(isSuppressionActive({ status: 'in_progress', expiresAt: null }, t0), false);
  assert.equal(isSuppressionActive({ status: 'fixed', expiresAt: null }, t0), false);
  assert.equal(isSuppressionActive(null, t0), false);
});

test('FindingsTriageStore: enforces tenant isolation, reason/expiresAt/status validation, and proto-key guards', () => {
  let fakeNow = Date.parse('2026-12-01T00:00:00.000Z');
  const store = new FindingsTriageStore({ now: () => fakeNow });

  const finding = {
    checkId: 'sqli-check',
    target: 'https://app.example.com/login',
    title: 'SQL Injection',
    status: 'VULNERABLE',
    severity: 'CRITICAL'
  };

  // Invalid tenantId rejected (including prototype-pollution keys and traversal)
  for (const badTenant of ['', '   ', null, '../etc', 'a/b', 'bad:tenant', 'a'.repeat(129), '.', '..', '__proto__', 'constructor', 'prototype']) {
    assert.throws(
      () => store.upsert({ tenantId: badTenant, finding, status: 'open' }),
      (err) => err instanceof TriageValidationError && err.statusCode === 400
    );
    assert.throws(
      () => store.list(badTenant),
      (err) => err instanceof TriageValidationError && err.statusCode === 400
    );
    assert.throws(
      () => store.get(badTenant, 'trg_123456'),
      (err) => err instanceof TriageValidationError && err.statusCode === 400
    );
  }

  // Invalid status rejected
  assert.throws(
    () => store.upsert({ tenantId: 'acme', finding, status: 'wont_fix', reason: 'ignored' }),
    (err) => err instanceof TriageValidationError && err.statusCode === 400
  );

  // Mandatory reason (min 3 chars trimmed, max 1000 chars) for accepted_risk & false_positive
  for (const supStatus of SUPPRESSING_STATUSES) {
    for (const badReason of ['', '  ', 'ab', '  xy  ', 'a'.repeat(1001)]) {
      assert.throws(
        () => store.upsert({ tenantId: 'acme', finding, status: supStatus, reason: badReason }),
        (err) => err instanceof TriageValidationError && err.statusCode === 400
      );
    }
  }

  // Invalid expiresAt rejected
  for (const badDate of ['not-a-date', '2026-02-30T00:00:00Z', '1234567890', 12345, {}]) {
    assert.throws(
      () => store.upsert({
        tenantId: 'acme',
        finding,
        status: 'accepted_risk',
        reason: 'Compensating WAF control',
        expiresAt: badDate
      }),
      (err) => err instanceof TriageValidationError && err.statusCode === 400
    );
  }

  // Valid upsert in tenant 'acme' with non-UTC ISO date gets normalized to UTC ISO string
  const rec = store.upsert({
    tenantId: 'acme',
    finding,
    status: 'accepted_risk',
    reason: 'Protected behind mTLS gateway',
    expiresAt: '2026-12-10T12:00:00+02:00',
    updatedBy: 'sec-lead@acme.example'
  });

  assert.equal(rec.tenantId, 'acme');
  assert.match(rec.fingerprint, /^trg_[0-9a-f]{24}$/);
  assert.equal(rec.expiresAt, '2026-12-10T10:00:00.000Z');
  assert.equal(rec.activeSuppression, true);
  assert.equal(rec.expired, false);
  assert.equal(rec.checkId, 'sqli-check');
  assert.equal(rec.target, 'https://app.example.com/login');

  // Strict tenant isolation: tenant 'other' cannot read, list, apply, or delete acme's record
  assert.equal(store.get('other', rec.fingerprint), null);
  assert.deepEqual(store.list('other'), []);
  assert.equal(store.buildMap('other').size, 0);
  assert.equal(store.delete('other', rec.fingerprint), false);
  const otherApplied = store.applyToFindings([finding], 'other');
  assert.equal(otherApplied[0].triage, undefined);

  // Tenant 'acme' sees annotation, even when finding carries CI-gate fp_... fingerprint!
  const ciGateShape = { ...finding, fingerprint: fingerprintFinding(finding) };
  const acmeApplied = store.applyToFindings([ciGateShape], 'acme');
  assert.equal(acmeApplied[0].triage.status, 'accepted_risk');
  assert.equal(acmeApplied[0].triage.activeSuppression, true);

  // Auto-reactivation after expiry
  fakeNow = Date.parse('2026-12-10T10:00:00.000Z');
  const expiredGet = store.get('acme', rec.fingerprint);
  assert.equal(expiredGet.activeSuppression, false);
  assert.equal(expiredGet.expired, true);
  assert.equal(store.list('acme', { includeExpired: false }).length, 0);
  assert.equal(store.list('acme', { includeExpired: true }).length, 1);

  // Upsert preserves createdAt while updating updatedAt & status
  fakeNow = Date.parse('2026-12-11T00:00:00.000Z');
  const updated = store.upsert({
    tenantId: 'acme',
    fingerprint: rec.fingerprint,
    status: 'fixed',
    reason: ''
  });
  assert.equal(updated.createdAt, '2026-12-01T00:00:00.000Z');
  assert.equal(updated.updatedAt, '2026-12-11T00:00:00.000Z');
  assert.equal(updated.activeSuppression, false);
  assert.equal(store.list('acme', { status: 'fixed' }).length, 1);

  assert.equal(store.delete('acme', rec.fingerprint), true);
  assert.equal(store.get('acme', rec.fingerprint), null);
});

test('FindingsTriageStore: atomic disk persistence, reload across instances, and symlink/proto protection', (t) => {
  withTempDir((dir) => {
    const storagePath = path.join(dir, 'nested', 'triage-store.json');
    let fakeNow = Date.parse('2026-12-01T00:00:00.000Z');

    const store1 = new FindingsTriageStore({ storagePath, now: () => fakeNow });
    const f1 = { checkId: 'xss', target: 'https://a.example.com/q', title: 'Reflected XSS' };
    const f2 = { checkId: 'cors', target: 'https://b.example.com/api', title: 'Wildcard CORS' };

    const r1 = store1.upsert({
      tenantId: 'tenant-1',
      finding: f1,
      status: 'false_positive',
      reason: 'Payload reflected inside JSON string only',
      updatedBy: 'analyst@a.example'
    });
    fakeNow += 5000;
    const r2 = store1.upsert({
      tenantId: 'tenant-2',
      finding: f2,
      status: 'accepted_risk',
      reason: 'Public read-only catalog endpoint',
      expiresAt: '2027-01-01T00:00:00Z'
    });

    assert.equal(fs.existsSync(storagePath), true);
    const dirEntries = fs.readdirSync(path.dirname(storagePath));
    assert.equal(dirEntries.some(name => name.endsWith('.tmp')), false, 'No leftover temp files after atomic rename');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(storagePath).mode & 0o777, 0o600);
    }

    // Reload from disk in fresh instance
    const store2 = new FindingsTriageStore({ storagePath, now: () => fakeNow });
    assert.equal(store2.get('tenant-1', r1.fingerprint).status, 'false_positive');
    assert.equal(store2.get('tenant-2', r2.fingerprint).status, 'accepted_risk');
    assert.equal(store2.get('tenant-1', r2.fingerprint), null);

    // Delete persists atomically
    assert.equal(store2.delete('tenant-1', r1.fingerprint), true);
    const store3 = new FindingsTriageStore({ storagePath, now: () => fakeNow });
    assert.equal(store3.get('tenant-1', r1.fingerprint), null);
    assert.equal(store3.get('tenant-2', r2.fingerprint).status, 'accepted_risk');

    // Reject prototype-pollution JSON on load
    const protoFile = path.join(dir, 'proto.json');
    fs.writeFileSync(protoFile, '{"version":1,"records":[],"__proto__":{"polluted":true}}', 'utf8');
    assert.throws(
      () => new FindingsTriageStore({ storagePath: protoFile }),
      (err) => err instanceof TriageValidationError && err.statusCode === 400
    );

    // Reject symlink storage path
    const symFile = path.join(dir, 'sym.json');
    fs.writeFileSync(symFile, '{"version":1,"records":[]}', 'utf8');
    const origLstat = fs.lstatSync;
    t.mock.method(fs, 'lstatSync', (p) => {
      if (path.resolve(p) === path.resolve(symFile)) {
        return { isSymbolicLink: () => true, isFile: () => false, isDirectory: () => false, size: 32 };
      }
      return origLstat.call(fs, p);
    });
    assert.throws(
      () => new FindingsTriageStore({ storagePath: symFile }),
      (err) => err instanceof TriageValidationError && err.statusCode === 403
    );
    t.mock.restoreAll();
  });
});

test('CI Gate integration: suppresses active accepted_risk/false_positive, re-blocks on expiry, and renders PR markdown', () => {
  let fakeNow = Date.parse('2026-12-01T12:00:00.000Z');
  const store = new FindingsTriageStore({ now: () => fakeNow });

  const newHigh = {
    checkId: 'xss-reflected',
    target: 'https://app.example.com/search?token=secret123',
    status: 'VULNERABLE',
    severity: 'HIGH',
    cveIds: ['CVE-2026-11111'],
    title: 'Reflected XSS'
  };
  const newCrit = {
    checkId: 'sqli-check',
    target: 'https://app.example.com/orders',
    status: 'VULNERABLE',
    severity: 'CRITICAL',
    title: 'SQL Injection'
  };
  const persistedHigh = {
    checkId: 'cors',
    target: 'https://app.example.com/public',
    status: 'VULNERABLE',
    severity: 'HIGH'
  };

  store.upsert({
    tenantId: 'acme',
    finding: newHigh,
    status: 'accepted_risk',
    reason: 'Mitigated by CSP + WAF | rule ```<script>alert(1)</script>',
    expiresAt: '2026-12-05T00:00:00.000Z',
    updatedBy: 'security@acme.example'
  });

  store.upsert({
    tenantId: 'acme',
    finding: newCrit,
    status: 'false_positive',
    reason: 'Parameterized query verified in code review',
    expiresAt: null
  });

  // Also ensure an open triage status does NOT suppress
  const newMedium = {
    checkId: 'headers-csp',
    target: 'https://app.example.com/',
    status: 'VULNERABLE',
    severity: 'MEDIUM'
  };
  store.upsert({
    tenantId: 'acme',
    finding: newMedium,
    status: 'in_progress',
    reason: 'Patch scheduled'
  });

  // 1. Evaluate via evaluateCiGate with triageRecords: store
  const rawDiff = diffScanAgainstBaseline([newHigh, newCrit, newMedium, persistedHigh], [persistedHigh]);
  const gatePass = evaluateCiGate(rawDiff, {
    failOnNew: 'high',
    triageRecords: store,
    tenantId: 'acme',
    nowMs: fakeNow
  });

  assert.equal(gatePass.passed, true);
  assert.equal(gatePass.exitCode, 0);
  assert.equal(gatePass.blockingFindings.length, 0);
  assert.equal(gatePass.suppressedCount, 2);
  assert.equal(gatePass.suppressed.length, 2);
  assert.equal(gatePass.summary.suppressedCount, 2);

  // Numeric failOnTotal must NOT count suppressed findings!
  const gateTotalPass = evaluateCiGate(rawDiff, {
    failOnNew: 'none',
    failOnTotal: 3, // only newMedium + persistedHigh = 2 unsuppressed actionable findings (< 3)
    triageRecords: store,
    tenantId: 'acme',
    nowMs: fakeNow
  });
  assert.equal(gateTotalPass.passed, true);

  // Cross-tenant isolation: different tenant does NOT get acme's suppressions
  const gateOtherTenant = evaluateCiGate(rawDiff, {
    failOnNew: 'high',
    triageRecords: store,
    tenantId: 'other-org',
    nowMs: fakeNow
  });
  assert.equal(gateOtherTenant.passed, false);
  assert.equal(gateOtherTenant.blockingFindings.length, 2);
  assert.equal(gateOtherTenant.suppressedCount, 0);

  // PR comment transparency & markdown/HTML injection neutralization
  const mdPass = formatPrCommentMarkdown(rawDiff, gatePass);
  assert.ok(mdPass.includes('✅ SecScan CI Gate: PASSED'));
  assert.ok(mdPass.includes('Suppressed by Active Triage / Risk Acceptance (2)'));
  assert.ok(mdPass.includes('accepted_risk'));
  assert.ok(mdPass.includes('false_positive'));
  assert.equal(mdPass.includes('<script>'), false);
  assert.ok(mdPass.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(mdPass.includes('\\| rule'));
  const fenceMatches = mdPass.match(/`{3,}/g) || [];
  assert.equal(fenceMatches.length % 2, 0);

  // 2. Expiry auto-reactivation: advance past newHigh's expiresAt (2026-12-05)
  const afterExpiryMs = Date.parse('2026-12-06T00:00:00.000Z');
  const gateExpired = evaluateCiGate(rawDiff, {
    failOnNew: 'high',
    triageRecords: store,
    tenantId: 'acme',
    nowMs: afterExpiryMs
  });

  assert.equal(gateExpired.passed, false);
  assert.equal(gateExpired.exitCode, 1);
  assert.equal(gateExpired.blockingFindings.length, 1);
  assert.equal(gateExpired.blockingFindings[0].checkId, 'xss-reflected');
  assert.equal(gateExpired.blockingFindings[0].expiredException, true);
  assert.equal(gateExpired.suppressedCount, 1); // newCrit remains false_positive (no expiry)

  const mdExpired = renderPrCommentMarkdown(rawDiff, gateExpired);
  assert.ok(mdExpired.includes('🚨 SecScan CI Gate: FAILED'));
  assert.ok(mdExpired.includes('EXPIRED EXCEPTION'));
  assert.ok(mdExpired.includes('Suppressed by Active Triage / Risk Acceptance (1)'));

  // 3. Also works when triageRecords is passed directly to diffFindings (diffScanAgainstBaseline) as an array/Map
  const diffWithTriage = diffFindings([newHigh, newCrit, persistedHigh], [persistedHigh], {
    triageRecords: store.list('acme'),
    tenantId: 'acme',
    nowMs: fakeNow
  });
  assert.equal(diffWithTriage.newFindings.length, 0);
  assert.equal(diffWithTriage.suppressedFindings.length, 2);

  // Re-evaluating diffWithTriage at afterExpiryMs promotes expired suppression back to blocking!
  const gateFromSuppressedDiff = evaluateCiGate(diffWithTriage, {
    failOnNew: 'high',
    triageRecords: store,
    tenantId: 'acme',
    nowMs: afterExpiryMs
  });
  assert.equal(gateFromSuppressedDiff.passed, false);
  assert.equal(gateFromSuppressedDiff.blockingFindings[0].expiredException, true);
});

test('Executive Report integration: excludes active false_positive from open risk KPIs and tracks acceptedRiskCount', () => {
  const nowMs = Date.parse('2026-12-01T12:00:00.000Z');
  const store = new FindingsTriageStore({ now: () => nowMs });

  const fpFinding = {
    checkId: 'sqli-check',
    name: 'SQL Injection',
    target: 'https://app.example.com/login',
    status: 'VULNERABLE',
    severity: 'CRITICAL',
    cwe: 'CWE-89'
  };
  const acceptedFinding = {
    checkId: 'jwt-security',
    name: 'Weak JWT Signing',
    target: 'https://app.example.com/api',
    status: 'VULNERABLE',
    severity: 'HIGH',
    cwe: 'CWE-347'
  };
  const openFinding = {
    checkId: 'security-headers',
    name: 'Missing CSP Header',
    target: 'https://app.example.com/',
    status: 'SUSPICIOUS',
    severity: 'MEDIUM',
    cwe: 'CWE-16'
  };
  const expiredFpFinding = {
    checkId: 'xss-reflected',
    name: 'Reflected XSS',
    target: 'https://app.example.com/search',
    status: 'VULNERABLE',
    severity: 'HIGH',
    cwe: 'CWE-79'
  };

  store.upsert({
    tenantId: 'acme',
    finding: fpFinding,
    status: 'false_positive',
    reason: 'Sanitized ORM binding confirmed'
  });
  store.upsert({
    tenantId: 'acme',
    finding: acceptedFinding,
    status: 'accepted_risk',
    reason: 'Legacy token rotation planned Q1',
    expiresAt: '2027-03-01T00:00:00.000Z'
  });
  store.upsert({
    tenantId: 'acme',
    finding: expiredFpFinding,
    status: 'false_positive',
    reason: 'Old exception expired yesterday',
    expiresAt: '2026-11-30T00:00:00.000Z'
  });

  const scanHistory = [
    {
      timestamp: '2026-11-01T00:00:00.000Z',
      targets: ['https://app.example.com'],
      results: [fpFinding, acceptedFinding, openFinding, expiredFpFinding]
    },
    {
      timestamp: '2026-11-15T00:00:00.000Z',
      targets: ['https://app.example.com'],
      results: [fpFinding, acceptedFinding, openFinding, expiredFpFinding]
    }
  ];

  // Backward compatibility when triageRecords is omitted
  const baselineMetrics = computeExecutiveMetrics(scanHistory);
  assert.equal(baselineMetrics.openBySeverity.CRITICAL, 1);
  assert.equal(baselineMetrics.openBySeverity.HIGH, 2);
  assert.equal(baselineMetrics.openFindingsCount, 4);
  assert.equal(baselineMetrics.acceptedRiskCount, 0);
  assert.equal(baselineMetrics.falsePositiveSuppressedCount, 0);

  // With triageRecords: active false_positive excluded, expired false_positive NOT excluded, accepted_risk tracked
  const triagedMetrics = buildExecutiveSummary(scanHistory, {
    triageRecords: store,
    tenantId: 'acme',
    nowMs
  });

  assert.equal(triagedMetrics.openBySeverity.CRITICAL, 0);
  assert.equal(triagedMetrics.openBySeverity.HIGH, 2); // acceptedFinding + expiredFpFinding
  assert.equal(triagedMetrics.openBySeverity.MEDIUM, 1);
  assert.equal(triagedMetrics.openFindingsCount, 3);
  assert.equal(triagedMetrics.falsePositiveSuppressedCount, 1);
  assert.equal(triagedMetrics.acceptedRiskCount, 1);
  assert.equal(triagedMetrics.latestRiskScore, 25); // 10 (jwt) + 10 (xss) + 5 (csp), sqli(20) excluded!

  // HTML rendering stays /web-standards compliant and renders triage summary card
  const html = generateExecutiveReport(triagedMetrics, { orgName: 'Acme Corp' });
  assert.equal(/style\s*=/i.test(html), false);
  assert.ok(html.includes('Triage &amp; Risk Acceptance'));
  assert.ok(html.includes('1 accepted risk'));
  assert.ok(html.includes('1 false positive(s) excluded'));

  // Passing scanHistory directly to generateExecutiveReport also works
  const htmlFromHistory = generateExecutiveReport(scanHistory, {
    triageRecords: store,
    tenantId: 'acme',
    nowMs,
    orgName: 'Acme <script>alert(1)</script>'
  });
  assert.equal(htmlFromHistory.includes('<script>alert(1)</script>'), false);
  assert.ok(htmlFromHistory.includes('1 accepted risk'));

  // renderExecutiveHtmlReport without triage keeps original KPI grid clean
  const baselineHtml = renderExecutiveHtmlReport(baselineMetrics);
  assert.equal(baselineHtml.includes('Triage &amp; Risk Acceptance'), false);
});

test('FINDING-3: expired accepted_risk on persisted baseline finding re-blocks evaluateCiGate', () => {
  const beforeExpiryMs = Date.parse('2026-11-15T00:00:00.000Z');
  const afterExpiryMs = Date.parse('2026-12-05T00:00:00.000Z');
  const store = new FindingsTriageStore({ now: () => beforeExpiryMs });

  const persistedHigh = {
    checkId: 'cors',
    target: 'https://app.example.com/public',
    status: 'VULNERABLE',
    severity: 'HIGH',
    title: 'Permissive CORS'
  };

  store.upsert({
    tenantId: 'acme',
    finding: persistedHigh,
    status: 'accepted_risk',
    reason: 'Temporary waiver pending header migration',
    expiresAt: '2026-12-01T00:00:00.000Z'
  });

  // 1. Diff computed without triage: finding lands in persistedFindings
  const rawDiff = diffScanAgainstBaseline([persistedHigh], [persistedHigh]);
  assert.equal(rawDiff.newFindings.length, 0);
  assert.equal(rawDiff.persistedFindings.length, 1);

  // Active waiver before expiry passes CI
  const gateBefore = evaluateCiGate(rawDiff, {
    failOnNew: 'high',
    triageRecords: store,
    tenantId: 'acme',
    nowMs: beforeExpiryMs
  });
  assert.equal(gateBefore.passed, true);
  assert.equal(gateBefore.exitCode, 0);
  assert.equal(gateBefore.suppressedCount, 1);

  // Expired waiver on persisted finding MUST re-block CI
  const gateAfter = evaluateCiGate(rawDiff, {
    failOnNew: 'high',
    triageRecords: store,
    tenantId: 'acme',
    nowMs: afterExpiryMs
  });
  assert.equal(gateAfter.passed, false);
  assert.equal(gateAfter.exitCode, 1);
  assert.equal(gateAfter.blockingFindings.length, 1);
  assert.equal(gateAfter.blockingFindings[0].checkId, 'cors');
  assert.equal(gateAfter.blockingFindings[0].expiredException, true);
  assert.equal(gateAfter.summary.expiredExceptionCount, 1);

  // 2. Also when diffScanAgainstBaseline ran at afterExpiryMs (persistedFindings carries expiredException: true)
  const diffAtExpiry = diffScanAgainstBaseline([persistedHigh], [persistedHigh], {
    triageRecords: store,
    tenantId: 'acme',
    nowMs: afterExpiryMs
  });
  assert.equal(diffAtExpiry.persistedFindings.length, 1);
  assert.equal(diffAtExpiry.persistedFindings[0].expiredException, true);

  const gateFromExpiredDiff = evaluateCiGate(diffAtExpiry, {
    failOnNew: 'high',
    nowMs: afterExpiryMs
  });
  assert.equal(gateFromExpiredDiff.passed, false);
  assert.equal(gateFromExpiredDiff.exitCode, 1);
  assert.equal(gateFromExpiredDiff.summary.expiredExceptionCount, 1);
});

test('FINDING-4: spoofed activeSuppression booleans never suppress expired records across triage, executive metrics, and CI gate', () => {
  const critFinding = {
    checkId: 'sqli-check',
    name: 'SQL Injection',
    target: 'https://app.example.com/login',
    status: 'VULNERABLE',
    severity: 'CRITICAL',
    cwe: 'CWE-89'
  };
  const fp = computeTriageFingerprint(critFinding);

  const spoofedRecord = {
    tenantId: 'acme',
    fingerprint: fp,
    status: 'false_positive',
    reason: 'Spoofed long-expired exemption',
    expiresAt: '2020-01-01T00:00:00.000Z',
    activeSuppression: true,
    expired: false
  };

  // 1. normalizeTriageLookupMap recomputes activeSuppression & expired (never trusts caller booleans)
  const lookupMap = normalizeTriageLookupMap([spoofedRecord], { tenantId: 'acme' });
  const normalized = lookupMap.get(fp);
  assert.ok(normalized);
  assert.equal(normalized.activeSuppression, false);
  assert.equal(normalized.expired, true);

  // 2. computeExecutiveMetrics does NOT suppress with spoofed activeSuppression
  const metrics = computeExecutiveMetrics(
    [{
      timestamp: '2026-11-01T00:00:00.000Z',
      targets: ['https://app.example.com'],
      results: [critFinding]
    }],
    { triageRecords: [spoofedRecord], tenantId: 'acme' }
  );
  assert.equal(metrics.openFindingsCount, 1);
  assert.equal(metrics.openBySeverity.CRITICAL, 1);
  assert.equal(metrics.falsePositiveSuppressedCount, 0);

  // 3. evaluateCiGate reactivates expired diffResult.suppressedFindings even when triageRecords is omitted
  const spoofedDiff = {
    newFindings: [],
    persistedFindings: [],
    fixedFindings: [],
    suppressedFindings: [
      {
        ...critFinding,
        fingerprint: fingerprintFinding(critFinding),
        triage: {
          ...spoofedRecord,
          status: 'accepted_risk'
        }
      }
    ]
  };
  const gate = evaluateCiGate(spoofedDiff, { failOnNew: 'high' });
  assert.equal(gate.passed, false);
  assert.equal(gate.exitCode, 1);
  assert.equal(gate.suppressedCount, 0);
  assert.equal(gate.blockingFindings.length, 1);
  assert.equal(gate.blockingFindings[0].expiredException, true);
  assert.equal(gate.summary.expiredExceptionCount, 1);

  // 4. validateInlineTriageRecords rejects proto-keys, invalid status, short reason, and rolled-over dates
  assert.throws(
    () => validateInlineTriageRecords([JSON.parse('{"status":"open","__proto__":{"polluted":true}}')]),
    err => err instanceof TriageValidationError && err.statusCode === 400
  );
  assert.throws(
    () => validateInlineTriageRecords([{ status: 'bogus', reason: 'ignored' }]),
    err => err instanceof TriageValidationError && err.statusCode === 400
  );
  assert.throws(
    () => validateInlineTriageRecords([{ status: 'accepted_risk', reason: 'ok' }]),
    err => err instanceof TriageValidationError && err.statusCode === 400
  );
  assert.throws(
    () => validateInlineTriageRecords([{ status: 'accepted_risk', reason: 'Valid reason', expiresAt: '2026-02-30T00:00:00Z' }]),
    err => err instanceof TriageValidationError && err.statusCode === 400
  );
  const validInline = validateInlineTriageRecords([
    { fingerprint: fp, status: 'accepted_risk', reason: 'Valid waiver', expiresAt: '2027-01-01T12:00:00+02:00' }
  ]);
  assert.equal(validInline.length, 1);
  assert.equal(validInline[0].expiresAt, '2027-01-01T10:00:00.000Z');
});

test('FINDING-5: FindingsTriageStore supports tenantIds up to 128 characters (including 70-char tenantId)', () => {
  const store = new FindingsTriageStore();
  const tenant70 = `tenant_${'a'.repeat(63)}`;
  const tenant128 = 't'.repeat(128);
  assert.equal(tenant70.length, 70);

  const finding = {
    checkId: 'headers-csp',
    target: 'https://long-tenant.example.com/',
    status: 'VULNERABLE',
    severity: 'MEDIUM'
  };

  const rec70 = store.upsert({
    tenantId: tenant70,
    finding,
    status: 'accepted_risk',
    reason: 'Long tenant ID accepted risk test'
  });
  assert.equal(rec70.tenantId, tenant70);
  assert.equal(store.get(tenant70, rec70.fingerprint).status, 'accepted_risk');
  assert.equal(store.list(tenant70).length, 1);
  assert.equal(store.buildMap(tenant70).size, 1);

  const rec128 = store.upsert({
    tenantId: tenant128,
    finding,
    status: 'open'
  });
  assert.equal(rec128.tenantId, tenant128);
  assert.equal(normalizeTriageLookupMap([rec70], { tenantId: tenant70 }).size, 1);
});
