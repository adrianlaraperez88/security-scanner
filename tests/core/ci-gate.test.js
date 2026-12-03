import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  CiGateError,
  fingerprintFinding,
  loadBaselineReport,
  diffScanAgainstBaseline,
  evaluateCiGate,
  formatPrCommentMarkdown,
  buildVerifyFixPlan
} from '../../core/ci-gate.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-ci-gate-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('fingerprintFinding: stable across volatile fields and query parameters', () => {
  const f1 = {
    checkId: 'cors',
    target: 'https://Example.COM/api/users?ts=1700000001&token=abc&sig=xyz&nonce=111&cb=999&page=2',
    cveIds: ['cve-2024-4577', 'CVE-2023-1234'],
    category: 'API Security',
    title: 'Permissive CORS',
    timestamp: '2026-12-01T10:00:00Z',
    trafficId: 'tr_0001',
    durationMs: 145
  };

  const f2 = {
    name: 'CORS',
    target: 'https://example.com:443/api/users/?page=2&cb=12345&ts=1799999999',
    cve: 'CVE-2023-1234, CVE-2024-4577',
    category: '  api   security ',
    subTitle: 'permissive cors',
    timestamp: '2026-12-02T15:30:00Z',
    trafficId: 'tr_9999',
    durationMs: 812
  };

  const fp1 = fingerprintFinding(f1);
  const fp2 = fingerprintFinding(f2);

  assert.match(fp1, /^fp_[0-9a-f]{16}$/);
  assert.equal(fp1, fp2);
});

test('fingerprintFinding: ignorePort option ignores ephemeral ports while preserving distinction when false', () => {
  const a = { checkId: 'xss-reflected', target: 'http://127.0.0.1:51234/search?q=test' };
  const b = { checkId: 'xss-reflected', target: 'http://127.0.0.1:59876/search?q=test' };

  assert.notEqual(fingerprintFinding(a), fingerprintFinding(b));
  assert.equal(
    fingerprintFinding(a, { ignorePort: true }),
    fingerprintFinding(b, { ignorePort: true })
  );
});

test('fingerprintFinding: distinct across different CVEs, paths, or non-volatile query params', () => {
  const base = {
    checkId: 'cve-audit',
    target: 'https://example.com/api/v1',
    cveIds: ['CVE-2024-4577'],
    title: 'PHP CGI RCE'
  };

  const diffCve = { ...base, cveIds: ['CVE-2025-29927'] };
  const diffPath = { ...base, target: 'https://example.com/api/v2' };
  const diffSubPath = { ...base, path: '/cgi-bin/php' };
  const diffQuery = { ...base, target: 'https://example.com/api/v1?id=42' };

  const fps = new Set([
    fingerprintFinding(base),
    fingerprintFinding(diffCve),
    fingerprintFinding(diffPath),
    fingerprintFinding(diffSubPath),
    fingerprintFinding(diffQuery)
  ]);

  assert.equal(fps.size, 5);
});

test('loadBaselineReport: supports {results}, {findings}, raw array, and temp JSON files', () => {
  withTempDir((dir) => {
    const f1 = { checkId: 'cors', target: 'https://example.com', status: 'VULNERABLE', severity: 'HIGH' };

    const resultsFile = path.join(dir, 'results.json');
    fs.writeFileSync(resultsFile, JSON.stringify({ generatedAt: '2026-12-01T00:00:00Z', results: [f1] }));
    const loadedResults = loadBaselineReport(resultsFile);
    assert.equal(loadedResults.findings.length, 1);
    assert.equal(loadedResults.generatedAt, '2026-12-01T00:00:00Z');

    const findingsFile = path.join(dir, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify({ findings: [f1] }));
    assert.equal(loadBaselineReport(findingsFile).findings.length, 1);

    const arrayFile = path.join(dir, 'array.json');
    fs.writeFileSync(arrayFile, JSON.stringify([f1]));
    assert.equal(loadBaselineReport(arrayFile).findings.length, 1);
  });
});

test('loadBaselineReport: rejects missing, malformed, oversized, and invalid-shape files with CiGateError', () => {
  withTempDir((dir) => {
    assert.throws(
      () => loadBaselineReport(path.join(dir, 'does-not-exist.json')),
      (err) => err instanceof CiGateError && err.statusCode === 400
    );

    assert.throws(
      () => loadBaselineReport('bad\0path.json'),
      (err) => err instanceof CiGateError && err.statusCode === 400
    );

    const malformedFile = path.join(dir, 'malformed.json');
    fs.writeFileSync(malformedFile, '{ invalid json');
    assert.throws(
      () => loadBaselineReport(malformedFile),
      (err) => err instanceof CiGateError && err.statusCode === 400
    );

    const invalidShapeFile = path.join(dir, 'shape.json');
    fs.writeFileSync(invalidShapeFile, JSON.stringify({ hello: 'world' }));
    assert.throws(
      () => loadBaselineReport(invalidShapeFile),
      (err) => err instanceof CiGateError && err.statusCode === 400
    );

    const oversizedFile = path.join(dir, 'oversized.json');
    const fd = fs.openSync(oversizedFile, 'w');
    try {
      fs.ftruncateSync(fd, 10 * 1024 * 1024 + 1);
    } finally {
      fs.closeSync(fd);
    }
    assert.throws(
      () => loadBaselineReport(oversizedFile),
      (err) => err instanceof CiGateError && err.statusCode === 400 && /10 MiB/i.test(err.message)
    );
  });
});

test('diffScanAgainstBaseline: classifies new, persisted, and fixed findings from temp baseline JSON file', () => {
  withTempDir((dir) => {
    const persisted = {
      checkId: 'headers-csp',
      target: 'https://app.example.com/home?ts=100',
      status: 'VULNERABLE',
      severity: 'HIGH',
      timestamp: '2026-12-01T00:00:00Z'
    };
    const fixed = {
      checkId: 'env',
      target: 'https://app.example.com/.env',
      status: 'VULNERABLE',
      severity: 'CRITICAL'
    };
    const baselineSafe = {
      checkId: 'hsts',
      target: 'https://app.example.com',
      status: 'SAFE',
      severity: 'NONE'
    };

    const baselinePath = path.join(dir, 'baseline.json');
    fs.writeFileSync(baselinePath, JSON.stringify({ results: [persisted, fixed, baselineSafe] }));

    const current = [
      {
        ...persisted,
        target: 'https://app.example.com/home?ts=999&nonce=abc',
        timestamp: '2026-12-02T00:00:00Z',
        trafficId: 'tr_new'
      },
      {
        checkId: 'cve-2025-29927',
        target: 'https://app.example.com/admin',
        status: 'VULNERABLE',
        severity: 'CRITICAL',
        cveIds: ['CVE-2025-29927']
      },
      {
        checkId: 'cookie-security',
        target: 'https://app.example.com/login',
        status: 'SUSPICIOUS',
        severity: 'LOW'
      },
      {
        ...fixed,
        status: 'SAFE',
        severity: 'NONE'
      }
    ];

    const diff = diffScanAgainstBaseline(current, baselinePath);

    assert.equal(diff.stats.totalCurrent, 3);
    assert.equal(diff.stats.totalBaseline, 2);
    assert.equal(diff.stats.newCount, 2);
    assert.equal(diff.stats.persistedCount, 1);
    assert.equal(diff.stats.fixedCount, 1);
    assert.deepEqual(diff.stats.newBySeverity, {
      CRITICAL: 1,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 1
    });

    assert.equal(diff.persistedFindings[0].checkId, 'headers-csp');
    assert.equal(diff.fixedFindings[0].checkId, 'env');
    assert.equal(diff.newFindings[0].checkId, 'cve-2025-29927');
    assert.equal(diff.newFindings[1].checkId, 'cookie-security');
  });
});

test('evaluateCiGate: enforces failOnNew=high and respects includeSuspicious=false by default', () => {
  // Persisted HIGH + new LOW/MEDIUM + new HIGH SUSPICIOUS => PASSES under default policy
  const passingDiff = diffScanAgainstBaseline(
    [
      { checkId: 'persisted-high', target: 'https://example.com/a', status: 'VULNERABLE', severity: 'HIGH' },
      { checkId: 'new-med', target: 'https://example.com/b', status: 'VULNERABLE', severity: 'MEDIUM' },
      { checkId: 'new-low', target: 'https://example.com/c', status: 'VULNERABLE', severity: 'LOW' },
      { checkId: 'suspicious-high', target: 'https://example.com/d', status: 'SUSPICIOUS', severity: 'HIGH' }
    ],
    [
      { checkId: 'persisted-high', target: 'https://example.com/a', status: 'VULNERABLE', severity: 'HIGH' }
    ]
  );

  const passResult = evaluateCiGate(passingDiff, { failOnNew: 'high' });
  assert.equal(passResult.passed, true);
  assert.equal(passResult.exitCode, 0);
  assert.equal(passResult.blockingFindings.length, 0);

  // Opting into includeSuspicious: true makes the new HIGH SUSPICIOUS finding block CI
  const failSuspicious = evaluateCiGate(passingDiff, { failOnNew: 'high', includeSuspicious: true });
  assert.equal(failSuspicious.passed, false);
  assert.equal(failSuspicious.exitCode, 1);
  assert.equal(failSuspicious.blockingFindings.length, 1);
  assert.equal(failSuspicious.blockingFindings[0].checkId, 'suspicious-high');

  // New HIGH or CRITICAL VULNERABLE finding => FAILS under failOnNew=high
  const failingDiff = diffScanAgainstBaseline(
    [
      { checkId: 'new-high', target: 'https://example.com/x', status: 'VULNERABLE', severity: 'HIGH' },
      { checkId: 'new-crit', target: 'https://example.com/y', status: 'VULNERABLE', severity: 'CRITICAL' }
    ],
    []
  );
  const failResult = evaluateCiGate(failingDiff, { failOnNew: 'high' });
  assert.equal(failResult.passed, false);
  assert.equal(failResult.exitCode, 1);
  assert.equal(failResult.blockingFindings.length, 2);

  // failOnTotal can block on persisted HIGH findings when configured
  const failTotal = evaluateCiGate(passingDiff, { failOnNew: 'none', failOnTotal: 'high' });
  assert.equal(failTotal.passed, false);
  assert.equal(failTotal.exitCode, 1);
  assert.equal(failTotal.blockingFindings[0].checkId, 'persisted-high');

  // Invalid threshold throws CiGateError
  assert.throws(
    () => evaluateCiGate(passingDiff, { failOnNew: 'extreme' }),
    (err) => err instanceof CiGateError && err.statusCode === 400
  );
});

test('formatPrCommentMarkdown: renders status, summary, details, fixed list, and neutralizes injection payloads', () => {
  const maliciousNew = {
    checkId: 'xss-reflected',
    target: 'https://example.com/search?q=1|injected|col<script>alert(1)</script>\x07\x1b[31m',
    path: '/search|admin',
    status: 'VULNERABLE',
    severity: 'HIGH',
    cveIds: ['CVE-2026-99999'],
    evidenceQuotes: ['proof ```\n<img src=x onerror=alert(1)> | evil\u0000'],
    reproduction: {
      curl: 'curl -s "https://example.com/search?q=1" | head -n 5 ```'
    },
    fix: 'Encode output & neutralize ``` backticks | pipes'
  };

  const fixedFinding = {
    checkId: 'env',
    target: 'https://example.com/.env',
    status: 'VULNERABLE',
    severity: 'CRITICAL'
  };

  const diff = diffScanAgainstBaseline([maliciousNew], [fixedFinding]);
  const gate = evaluateCiGate(diff, { failOnNew: 'high' });
  const md = formatPrCommentMarkdown(diff, gate);

  assert.ok(md.includes('🚨 SecScan CI Gate: FAILED'));
  assert.ok(md.includes('Differential Summary'));
  assert.ok(md.includes('CVE-2026-99999'));
  assert.ok(md.includes('Fixed Findings (1)'));
  assert.ok(md.includes('<code>env</code>'));

  // Control characters stripped
  assert.equal(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(md), false);
  // Raw HTML script/img tags escaped
  assert.equal(md.includes('<script>'), false);
  assert.equal(md.includes('<img '), false);
  assert.ok(md.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  // Pipes in untrusted cells escaped
  assert.ok(md.includes('\\|injected\\|col'));
  // Unbalanced triple backticks from untrusted payload neutralized; fences remain balanced
  const fenceMatches = md.match(/`{3,}/g) || [];
  assert.equal(fenceMatches.length % 2, 0);

  // Passed banner check
  const passDiff = diffScanAgainstBaseline([], [fixedFinding]);
  const passGate = evaluateCiGate(passDiff);
  const passMd = formatPrCommentMarkdown(passDiff, passGate);
  assert.ok(passMd.includes('✅ SecScan CI Gate: PASSED'));
});

test('buildVerifyFixPlan: deduplicates checkIds/targets and rejects shell metacharacters', () => {
  const f1 = {
    checkId: 'cors',
    target: 'https://example.com/api/v1',
    status: 'VULNERABLE',
    severity: 'HIGH'
  };
  const f2 = {
    checkId: 'CORS',
    target: 'https://example.com/api/v1',
    status: 'VULNERABLE',
    severity: 'HIGH'
  };
  const f3 = {
    checkId: 'cve-2024-4577',
    target: 'https://example.com/cgi-bin/php',
    status: 'VULNERABLE',
    severity: 'CRITICAL'
  };

  const plan = buildVerifyFixPlan([f1, f2, f3]);
  assert.deepEqual(plan.targetUrls, [
    'https://example.com/api/v1',
    'https://example.com/cgi-bin/php'
  ]);
  assert.deepEqual(plan.checkIds, ['cors', 'cve-2024-4577']);
  assert.equal(plan.findingFingerprints.length, 2);
  assert.equal(
    plan.cliCommand,
    "secscan 'https://example.com/api/v1' 'https://example.com/cgi-bin/php' --checks cors,cve-2024-4577"
  );

  // Single fingerprint lookup
  const fp = fingerprintFinding(f3);
  const fpPlan = buildVerifyFixPlan(fp, { allFindings: [f1, f3] });
  assert.deepEqual(fpPlan.checkIds, ['cve-2024-4577']);
  assert.deepEqual(fpPlan.targetUrls, ['https://example.com/cgi-bin/php']);

  // Empty list returns empty plan with null cliCommand
  const emptyPlan = buildVerifyFixPlan([]);
  assert.deepEqual(emptyPlan, {
    targetUrls: [],
    checkIds: [],
    cliCommand: null,
    findingFingerprints: []
  });

  // Rejects shell metacharacters in target URLs and checkIds
  const evilTargets = [
    'https://example.com/api;rm -rf /',
    'https://example.com/$(whoami)',
    'https://example.com/`id`',
    "https://example.com/'||id",
    'https://example.com/a|cat',
    'https://example.com/a&echo',
    'file:///etc/passwd',
    'https://user:pass@example.com/api'
  ];
  for (const target of evilTargets) {
    assert.throws(
      () => buildVerifyFixPlan([{ checkId: 'cors', target }]),
      (err) => err instanceof CiGateError && err.statusCode === 400,
      `Expected CiGateError for target: ${target}`
    );
  }

  const evilCheckIds = [
    'cors; id',
    'cors$(whoami)',
    'cors`id`',
    'cors|cat',
    'cors&&ls',
    '--evil-flag',
    'cors\nrm'
  ];
  for (const checkId of evilCheckIds) {
    assert.throws(
      () => buildVerifyFixPlan([{ checkId, target: 'https://example.com/api' }]),
      (err) => err instanceof CiGateError && err.statusCode === 400,
      `Expected CiGateError for checkId: ${checkId}`
    );
  }
});

test('FINDING-7: buildVerifyFixPlan rejects newlines, CR/LF, tabs, control chars, and non-ASCII spaces in cliPrefix', () => {
  const baseFinding = {
    checkId: 'cors',
    target: 'https://example.com/api',
    status: 'VULNERABLE',
    severity: 'HIGH'
  };

  for (const badCliPrefix of [
    'secscan\nid',
    'secscan\r\nwhoami',
    '\nsecscan',
    'secscan\n',
    'secscan\tid',
    'secscan\u0000id',
    'secscan\u00a0id',
    'secscan;id',
    'secscan|cat',
    'secscan$(whoami)'
  ]) {
    assert.throws(
      () => buildVerifyFixPlan([baseFinding], { cliPrefix: badCliPrefix }),
      (err) => err instanceof CiGateError && err.statusCode === 400,
      `Expected CiGateError(400) for cliPrefix: ${JSON.stringify(badCliPrefix)}`
    );
  }

  // Valid ASCII-space-separated cliPrefix values continue to succeed
  const customPlan = buildVerifyFixPlan([baseFinding], { cliPrefix: 'node bin/cli.js --profile quick' });
  assert.equal(
    customPlan.cliCommand,
    "node bin/cli.js --profile quick 'https://example.com/api' --checks cors"
  );
});
