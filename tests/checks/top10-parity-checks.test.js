import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { run as runWebSocketSecurity } from '../../checks/websocket-security.js';
import { run as runRaceCondition } from '../../checks/race-condition.js';
import {
  parseBlackoutWindows,
  isInsideBlackoutWindow,
  AdaptiveThrottleGuard,
  ScanPolicyError
} from '../../core/scan-policy.js';
import {
  parseSimpleYaml,
  validateSecScanConfig,
  extractChangedRoutesFromDiff,
  ConfigAsCodeError
} from '../../core/config-as-code.js';
import { auditRepositorySecurity } from '../../core/repo-iac-secrets.js';

test('checks/websocket-security: detects CSWSH 101, cleartext ws:// on HTTPS, masked token-in-query, and SAFE case', async () => {
  const secretToken = 'SuperSecretWsTokenValue987654';
  const vulnFetcher = async (url, opts = {}) => {
    if (url === 'https://app.example.com/') {
      return {
        status: 200,
        headers: { 'content-type': 'text/html' },
        text: `
          <script>
            const s1 = new WebSocket("ws://app.example.com/live?token=${secretToken}");
            const s2 = new WebSocket("/ws/stream");
          </script>
        `
      };
    }
    if (url.includes('/ws/stream') && opts.headers?.Origin === 'https://untrusted-origin.invalid') {
      return {
        status: 101,
        headers: {
          upgrade: 'websocket',
          connection: 'Upgrade',
          'sec-websocket-accept': 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='
        },
        text: ''
      };
    }
    return { status: 403, headers: {}, text: 'Forbidden Origin' };
  };

  const vulnRes = await runWebSocketSecurity('https://app.example.com/', vulnFetcher);
  assert.equal(vulnRes.status, 'VULNERABLE');
  assert.equal(vulnRes.severity, 'HIGH');
  assert.ok(vulnRes.findings.some(f => f.type === 'cswsh' && f.status === 101));
  assert.ok(vulnRes.findings.some(f => f.type === 'ws-cleartext-mixed-content'));
  assert.ok(vulnRes.findings.some(f => f.type === 'ws-query-token'));
  // Ensure raw secret token is masked everywhere in output
  const serialized = JSON.stringify(vulnRes);
  assert.ok(!serialized.includes(secretToken), 'Raw WebSocket token must be masked');

  // SAFE case: wss:// only, no query tokens, all Origin-forged upgrades rejected with 403
  const safeFetcher = async (url) => {
    if (url === 'https://safe.example.com/') {
      return {
        status: 200,
        headers: { 'content-type': 'text/html' },
        text: '<script>const s = new WebSocket("wss://safe.example.com/ws");</script>'
      };
    }
    return { status: 403, headers: {}, text: 'Origin rejected' };
  };
  const safeRes = await runWebSocketSecurity('https://safe.example.com/', safeFetcher);
  assert.equal(safeRes.status, 'SAFE');
  assert.equal(safeRes.severity, 'NONE');
  assert.deepEqual(safeRes.evidence, []);
});

test('checks/race-condition: detects duplicate CSRF/nonce, session collisions, enforces burst cap <= 5, and SAFE case', async () => {
  // 1. Duplicate CSRF token + colliding Set-Cookie + burst cap <= 5
  const callCounts = new Map();
  const vulnFetcher = async (url) => {
    callCounts.set(url, (callCounts.get(url) || 0) + 1);
    if (url === 'https://app.example.com/api/csrf') {
      return {
        status: 200,
        headers: {
          'x-csrf-token': 'STATIC_CSRF_TOKEN_123456',
          'set-cookie': 'session_id=COLLIDING_SESS_ABCDEFG; Path=/; HttpOnly'
        },
        text: JSON.stringify({ nonce: 'STATIC_NONCE_999999' })
      };
    }
    if (url === 'https://app.example.com/') {
      return {
        status: 200,
        headers: {},
        text: '<html><body>ok</body></html>'
      };
    }
    return { status: 404, headers: {}, text: 'Not found' };
  };

  // Even when burstSize: 50 is requested, HARD_MAX_BURST caps burst to <= 5
  const vulnRes = await runRaceCondition('https://app.example.com/', vulnFetcher, { burstSize: 50 });
  assert.equal(vulnRes.status, 'VULNERABLE');
  assert.equal(vulnRes.severity, 'HIGH');
  assert.ok(vulnRes.findings.some(f => f.type === 'duplicate-nonce-token'));
  assert.ok(vulnRes.findings.some(f => f.type === 'session-cookie-collision'));
  assert.equal(callCounts.get('https://app.example.com/'), 5);
  // 1 discovery probe + 5 burst calls = 6 total max
  assert.equal(callCounts.get('https://app.example.com/api/csrf'), 6);
  // Ensure raw colliding tokens/cookies are masked in output
  const serialized = JSON.stringify(vulnRes);
  assert.ok(!serialized.includes('STATIC_CSRF_TOKEN_123456'));
  assert.ok(!serialized.includes('COLLIDING_SESS_ABCDEFG'));

  // 2. SAFE case: unique CSPRNG tokens & unique session cookies on every parallel request
  let seq = 0;
  const safeFetcher = async (url) => {
    seq += 1;
    if (url === 'https://safe.example.com/api/csrf') {
      return {
        status: 200,
        headers: {
          'x-csrf-token': `unique_csrf_${seq}_${'x'.repeat(16)}`,
          'set-cookie': `session_id=unique_sess_${seq}_${'y'.repeat(16)}; Path=/; HttpOnly`
        },
        text: JSON.stringify({ nonce: `unique_nonce_${seq}_${'z'.repeat(16)}` })
      };
    }
    if (url === 'https://safe.example.com/') {
      return { status: 200, headers: {}, text: 'ok' };
    }
    return { status: 404, headers: {}, text: '' };
  };

  const safeRes = await runRaceCondition('https://safe.example.com/', safeFetcher);
  assert.equal(safeRes.status, 'SAFE');
  assert.equal(safeRes.severity, 'NONE');
});

test('core/scan-policy: parseBlackoutWindows, isInsideBlackoutWindow, and AdaptiveThrottleGuard backoff & recovery', () => {
  const windows = parseBlackoutWindows('Mon-Fri 13:00-17:00, Sat 00:00-04:00');
  assert.equal(windows.length, 2);

  // Wednesday 2026-12-02T14:30:00Z is inside Mon-Fri 13:00-17:00
  const inside = isInsideBlackoutWindow(windows, new Date('2026-12-02T14:30:00.000Z'));
  assert.equal(inside.blocked, true);
  assert.equal(inside.activeWindow, 'Mon-Fri 13:00-17:00');
  assert.equal(inside.nextAllowedAt, '2026-12-02T17:00:00.000Z');

  // Wednesday 2026-12-02T18:00:00Z is outside
  const outside = isInsideBlackoutWindow(windows, new Date('2026-12-02T18:00:00.000Z'));
  assert.equal(outside.blocked, false);
  assert.equal(outside.activeWindow, null);

  assert.throws(
    () => parseBlackoutWindows('Mon-Fri 18:00-12:00'),
    (err) => err instanceof ScanPolicyError && err.code === 'INVALID_BLACKOUT_TIME'
  );

  // AdaptiveThrottleGuard exponential backoff, trip, and recovery
  const guard = new AdaptiveThrottleGuard({
    baseDelayMs: 0,
    minBackoffMs: 200,
    maxDelayMs: 2000,
    tripThreshold: 3
  });

  const s1 = guard.recordResponse({ host: 'api.example.com', status: 429, latencyMs: 50 });
  assert.equal(s1.currentDelayMs, 200);
  assert.equal(s1.shouldPause, false);

  const s2 = guard.recordResponse({ host: 'api.example.com', status: 503, latencyMs: 50 });
  assert.equal(s2.currentDelayMs, 400);
  assert.equal(s2.shouldPause, false);

  const s3 = guard.recordResponse({ host: 'api.example.com', status: 429, latencyMs: 50 });
  assert.equal(s3.currentDelayMs, 800);
  assert.equal(s3.shouldPause, true);

  // 200 OK responses step delay back down and clear shouldPause
  const r1 = guard.recordResponse({ host: 'api.example.com', status: 200, latencyMs: 40 });
  assert.equal(r1.shouldPause, false);
  assert.equal(r1.currentDelayMs, 400);

  const r2 = guard.recordResponse({ host: 'api.example.com', status: 200, latencyMs: 40 });
  assert.equal(r2.currentDelayMs, 200);

  const r3 = guard.recordResponse({ host: 'api.example.com', status: 200, latencyMs: 40 });
  assert.equal(r3.currentDelayMs, 100);

  const r4 = guard.recordResponse({ host: 'api.example.com', status: 200, latencyMs: 40 });
  assert.equal(r4.currentDelayMs, 0);
});

test('core/config-as-code: parseSimpleYaml security, validateSecScanConfig, and extractChangedRoutesFromDiff', () => {
  // Rejects prototype-pollution keys and YAML anchors/aliases/tags
  assert.throws(
    () => parseSimpleYaml('version: 1\n__proto__:\n  polluted: true\n'),
    (err) => err instanceof ConfigAsCodeError && err.code === 'PROTOTYPE_POLLUTION_KEY'
  );
  assert.throws(
    () => parseSimpleYaml('version: 1\nconstructor: evil\n'),
    (err) => err instanceof ConfigAsCodeError && err.code === 'PROTOTYPE_POLLUTION_KEY'
  );
  assert.throws(
    () => parseSimpleYaml('version: 1\napp: &anchor\n  host: https://example.com\n'),
    (err) => err instanceof ConfigAsCodeError && err.code === 'YAML_ANCHOR_BLOCKED'
  );
  assert.throws(
    () => parseSimpleYaml('version: !!js/function "() => {}"\n'),
    (err) => err instanceof ConfigAsCodeError && err.code === 'YAML_TAG_BLOCKED'
  );

  // Valid YAML + validateSecScanConfig
  const parsed = parseSimpleYaml(`
version: 1
app:
  host: https://app.example.com
  environment: staging
  profile: api
  allowPrivate: false
auth:
  method: bearer
policy:
  blackoutUtc: "Mon-Fri 13:00-17:00"
  maxConcurrency: 4
  failOnNew: true
  requireDomainVerification: true
scope:
  includePaths:
    - /api/v1
  excludePaths:
    - /healthz
checks:
  include: [sqli, xss]
  exclude: [php-info]
`);
  const validated = validateSecScanConfig(parsed);
  assert.equal(validated.version, '1');
  assert.equal(validated.app.profile, 'api');
  assert.equal(validated.policy.blackoutWindows.length, 1);
  assert.equal(validated.policy.failOnNew, true);
  assert.deepEqual(validated.checks.include, ['sqli', 'xss']);

  // extractChangedRoutesFromDiff across Express, Next.js App Router, FastAPI, Django, Spring
  const diff = `
diff --git a/src/app/api/orders/[id]/route.ts b/src/app/api/orders/[id]/route.ts
+++ b/src/app/api/orders/[id]/route.ts
@@ -1,0 +1,5 @@
+export async function GET() {}
diff --git a/routes/users.js b/routes/users.js
+++ b/routes/users.js
@@ -10,0 +11,2 @@
+router.post('/api/v1/users/invite', handler);
diff --git a/api/views.py b/api/views.py
+++ b/api/views.py
@@ -5,0 +6,2 @@
+@app.get("/api/v1/reports")
+path('api/v1/audit/', view)
diff --git a/src/Controller.java b/src/Controller.java
+++ b/src/Controller.java
@@ -2,0 +3,1 @@
+@GetMapping("/api/v1/billing")
`;
  const routes = extractChangedRoutesFromDiff(diff);
  assert.ok(routes.includes('/api/orders/[id]'));
  assert.ok(routes.includes('/api/v1/users/invite'));
  assert.ok(routes.includes('/api/v1/reports'));
  assert.ok(routes.includes('/api/v1/audit/'));
  assert.ok(routes.includes('/api/v1/billing'));
});

test('core/repo-iac-secrets: masked secrets, Dockerfile root/latest, K8s privileged, Terraform 0.0.0.0/0, traversal & symlink rejection', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-repo-iac-'));
  const outsideFile = path.join(os.tmpdir(), `secscan-outside-${Date.now()}.txt`);
  fs.writeFileSync(outsideFile, 'AKIAIOSFODNN7EXAMPLE\n', 'utf8');

  try {
    const rawAwsKey = 'AKIAIOSFODNN7EXAMPLE';
    const rawDbPass = 'SuperSecretPgPass99';
    fs.writeFileSync(
      path.join(tmpDir, 'config.js'),
      `export const aws = "${rawAwsKey}";\nexport const db = "postgresql://app:${rawDbPass}@db.internal:5432/prod";\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'Dockerfile'),
      'FROM node:latest\nUSER root\nRUN echo ok\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'deploy.yaml'),
      `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: web
          securityContext:
            privileged: true
`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'sg.tf'),
      `resource "aws_security_group" "ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
      'utf8'
    );

    // Create symlink if OS permissions allow, to verify symlinks are skipped safely
    let symlinkCreated = false;
    try {
      fs.symlinkSync(outsideFile, path.join(tmpDir, 'linked-outside.txt'));
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows environments may disallow file symlinks without Developer Mode
    }

    const report = auditRepositorySecurity(tmpDir);
    const ids = new Set(report.findings.map(f => f.id));

    assert.ok(ids.has('secret-aws-access-key'));
    assert.ok(ids.has('secret-db-connection-string'));
    assert.ok(ids.has('iac-docker-latest-tag'));
    assert.ok(ids.has('iac-docker-root-user'));
    assert.ok(ids.has('iac-k8s-privileged'));
    assert.ok(ids.has('iac-tf-open-ingress-sensitive-port'));

    if (symlinkCreated) {
      assert.ok(!report.findings.some(f => f.file === 'linked-outside.txt'));
    }

    // Verify raw secrets are masked in all findings
    const serialized = JSON.stringify(report.findings);
    assert.ok(!serialized.includes(rawAwsKey), 'AWS key must be masked');
    assert.ok(!serialized.includes(rawDbPass), 'DB password must be masked');

    // Path traversal rejection
    assert.throws(
      () => auditRepositorySecurity(`${tmpDir}/../${path.basename(tmpDir)}`),
      /Path traversal/i
    );
    assert.throws(() => auditRepositorySecurity('../../etc'), /Path traversal/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(outsideFile, { force: true });
  }
});
