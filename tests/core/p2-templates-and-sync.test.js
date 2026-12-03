import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  MAX_TEMPLATE_FILE_BYTES,
  TemplateValidationError,
  hasNestedQuantifiers,
  parseDeclarativeTemplate,
  validateDeclarativeTemplate,
  validateTemplate,
  loadTemplatesFromPath,
  runDeclarativeTemplate
} from '../../core/template-loader.js';
import { assessFindingVerification } from '../../core/evidence.js';
import { KNOWN_CVE_ADVISORIES } from '../../core/cve-catalog.js';
import {
  AdvisoryFeedSyncError,
  DEFAULT_CACHE_PATH,
  MAX_FEED_RESPONSE_BYTES,
  loadCachedAdvisories,
  saveCachedAdvisories,
  syncAdvisoryFeeds,
  getMergedAdvisories
} from '../../core/cve-feed-sync.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');
const TEMPLATES_DIR = path.join(REPO_ROOT, 'templates');

function assertS1Proof(finding, expectedId) {
  assert.equal(finding.checkId, expectedId);
  assert.equal(finding.status, 'VULNERABLE');
  assert.equal(finding.poeLevel, 3, `Expected poeLevel=3 for ${expectedId}`);
  assert.equal(finding.reproVerified, true);
  assert.ok(Array.isArray(finding.evidenceQuotes) && finding.evidenceQuotes.length >= 1, `Expected evidenceQuotes for ${expectedId}`);
  for (const quote of finding.evidenceQuotes) {
    assert.ok(
      String(quote).replace(/\s+/g, ' ').trim().length >= 8,
      `Expected S1 quote >= 8 chars for ${expectedId}, got "${quote}"`
    );
  }
}

// ============================================================================
// 1. All 7 Curated YAML Templates (2 Existing + 5 Nuclei-v3 Templates)
// ============================================================================

describe('Wave P2: Curated YAML Templates & Nuclei-v3 Runner (core/template-loader.js)', () => {
  test('loads and validates all 7 templates from templates/ directory', () => {
    const loaded = loadTemplatesFromPath(TEMPLATES_DIR);
    assert.equal(loaded.length, 7);

    const ids = new Set(loaded.map(t => t.id));
    for (const expectedId of [
      'cve-2025-29927-template',
      'spring-actuator-exposure-template',
      'cve-2026-124827-django-exposure',
      'exposed-git-config',
      'exposed-env-file',
      'graphql-introspection',
      'swagger-openapi-exposure'
    ]) {
      assert.ok(ids.has(expectedId), `Expected template "${expectedId}" to be loaded`);
    }

    assert.equal(validateTemplate, validateDeclarativeTemplate);
  });

  test('executes all 7 templates against vulnerable mock targets with S1 >= 8-char quotes and SAFE on negative targets', async () => {
    const scenarios = [
      {
        file: 'cve-2025-29927-template.yaml',
        id: 'cve-2025-29927-template',
        target: 'https://nextjs.example.com',
        posFetch: async (url, opts = {}) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/admin') && opts.headers?.['x-middleware-subrequest']) {
            return {
              status: 200,
              headers: { 'content-type': 'text/html' },
              text: '<html><body><h1>Internal Admin Dashboard</h1></body></html>'
            };
          }
          return { status: 403, headers: {}, text: 'Forbidden' };
        },
        negFetch: async () => ({ status: 403, headers: { 'content-type': 'text/html' }, text: '<html><body>Forbidden</body></html>' })
      },
      {
        file: 'spring-actuator-exposure.yaml',
        id: 'spring-actuator-exposure-template',
        target: 'https://spring.example.com',
        posFetch: async (url) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/actuator/env')) {
            return {
              status: 200,
              headers: { 'content-type': 'application/vnd.spring-boot.actuator.v3+json' },
              text: '{"activeProfiles":["prod"],"propertySources":[{"name":"server.ports"}]}'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        negFetch: async () => ({ status: 404, headers: { 'content-type': 'application/json' }, text: '{"error":"Not Found"}' })
      },
      {
        file: 'cve-2026-124827-django-exposure.yaml',
        id: 'cve-2026-124827-django-exposure',
        target: 'https://django.example.com',
        posFetch: async (url) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/requirements.txt')) {
            return {
              status: 200,
              headers: { 'content-type': 'text/plain; charset=utf-8' },
              text: 'Django==5.2.19\npsycopg2-binary==2.9.10\ngunicorn==23.0.0\n'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        negFetch: async (url) => {
          if (url.endsWith('/requirements.txt')) {
            return {
              status: 200,
              headers: { 'content-type': 'text/plain' },
              text: 'Django==5.2.20\nDjango>=5.2.0,<6.0\nDjango==5.2.16+deb13u1\n'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        extraAssertions: (finding) => {
          assert.equal(finding.cve, 'CVE-2026-124827');
          assert.deepEqual(finding.extractedResults, ['5.2.19']);
        }
      },
      {
        file: 'exposed-git-config.yaml',
        id: 'exposed-git-config',
        target: 'https://git.example.com',
        posFetch: async (url) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/.git/config')) {
            return {
              status: 200,
              headers: { 'content-type': 'text/plain' },
              text: '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = https://github.com/acme/private-repo.git\n'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        negFetch: async () => ({ status: 404, headers: { 'content-type': 'text/html' }, text: '<html><body>404</body></html>' })
      },
      {
        file: 'exposed-env-file.yaml',
        id: 'exposed-env-file',
        target: 'https://env.example.com',
        posFetch: async (url) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/.env')) {
            return {
              status: 200,
              headers: { 'content-type': 'text/plain' },
              text: 'APP_ENV=production\nAPP_KEY=base64:ZmFrZUtleUZvck1vY2tUZXN0MTIzNDU2Nzg=\nDB_PASSWORD=super_secret_pw\n'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        negFetch: async () => ({ status: 403, headers: {}, text: 'Access Denied' })
      },
      {
        file: 'graphql-introspection.yaml',
        id: 'graphql-introspection',
        target: 'https://gql.example.com',
        posFetch: async (url, opts = {}) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/graphql') && opts.method === 'POST' && String(opts.body || '').includes('__schema')) {
            return {
              status: 200,
              headers: { 'content-type': 'application/json' },
              text: '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        negFetch: async () => ({
          status: 400,
          headers: { 'content-type': 'application/json' },
          text: '{"errors":[{"message":"GraphQL introspection is disabled"}]}'
        })
      },
      {
        file: 'swagger-openapi-exposure.yaml',
        id: 'swagger-openapi-exposure',
        target: 'https://api-docs.example.com',
        posFetch: async (url) => {
          if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
          if (url.endsWith('/openapi.json')) {
            return {
              status: 200,
              headers: { 'content-type': 'application/json' },
              text: '{"openapi":"3.1.0","info":{"title":"Internal API","version":"1.0"},"paths":{"/users":{"get":{}}}}'
            };
          }
          return { status: 404, headers: {}, text: 'Not Found' };
        },
        negFetch: async () => ({
          status: 200,
          headers: { 'content-type': 'application/json' },
          text: '{"status":"healthy","uptime":123}'
        })
      }
    ];

    for (const sc of scenarios) {
      const [tpl] = loadTemplatesFromPath(path.join(TEMPLATES_DIR, sc.file));

      let capturedProof = null;
      const wrappedPosFetch = async (url, opts = {}) => {
        const res = await sc.posFetch(url, opts);
        if (!url.includes('.secscan_tpl_404_canary') && res && res.status === 200) {
          capturedProof = {
            role: 'proof',
            method: opts.method || 'GET',
            url,
            statusCode: res.status,
            reqHeaders: opts.headers || {},
            reqBody: opts.body || '',
            resHeaders: res.headers || {},
            resBody: res.text || ''
          };
        }
        return res;
      };

      const posFinding = await runDeclarativeTemplate(tpl, sc.target, wrappedPosFetch);
      assertS1Proof(posFinding, sc.id);
      sc.extraAssertions?.(posFinding);

      // Verify machine-checked S1 receipt verification passes against the captured HTTP snapshot
      assert.ok(capturedProof, `Expected HTTP proof snapshot for ${sc.id}`);
      const s1Check = assessFindingVerification(posFinding, [capturedProof]);
      assert.equal(s1Check.verified, true, `S1 check failed for ${sc.id}: ${s1Check.reason}`);
      assert.equal(s1Check.status, 'verified');

      const negFinding = await runDeclarativeTemplate(tpl, sc.target, sc.negFetch);
      assert.equal(negFinding.status, 'SAFE', `Expected SAFE on negative target for ${sc.id}`);
    }
  });

  test('cve-2026-124827-django-exposure also detects vulnerable Django debug page (HTTP 404) and ignores patched/backport', async () => {
    const [djangoTpl] = loadTemplatesFromPath(path.join(TEMPLATES_DIR, 'cve-2026-124827-django-exposure.yaml'));

    const debugFinding = await runDeclarativeTemplate(djangoTpl, 'https://debug-django.example.com', async (url) => {
      if (url.endsWith('/_secscan_py_fp_404')) {
        return {
          status: 404,
          headers: { 'content-type': 'text/html; charset=utf-8' },
          text: '<html><body><h1>Page not found (404)</h1><table><tr><th>Django Version:</th><td>5.2.19</td></tr></table><p>Using the URLconf defined in app.urls</p></body></html>'
        };
      }
      return { status: 404, headers: {}, text: 'Not Found' };
    });

    assertS1Proof(debugFinding, 'cve-2026-124827-django-exposure');
    assert.equal(debugFinding.path, '/_secscan_py_fp_404');
    assert.deepEqual(debugFinding.extractedResults, ['5.2.19']);
  });

  test('supports Nuclei-v3 requests alias, safe DSL subset, and regex/kval extractors', async () => {
    const nucleiYaml = `
id: nuclei-v3-dsl-extractor-test
info:
  name: Nuclei v3 DSL & Extractor Adapter Test
  author: secscan-qa
  severity: info
  description: Exercises requests alias, safe DSL, and regex/kval extractors.
  reference:
    - https://example.com/advisory
  tags: nuclei,dsl,test

requests:
  - method: GET
    path:
      - "{{RootURL}}/status"
    matchers-condition: and
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && contains(body, "service_ready") && contains(header, "application/json") && len(body) > 10 && !contains(body, "maintenance")'
    extractors:
      - type: regex
        name: build_ver
        part: body
        group: 1
        regex:
          - '"version":"([0-9.]+)"'
      - type: kval
        name: server_hdr
        part: header
        kval:
          - x-service-node
`;

    const tpl = validateDeclarativeTemplate(parseDeclarativeTemplate(nucleiYaml));
    assert.equal(tpl.info.severity, 'LOW'); // INFO normalized to LOW
    assert.deepEqual(tpl.info.tags, ['nuclei', 'dsl', 'test']);
    assert.deepEqual(tpl.info.references, ['https://example.com/advisory']);

    const finding = await runDeclarativeTemplate(tpl, 'https://api.example.com/v2', async (url) => {
      if (url.includes('.secscan_tpl_404_canary')) return { status: 404, headers: {}, text: 'Not Found' };
      assert.equal(url, 'https://api.example.com/status');
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-service-node': 'edge-lon-01' },
        text: '{"status":"service_ready","version":"2.4.1"}'
      };
    });

    assertS1Proof(finding, 'nuclei-v3-dsl-extractor-test');
    assert.deepEqual(finding.extracted.build_ver, ['2.4.1']);
    assert.deepEqual(finding.extracted.server_hdr, ['edge-lon-01']);
  });

  test('rejects dangerous Nuclei execution keys, self-contained: true, unsafe DSL, ReDoS, host-jumping, proto-pollution, and oversized templates', () => {
    const dangerousKeys = [
      'code',
      'file',
      'javascript',
      'headless',
      'workflow',
      'workflows',
      'network',
      'tcp',
      'dns',
      'ssl',
      'websocket',
      'exec',
      'shell'
    ];

    for (const key of dangerousKeys) {
      const yaml = `
id: evil-${key}-tpl
info:
  name: Dangerous ${key} Template
  severity: critical
${key}:
  - raw: "id"
`;
      assert.throws(
        () => validateDeclarativeTemplate(parseDeclarativeTemplate(yaml)),
        err => err instanceof TemplateValidationError && err.statusCode === 400,
        `Expected TemplateValidationError for dangerous key "${key}"`
      );
    }

    const selfContainedYaml = `
id: evil-self-contained
info:
  name: Self Contained Execution
  severity: high
self-contained: true
http:
  - method: GET
    path:
      - "{{BaseURL}}/test"
    matchers:
      - type: status
        status: [200]
`;
    assert.throws(
      () => validateDeclarativeTemplate(parseDeclarativeTemplate(selfContainedYaml)),
      err => err instanceof TemplateValidationError && err.statusCode === 400 && /self-contained/i.test(err.message)
    );

    // Unsafe DSL payloads
    for (const badDsl of [
      'eval("process.exit(1)")',
      'new Function("return 1")()',
      'unknown_helper(body)',
      'body.constructor',
      'status_code == 200; process.exit(0)'
    ]) {
      assert.throws(
        () => validateDeclarativeTemplate({
          id: 'evil-dsl-tpl',
          info: { name: 'Evil DSL', severity: 'high' },
          http: [{
            method: 'GET',
            path: ['{{BaseURL}}/'],
            matchers: [{ type: 'dsl', dsl: [badDsl] }]
          }]
        }),
        err => err instanceof TemplateValidationError && err.statusCode === 400,
        `Expected unsafe DSL "${badDsl}" to throw TemplateValidationError`
      );
    }

    // ReDoS regex in both matchers and extractors
    assert.throws(
      () => validateDeclarativeTemplate(parseDeclarativeTemplate(`
id: evil-redos-matcher
info:
  name: ReDoS Matcher
  severity: medium
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
    matchers:
      - type: regex
        regex:
          - '(a+)+$'
`)),
      err => err instanceof TemplateValidationError && /ReDoS/i.test(err.message)
    );

    assert.throws(
      () => validateDeclarativeTemplate({
        id: 'evil-redos-extractor',
        info: { name: 'ReDoS Extractor', severity: 'medium' },
        http: [{
          method: 'GET',
          path: ['{{BaseURL}}/x'],
          matchers: [{ type: 'status', status: [200] }],
          extractors: [{ type: 'regex', regex: ['([a-z]*)*'] }]
        }]
      }),
      err => err instanceof TemplateValidationError && /ReDoS/i.test(err.message)
    );

    // Host-jumping / origin-escape attempts via {{BaseURL}} / {{RootURL}}
    for (const badPath of [
      '{{BaseURL}}@evil.test',
      '{{RootURL}}@evil.test/admin',
      '{{BaseURL}}.evil.test/api',
      '{{BaseURL}}//evil.test/api',
      '{{BaseURL}}/\\evil.test',
      '{{BaseURL}}/{{Hostname}}/admin',
      'https://evil.test/api'
    ]) {
      assert.throws(
        () => validateDeclarativeTemplate({
          id: 'evil-host-jump',
          info: { name: 'Host Jump', severity: 'high' },
          http: [{
            method: 'GET',
            path: [badPath],
            matchers: [{ type: 'status', status: [200] }]
          }]
        }),
        err => err instanceof TemplateValidationError,
        `Expected host-jumping path "${badPath}" to throw TemplateValidationError`
      );
    }

    // Prototype pollution in JSON and YAML
    assert.throws(
      () => parseDeclarativeTemplate('{"id":"proto-test","__proto__":{"polluted":true}}', 'json'),
      err => err instanceof TemplateValidationError && /prototype-pollution/i.test(err.message)
    );
    assert.throws(
      () => parseDeclarativeTemplate('id: proto-yaml\ninfo:\n  name: Test\n  constructor:\n    polluted: true\n'),
      err => err instanceof TemplateValidationError && /prototype-pollution/i.test(err.message)
    );

    // Oversized template > 256 KiB
    const oversized = `id: big-tpl\ninfo:\n  name: Big\n  description: "${'A'.repeat(MAX_TEMPLATE_FILE_BYTES)}"\n`;
    assert.throws(
      () => parseDeclarativeTemplate(oversized),
      err => err instanceof TemplateValidationError && /maximum size/i.test(err.message)
    );
  });

  test('FINDING-6: rejects long brace quantifiers, excessive upper bounds, and chained overlapping unbounded ReDoS patterns while keeping all 7 templates valid', () => {
    const evilReDoSPatterns = [
      '(a{10,10000000})+!',
      '([0-9]{1,100000000})*',
      '(a{10,20000}){1,2}',
      '(a{10,20000})?',
      '(a+){1,20000}',
      '.*.*',
      '.*.*.*.*=x',
      '.+.+',
      'a+a+',
      'a+a+a+!',
      '\\s*\\s*',
      '\\w+\\w+',
      '[a-z]+[a-z]+',
      '\\w+\\s*\\w+',
      'a+b?a+',
      '.*b.*',
      '(a+)(a+)',
      '(?:a)+a+'
    ];

    const start = performance.now();
    for (const pat of evilReDoSPatterns) {
      assert.equal(hasNestedQuantifiers(pat), true, `Expected ReDoS pattern "${pat}" to be rejected`);
      assert.throws(
        () => validateDeclarativeTemplate({
          id: 'finding-6-redos-tpl',
          info: { name: 'ReDoS Bypass', severity: 'high' },
          http: [{
            method: 'GET',
            path: ['{{BaseURL}}/'],
            matchers: [{ type: 'regex', regex: [pat] }]
          }]
        }),
        err => err instanceof TemplateValidationError && err.statusCode === 400 && /ReDoS/i.test(err.message),
        `Expected validateDeclarativeTemplate to reject "${pat}"`
      );
    }
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 100, `Expected linear-time ReDoS check (< 100ms), took ${elapsedMs.toFixed(2)}ms`);

    // Legitimate non-overlapping multi-quantifier patterns remain allowed
    const safePatterns = [
      '^HTTP/[12]\\.\\d\\s+200$',
      '"version":"([0-9.]+)"',
      'django\\s*={2,3}\\s*([0-9]+\\.[0-9]+\\.[0-9]+)',
      '[a-z]+_[0-9]+',
      '\\w+:\\s*\\w+',
      'a+foo|a+bar'
    ];
    for (const safePat of safePatterns) {
      assert.equal(hasNestedQuantifiers(safePat), false, `Expected safe pattern "${safePat}" to be allowed`);
    }

    // All 7 curated templates in templates/*.yaml must still load and validate cleanly
    const templates = loadTemplatesFromPath(TEMPLATES_DIR);
    assert.equal(templates.length, 7);
    for (const tpl of templates) {
      const validated = validateDeclarativeTemplate(tpl);
      assert.equal(validated.id, tpl.id);
    }
  });

  test('CYCLE2-FINDING-4: rejects case-folded overlapping quantifiers and chained variable-length bounded quantifiers while preserving all 7 templates', () => {
    const bypassPatterns = [
      'a+A+!',
      '[a-z]+[A-Z]+!',
      '(?i:a+A+!)',
      '(?i)a+A+!',
      'a{0,500}a{0,500}a{0,500}a{0,500}a{0,500}!',
      'a{0,50}a{0,50}!',
      '(?:a){0,50}(?:a){0,50}!'
    ];

    for (const pat of bypassPatterns) {
      assert.equal(hasNestedQuantifiers(pat), true, `Expected ReDoS bypass pattern "${pat}" to be rejected`);
      if (!pat.startsWith('(?i)')) {
        assert.throws(
          () => validateDeclarativeTemplate({
            id: 'cycle2-finding4-redos-tpl',
            info: { name: 'Cycle 2 ReDoS Bypass', severity: 'high' },
            http: [{
              method: 'GET',
              path: ['{{BaseURL}}/'],
              matchers: [{ type: 'regex', regex: [pat] }]
            }]
          }),
          err => err instanceof TemplateValidationError && err.statusCode === 400 && /ReDoS/i.test(err.message),
          `Expected validateDeclarativeTemplate to reject "${pat}"`
        );
      }
    }

    // Case-sensitive mode allows disjoint case classes unless inline (?i) is present
    assert.equal(hasNestedQuantifiers('a+A+!', { caseInsensitive: false }), false);
    assert.equal(hasNestedQuantifiers('[a-z]+[A-Z]+!', { caseInsensitive: false }), false);
    assert.equal(hasNestedQuantifiers('(?i:a+A+!)', { caseInsensitive: false }), true);
    const caseSensitiveTpl = validateDeclarativeTemplate({
      id: 'cycle2-case-sensitive-ok',
      info: { name: 'Case Sensitive Disjoint Ok', severity: 'low' },
      http: [{
        method: 'GET',
        path: ['{{BaseURL}}/'],
        matchers: [{ type: 'regex', 'case-insensitive': false, regex: ['[a-z]+[A-Z]+!'] }]
      }]
    });
    assert.equal(caseSensitiveTpl.requests[0].matchers[0].caseInsensitive, false);

    // Legitimate version/bounded patterns remain allowed
    assert.equal(hasNestedQuantifiers('Django==(\\d{1,3}\\.\\d{1,3}\\.\\d{1,4})'), false);

    // All 7 curated YAML templates in templates/*.yaml must still validate cleanly
    const templates = loadTemplatesFromPath(TEMPLATES_DIR);
    assert.equal(templates.length, 7);
    for (const tpl of templates) {
      const validated = validateDeclarativeTemplate(tpl);
      assert.equal(validated.id, tpl.id);
    }
  });

  test('CYCLE3-FINDING-2: rejects nested/chained variable quantifiers (?, {0,1}, {1,2}) while preserving all 7 templates and safe patterns', () => {
    const variableQuantifierReDoSPatterns = [
      '(a?)+!',
      '(a?)*',
      '(a{1,2})+!',
      '(a{0,1}){2,}',
      '((a)?)+',
      'a?'.repeat(26) + 'a'.repeat(26) + '!',
      'a{1,2}'.repeat(25) + '!',
      'a{0,1}a{0,1}a{0,1}a{0,1}!',
      'a+a?a+!'
    ];

    const start = performance.now();
    for (const pat of variableQuantifierReDoSPatterns) {
      assert.equal(hasNestedQuantifiers(pat), true, `Expected ReDoS pattern "${pat}" to be rejected`);
      assert.throws(
        () => validateDeclarativeTemplate({
          id: 'cycle3-finding2-redos-tpl',
          info: { name: 'Cycle 3 ReDoS Bypass', severity: 'high' },
          http: [{
            method: 'GET',
            path: ['{{BaseURL}}/'],
            matchers: [{ type: 'regex', regex: [pat] }]
          }]
        }),
        err => err instanceof TemplateValidationError && err.statusCode === 400 && /ReDoS/i.test(err.message),
        `Expected validateDeclarativeTemplate to reject "${pat}"`
      );
    }
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 100, `Expected linear-time ReDoS check (< 100ms), took ${elapsedMs.toFixed(2)}ms`);

    // Legitimate patterns using ?, {1,2}, {1,3}, {1,4}, {1,20} remain allowed
    const safePatterns = [
      'Django==(\\d{1,3}\\.\\d{1,3}\\.\\d{1,4})',
      'https?://example\\.com/[a-z]{1,20}',
      '^v?([0-9]+)\\.([0-9]+)\\.([0-9]+)(-[a-z0-9]+)?(\\+[a-z0-9]+)?$',
      '\\w+\\d?',
      '\\d?\\d?\\d?'
    ];
    for (const safePat of safePatterns) {
      assert.equal(hasNestedQuantifiers(safePat), false, `Expected safe pattern "${safePat}" to be allowed`);
    }

    // All 7 curated templates in templates/*.yaml must still load and validate cleanly
    const templates = loadTemplatesFromPath(TEMPLATES_DIR);
    assert.equal(templates.length, 7);
    for (const tpl of templates) {
      const validated = validateDeclarativeTemplate(tpl);
      assert.equal(validated.id, tpl.id);
    }
  });
});

// ============================================================================
// 2. Automated OSV/KEV/NVD Advisory Sync Store (core/cve-feed-sync.js)
// ============================================================================

describe('Wave P2: Automated OSV/KEV/NVD Advisory Sync Store (core/cve-feed-sync.js)', () => {
  test('DEFAULT_CACHE_PATH and offline cache fallback work cleanly', () => {
    assert.equal(DEFAULT_CACHE_PATH, '.secscan-history/advisory-cache.json');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sync-empty-'));
    try {
      const cachePath = path.join(tmpDir, 'advisory-cache.json');
      const loaded = loadCachedAdvisories({ cachePath });
      assert.equal(loaded.exists, false);
      assert.deepEqual(loaded.advisories, []);

      const merged = getMergedAdvisories({ cachePath });
      assert.equal(merged.length, KNOWN_CVE_ADVISORIES.length);
      assert.notEqual(merged, KNOWN_CVE_ADVISORIES);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('syncs OSV + CISA KEV + NVD, deduplicates by cveId, persists atomically, and merges with KNOWN_CVE_ADVISORIES without mutating it', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sync-full-'));
    const cachePath = path.join(tmpDir, 'nested', 'advisory-cache.json');
    const knownSnapshotBefore = JSON.stringify(KNOWN_CVE_ADVISORIES);

    try {
      const seenRequests = [];
      let capturedOsvQueries = [];

      const mockFetcher = async (url, reqOpts = {}) => {
        assert.equal(reqOpts.redirect, 'manual', `Expected redirect:'manual' for ${url}`);
        seenRequests.push({ url, method: reqOpts.method || 'GET' });

        if (url.includes('api.osv.dev')) {
          const parsedBody = JSON.parse(reqOpts.body);
          capturedOsvQueries = parsedBody.queries || [];
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            text: JSON.stringify({
              results: [
                {
                  vulns: [
                    {
                      id: 'GHSA-django-2026-9991',
                      aliases: ['CVE-2026-99901'],
                      summary: 'Django ORM Query Regression',
                      details: 'OSV advisory for django vulnerability.',
                      severity: [{ type: 'CVSS_V3', score: '8.4' }],
                      affected: [
                        {
                          package: { ecosystem: 'PyPI', name: 'django' },
                          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '5.2.0' }, { fixed: '5.2.21' }] }]
                        }
                      ],
                      references: [{ url: 'https://osv.dev/vulnerability/GHSA-django-2026-9991' }]
                    },
                    {
                      id: 'GHSA-f82v-jwr5-mffw',
                      aliases: ['CVE-2025-29927'],
                      summary: 'Next.js Middleware Authorization Bypass',
                      affected: [
                        {
                          package: { ecosystem: 'npm', name: 'next' },
                          ranges: [{ type: 'SEMVER', events: [{ introduced: '15.0.0' }, { fixed: '15.2.3' }] }]
                        }
                      ],
                      references: [{ url: 'https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw' }]
                    }
                  ]
                }
              ]
            })
          };
        }

        if (url.includes('cisa.gov')) {
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            text: JSON.stringify({
              catalogVersion: '2026.12.02',
              vulnerabilities: [
                {
                  cveID: 'CVE-2026-99901',
                  vendorProject: 'Django',
                  product: 'Django',
                  vulnerabilityName: 'Django Actively Exploited ORM Flaw',
                  shortDescription: 'Actively exploited in the wild per CISA KEV.'
                },
                {
                  cveID: 'CVE-2026-124827',
                  vendorProject: 'Django',
                  product: 'GeoDjango',
                  vulnerabilityName: 'GeoDjango RasterField RCE',
                  shortDescription: 'CISA KEV addition for CVE-2026-124827.'
                }
              ]
            })
          };
        }

        if (url.includes('services.nvd.nist.gov')) {
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            text: JSON.stringify({
              format: 'NVD_CVE',
              resultsPerPage: 2,
              vulnerabilities: [
                {
                  cve: {
                    id: 'CVE-2026-99901',
                    descriptions: [{ lang: 'en', value: 'NVD authoritative summary for Django ORM vulnerability.' }],
                    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.1, baseSeverity: 'CRITICAL' } }] },
                    weaknesses: [{ description: [{ lang: 'en', value: 'CWE-89' }] }],
                    references: [{ url: 'https://www.djangoproject.com/weblog/2026/dec/advisory/' }]
                  }
                },
                {
                  cve: {
                    id: 'CVE-2026-99902',
                    descriptions: [{ lang: 'en', value: 'FastAPI Starlette multipart boundary parser denial of service.' }],
                    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5, baseSeverity: 'HIGH' } }] },
                    weaknesses: [{ description: [{ lang: 'en', value: 'CWE-400' }] }],
                    configurations: [
                      {
                        nodes: [
                          {
                            cpeMatch: [
                              { vulnerable: true, criteria: 'cpe:2.3:a:encode:starlette:*:*:*:*:*:*:*:*', versionEndExcluding: '0.45.2' }
                            ]
                          }
                        ]
                      }
                    ],
                    references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-99902' }]
                  }
                }
              ]
            })
          };
        }

        throw new Error(`Unexpected URL: ${url}`);
      };

      const syncResult = await syncAdvisoryFeeds({
        providers: ['osv', 'cisa-kev', 'nvd'],
        cachePath,
        fetcher: mockFetcher
      });

      assert.equal(syncResult.cachePath, cachePath);
      assert.equal(syncResult.providers.length, 3);
      assert.ok(syncResult.providers.every(p => p.status === 'synced'));

      // Verify monitored OSV packages include key frameworks
      const queriedPkgNames = capturedOsvQueries.map(q => q.package.name);
      for (const expectedPkg of [
        'django',
        'next',
        'fastapi',
        'starlette',
        'laravel/framework',
        'symfony/http-foundation',
        'express',
        'org.springframework:spring-webmvc'
      ]) {
        assert.ok(queriedPkgNames.includes(expectedPkg), `Expected OSV query to include "${expectedPkg}"`);
      }

      // Verify atomic cache write left zero .tmp files
      const cacheDirFiles = fs.readdirSync(path.dirname(cachePath));
      assert.deepEqual(cacheDirFiles, ['advisory-cache.json']);

      const loaded = loadCachedAdvisories({ cachePath });
      assert.equal(loaded.exists, true);
      assert.equal(loaded.advisories.length, 4); // CVE-2026-99901, CVE-2025-29927, CVE-2026-124827, CVE-2026-99902

      // Deduplicated CVE-2026-99901 preserves KEV from CISA, fixedVersions from OSV, CVSS/CWE/refs from NVD
      const cve99901 = loaded.advisories.find(a => a.cveId === 'CVE-2026-99901');
      assert.ok(cve99901);
      assert.equal(cve99901.kev, true);
      assert.equal(cve99901.severity, 'CRITICAL');
      assert.equal(cve99901.cvssScore, 9.1);
      assert.equal(cve99901.cwe, 'CWE-89');
      assert.ok(cve99901.fixedVersions.includes('5.2.21'));
      assert.ok(cve99901.references.includes('https://osv.dev/vulnerability/GHSA-django-2026-9991'));
      assert.ok(cve99901.references.includes('https://www.djangoproject.com/weblog/2026/dec/advisory/'));

      // Merge with KNOWN_CVE_ADVISORIES without mutating KNOWN_CVE_ADVISORIES
      const merged = getMergedAdvisories({ cachePath });
      assert.equal(merged.length, KNOWN_CVE_ADVISORIES.length + 2); // + CVE-2026-99901, CVE-2026-99902

      const merged124827 = merged.find(a => a.cveId === 'CVE-2026-124827');
      assert.ok(merged124827);
      assert.equal(merged124827.kev, true); // Upgraded via CISA KEV cache overlay
      assert.equal(merged124827.cvssScore, 8.8); // Curated CVSS preserved

      const merged29927 = merged.find(a => a.cveId === 'CVE-2025-29927');
      assert.ok(merged29927);
      assert.ok(merged29927.references.includes('https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw'));

      // Ensure KNOWN_CVE_ADVISORIES was NEVER mutated
      assert.equal(JSON.stringify(KNOWN_CVE_ADVISORIES), knownSnapshotBefore);
      const original124827 = KNOWN_CVE_ADVISORIES.find(a => a.cveId === 'CVE-2026-124827');
      assert.equal(original124827.kev, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('enforces SSRF protection, HTTPS-only, DNS rebinding guard, 3xx redirect blocking, and 5 MiB cap', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sync-sec-'));
    const cachePath = path.join(tmpDir, 'advisory-cache.json');

    try {
      let fetcherInvoked = false;
      const failIfCalledFetcher = async () => {
        fetcherInvoked = true;
        return { status: 200, headers: {}, text: '[]' };
      };

      // 1. Cloud metadata SSRF URL blocked (both allowPrivate=false and allowPrivate=true)
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'http://169.254.169.254/latest/meta-data',
          fetcher: failIfCalledFetcher,
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'SSRF_POLICY_BLOCKED'
      );
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'http://169.254.169.254/latest/meta-data',
          allowPrivate: true,
          fetcher: failIfCalledFetcher,
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'SSRF_POLICY_BLOCKED'
      );

      // 2. Non-HTTPS public feed URL rejected unless allowPrivate=true
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'http://feeds.example.com/advisories.json',
          fetcher: failIfCalledFetcher,
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'HTTPS_REQUIRED'
      );

      // 3. DNS rebinding to private IP blocked
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'https://rebind.example.com/feed.json',
          dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }],
          fetcher: failIfCalledFetcher,
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'DNS_REBIND_OR_PRIVATE_IP'
      );
      assert.equal(fetcherInvoked, false, 'Fetcher must never be invoked when SSRF/HTTPS/DNS checks fail');

      // 4. 3xx Redirects blocked (redirect: 'manual' + explicit rejection)
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'https://feeds.example.com/redirect.json',
          fetcher: async (_url, opts) => {
            assert.equal(opts.redirect, 'manual');
            return {
              status: 302,
              headers: { location: 'http://169.254.169.254/latest/meta-data' },
              text: ''
            };
          },
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'REDIRECT_BLOCKED'
      );

      // 5. Response exceeding 5 MiB (Content-Length and streaming body) blocked
      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'https://feeds.example.com/huge-cl.json',
          fetcher: async () => ({
            status: 200,
            headers: { 'content-length': String(MAX_FEED_RESPONSE_BYTES + 1) },
            text: '[]'
          }),
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'FEED_TOO_LARGE'
      );

      await assert.rejects(
        () => syncAdvisoryFeeds({
          providers: ['custom'],
          customUrl: 'https://feeds.example.com/huge-stream.json',
          fetcher: async () => {
            const bigChunk = new Uint8Array(1024 * 1024); // 1 MiB chunk x 6 = 6 MiB > 5 MiB
            let count = 0;
            return {
              status: 200,
              headers: {},
              body: new ReadableStream({
                pull(controller) {
                  if (count < 6) {
                    count++;
                    controller.enqueue(bigChunk);
                  } else {
                    controller.close();
                  }
                }
              })
            };
          },
          cachePath
        }),
        err => err instanceof AdvisoryFeedSyncError && err.code === 'FEED_TOO_LARGE'
      );

      // 6. saveCachedAdvisories rejects invalid payload and does not leave corrupt cache
      assert.throws(
        () => saveCachedAdvisories('not-an-array', {}, { cachePath }),
        err => err instanceof AdvisoryFeedSyncError
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
