import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  escapeHtml,
  renderCategoryPills,
  formatClientCsvCell,
  buildClientCsvReport,
  parseCustomHeadersInput,
  buildClientSarifReport,
  renderApiCommunicationSection,
  renderApiAiOutput,
  handleScanOriginTrigger,
  normalizeTargetScheme,
  isBareIpInput,
  preserveBareIpOrNormalize,
  normalizeStacksList,
  renderDeviceInfoHtml,
  renderMatchedEvidenceHtml,
  renderOastTelemetryCardHtml,
  renderScanResults,
  getCanonicalOrigin,
  scanBrowserWebStorageForTokens,
  renderAuthArtifactsCard,
  renderTargetSystemsUi,
  openLsrStudioDetailView,
  closeLsrStudioDetailView,
  renderLsrInlineStepsSummary,
  updateActiveScanConfigSummary,
  openSaveScanScheduleModal,
  closeSaveScanScheduleModal
} from '../../ui/app.js';
import {
  renderCveCoveragePanel,
  buildCoverageQueryUrl,
  flattenAuditRows,
  filterCveRows,
  parseCustomAdvisoriesInput,
  formatCveDbComparisonVerdictHtml,
  MAX_CUSTOM_JSON_FILE_BYTES
} from '../../ui/components/cve-coverage.js';
import { buildAiFixHtml } from '../../ui/components/evidence-viewer.js';
import {
  renderSystemGuardrails,
  inferRuleType,
  serializeScopeRules,
  parseScopeRulesText,
  getProviderModelHint
} from '../../ui/components/system-guardrails.js';
import {
  renderEnterpriseSuitePanel,
  escapeHtml as escapeEnterpriseHtml,
  isSafeExternalOrApiUrl,
  MAX_SBOM_CLIENT_BYTES
} from '../../ui/components/enterprise-suite.js';
import {
  DOCS_CATEGORIES,
  DOCS_GUIDES,
  filterDocsGuides,
  resolveGuideIdFromHash,
  renderDocsHubPanel
} from '../../ui/components/docs-hub.js';
import { initDocsStandalonePage } from '../../ui/docs-standalone.js';
import { evaluateAssetGate } from '../../core/guard.js';
import { normalizeTargetInput } from '../../core/validator.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const UI_DIR = path.join(REPO_ROOT, 'ui');
const UI_COMPONENTS_DIR = path.join(UI_DIR, 'components');

const ALL_7_TABS = [
  'new-scan',
  'scan-results',
  'tasks-sessions',
  'dual-graph',
  'traffic-replay',
  'history',
  'catalog'
];

describe('UI Components, Accessibility, CSP Hygiene & CVE Coverage (M5)', () => {
  test('escapeHtml escapes HTML special characters and handles nullish/numeric inputs', () => {
    assert.equal(escapeHtml(null), '');
    assert.equal(escapeHtml(undefined), '');
    assert.equal(escapeHtml(42), '42');
    assert.equal(
      escapeHtml('<script>alert("xss" & \'test\')</script>'),
      '&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;test&#39;)&lt;/script&gt;'
    );
  });

  test('ui/index.html defines all 7 tabs with matching WAI-ARIA tablist/tab/tabpanel attributes', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    assert.match(html, /<nav[^>]*class="nav-tabs"[^>]*role="tablist"/);

    for (const tab of ALL_7_TABS) {
      assert.match(
        html,
        new RegExp(`id="tab-btn-${tab}"`),
        `Missing id="tab-btn-${tab}" on tab button`
      );
      assert.match(
        html,
        new RegExp(`data-tab="${tab}"[^>]*role="tab"|role="tab"[^>]*data-tab="${tab}"`),
        `Missing role="tab" for ${tab}`
      );
      assert.match(
        html,
        new RegExp(`aria-controls="tab-${tab}"`),
        `Missing aria-controls="tab-${tab}"`
      );
      assert.match(
        html,
        new RegExp(`id="tab-${tab}"[^>]*role="tabpanel"|role="tabpanel"[^>]*id="tab-${tab}"`),
        `Missing role="tabpanel" for #tab-${tab}`
      );
      assert.match(
        html,
        new RegExp(`aria-labelledby="tab-btn-${tab}"`),
        `Missing aria-labelledby="tab-btn-${tab}"`
      );
    }
  });

  test('ui/index.html removes hardcoded 54 check counts and exposes CVE Coverage UI hooks', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    assert.equal(/All 54 vulnerability checks/i.test(html), false);
    assert.equal(/Force All 54 Checks/i.test(html), false);
    assert.match(html, /id="catalog-total-text"/);
    assert.match(html, /id="force-all-count"/);
    assert.match(html, /id="total-checks-badge"/);

    // Tab 2 CVE banner & Tab 7 CVE Coverage Audit sub-view
    assert.match(html, /id="results-cve-coverage-banner"/);
    assert.match(html, /id="btn-view-catalog-cve-coverage"/);
    assert.match(html, /id="catalog-cve-coverage-view"/);
    assert.match(html, /id="cve-coverage-root"/);

    // Distinct catalog categories filterable
    assert.ok(html.includes('Supply Chain Security'));
    assert.ok(html.includes('Network &amp; Transport'));
    assert.ok(html.includes('Injection &amp; Input'));
    assert.equal(typeof renderCategoryPills, 'function');
  });

  test('CSP & UX hygiene: zero alert/confirm/prompt/eval and zero inline on* HTML attributes across ui/', () => {
    const filesToCheck = [
      path.join(UI_DIR, 'index.html'),
      path.join(UI_DIR, 'app.js'),
      ...fs.readdirSync(UI_COMPONENTS_DIR).map(f => path.join(UI_COMPONENTS_DIR, f))
    ];

    for (const filePath of filesToCheck) {
      const content = fs.readFileSync(filePath, 'utf8');
      const rel = path.relative(REPO_ROOT, filePath);

      assert.equal(/\balert\s*\(/.test(content), false, `${rel} must not contain alert()`);
      assert.equal(/\bconfirm\s*\(/.test(content), false, `${rel} must not contain confirm()`);
      assert.equal(/\bprompt\s*\(/.test(content), false, `${rel} must not contain prompt()`);
      assert.equal(/\beval\s*\(/.test(content), false, `${rel} must not contain eval()`);
      assert.equal(/\bnew\s+Function\s*\(/.test(content), false, `${rel} must not contain new Function()`);

      if (filePath.endsWith('.html')) {
        assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `${rel} must not contain inline on* attributes`);
      } else {
        // Check HTML template attributes inside JS (e.g. onclick=, onload=)
        assert.equal(
          /\s+on(?:click|change|input|submit|load|error|keydown|keyup|mouseover)\s*=/i.test(content),
          false,
          `${rel} must not inject inline on* HTML attributes`
        );
      }
    }
  });

  test('ui/app.js handles agent SSE events, cvssScore/cveIds badges, optional chaining, and 250-node feed cap', () => {
    const appJs = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');
    assert.match(appJs, /'agent'/);
    assert.match(appJs, /\bcvssScore\b/);
    assert.match(appJs, /\bcveIds\b/);
    assert.match(appJs, /diff\?\./);
    assert.match(appJs, /item\?\.prev\?\./);
    assert.match(appJs, /item\?\.curr\?\./);
    assert.match(appJs, /250/);
  });

  test('ui/components/cve-coverage.js exports panel & pure helpers for query, flattening, filtering, and JSON parsing', async () => {
    assert.equal(typeof renderCveCoveragePanel, 'function');
    // Calling with null container should gracefully no-op
    await renderCveCoveragePanel(null);

    assert.equal(buildCoverageQueryUrl(), '/api/cves/coverage');
    assert.equal(buildCoverageQueryUrl({ tech: 'nextjs, spring', feed: true }), '/api/cves/coverage?tech=nextjs%2Cspring&feed=1');
    assert.equal(buildCoverageQueryUrl({ tech: ['tomcat', 'java'], feed: false }), '/api/cves/coverage?tech=tomcat%2Cjava');

    const sampleAudit = {
      missing: [
        { cveId: 'CVE-2025-11111', ecosystem: 'nextjs', severity: 'HIGH', cvssScore: 7.5, kev: false, title: 'Non-KEV missing' },
        { cveId: 'CVE-2025-29927', ecosystem: 'nextjs', severity: 'CRITICAL', cvssScore: 9.1, kev: true, title: 'Next.js KEV missing' }
      ],
      partial: [
        { cveId: 'CVE-2024-50379', ecosystem: 'tomcat', severity: 'CRITICAL', cvssScore: 9.8, kev: false, cwe: 'CWE-362', checks: ['cve-tomcat'] }
      ],
      covered: [
        { cveId: 'CVE-2026-123007', ecosystem: 'nginx', severity: 'CRITICAL', cvssScore: 9.8, kev: true, cwe: 'CWE-122', checks: ['cve-2026-123007'] }
      ]
    };

    const rows = flattenAuditRows(sampleAudit);
    assert.equal(rows.length, 4);
    assert.equal(rows[0].cveId, 'CVE-2025-29927'); // KEV missing sorted first
    assert.equal(rows[1].cveId, 'CVE-2025-11111');
    assert.equal(rows[2].status, 'partial');
    assert.equal(rows[3].status, 'covered');

    assert.equal(filterCveRows(rows, { status: 'missing' }).length, 2);
    assert.equal(filterCveRows(rows, { ecosystem: 'tomcat' }).length, 1);
    assert.equal(filterCveRows(rows, { search: 'CWE-122' })[0].cveId, 'CVE-2026-123007');
    assert.equal(filterCveRows(rows, { search: 'cve-tomcat' })[0].cveId, 'CVE-2024-50379');

    assert.equal(parseCustomAdvisoriesInput('').valid, false);
    assert.equal(parseCustomAdvisoriesInput('{bad json').valid, false);
    assert.equal(parseCustomAdvisoriesInput('{"foo":1}').valid, false);
    const arrRes = parseCustomAdvisoriesInput('[{"cveId":"CVE-2025-29927"}]');
    assert.equal(arrRes.valid, true);
    assert.equal(arrRes.advisories.length, 1);
    const wrappedRes = parseCustomAdvisoriesInput('{"advisories":[{"cveId":"CVE-2025-29927"}]}');
    assert.equal(wrappedRes.valid, true);
    assert.equal(wrappedRes.advisories.length, 1);
  });

  test('ui/components/system-guardrails.js preserves isAllowed and ruleType matching core/guard.js', () => {
    assert.equal(typeof renderSystemGuardrails, 'function');

    assert.equal(inferRuleType('10.0.0.0/8'), 'cidr');
    assert.equal(inferRuleType('2001:db8::/32'), 'cidr');
    assert.equal(inferRuleType('192.168.1.5'), 'exact_ip');
    assert.equal(inferRuleType('192.168.*'), 'fuzzy_ip');
    assert.equal(inferRuleType('*.example.com'), 'fuzzy_domain');
    assert.equal(inferRuleType('.gov'), 'fuzzy_domain');
    assert.equal(inferRuleType('api.example.com'), 'exact_domain');
    assert.equal(inferRuleType('https://api.example.com/v1'), 'exact_url');
    assert.equal(inferRuleType('https://api.example.com/v1/*'), 'fuzzy_url');

    const rulesFromCore = [
      { id: 'r1', isAllowed: false, ruleType: 'cidr', pattern: '10.0.0.0/8' },
      { id: 'r2', isAllowed: false, ruleType: 'fuzzy_domain', pattern: '*.corp.internal' },
      { id: 'r3', isAllowed: true, ruleType: 'exact_url', pattern: 'https://app.example.com/health' },
      { id: 'r4', isAllowed: true, ruleType: 'exact_domain', pattern: 'app.example.com' }
    ];

    const serialized = serializeScopeRules(rulesFromCore);
    assert.equal(
      serialized,
      [
        'deny:cidr:10.0.0.0/8',
        'deny:fuzzy_domain:*.corp.internal',
        'allow:exact_url:https://app.example.com/health',
        'allow:exact_domain:app.example.com'
      ].join('\n')
    );

    const parsed = parseScopeRulesText(
      [
        serialized,
        'deny:172.16.0.0/12',
        'allow:https://staging.example.com/api',
        'deny:2001:db8::/32'
      ].join('\n')
    );

    assert.equal(parsed[0].isAllowed, false);
    assert.equal(parsed[0].ruleType, 'cidr');
    assert.equal(parsed[0].pattern, '10.0.0.0/8');

    assert.equal(parsed[2].isAllowed, true);
    assert.equal(parsed[2].ruleType, 'exact_url');
    assert.equal(parsed[2].pattern, 'https://app.example.com/health');

    assert.equal(parsed[4].isAllowed, false);
    assert.equal(parsed[4].ruleType, 'cidr');
    assert.equal(parsed[4].pattern, '172.16.0.0/12');

    assert.equal(parsed[5].isAllowed, true);
    assert.equal(parsed[5].ruleType, 'exact_url');
    assert.equal(parsed[5].pattern, 'https://staging.example.com/api');

    assert.equal(parsed[6].isAllowed, false);
    assert.equal(parsed[6].ruleType, 'cidr');
    assert.equal(parsed[6].pattern, '2001:db8::/32');

    // Verify round-tripped rules work identically in core/guard.js evaluateAssetGate
    const deniedCidr = evaluateAssetGate({ url: 'http://internal.example.com', ip: '10.1.2.3' }, { rules: parsed });
    assert.equal(deniedCidr.allowed, false);

    const deniedWildcard = evaluateAssetGate('https://admin.corp.internal', { rules: parsed });
    assert.equal(deniedWildcard.allowed, false);

    const allowedDomain = evaluateAssetGate('https://app.example.com/home', { rules: parsed });
    assert.equal(allowedDomain.allowed, true);
  });

  test('CANDIDATE-6: client CSV fallback neutralizes formula-leading characters (=, +, -, @, tab, cr, leading whitespace)', () => {
    assert.equal(formatClientCsvCell('=1+1'), '"\'=1+1"');
    assert.equal(formatClientCsvCell('+cmd|\' /C calc\'!A0'), '"\'+cmd|\' /C calc\'!A0"');
    assert.equal(formatClientCsvCell('-2+3'), '"\'-2+3"');
    assert.equal(formatClientCsvCell('@SUM(1,1)'), '"\'@SUM(1,1)"');
    assert.equal(formatClientCsvCell('\t=1+1'), '"\'\t=1+1"');
    assert.equal(formatClientCsvCell('\r=1+1'), '"\'\r=1+1"');
    assert.equal(formatClientCsvCell('  =HYPERLINK("https://evil.test")'), '"\'  =HYPERLINK(""https://evil.test"")"');
    assert.equal(formatClientCsvCell('Normal "quoted" text'), '"Normal ""quoted"" text"');

    const csv = buildClientCsvReport([
      {
        status: 'VULNERABLE',
        severity: 'HIGH',
        name: 'test-check',
        title: '+cmd',
        target: 'https://example.com',
        detail: '=1+1',
        fix: '@SUM(1,1)'
      }
    ]);
    assert.ok(csv.startsWith('\uFEFF'), 'Client CSV fallback must include UTF-8 BOM');
    assert.ok(csv.includes('\r\n'), 'Client CSV fallback must use CRLF');
    assert.ok(csv.includes('"\'+cmd"'));
    assert.ok(csv.includes('"\'=1+1"'));
    assert.ok(csv.includes('"\'@SUM(1,1)"'));
  });

  test('v2.3 ui/index.html exposes System Doctor, SARIF export, AI Action Roadmap, and Custom Headers hooks with zero inline on* attributes', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    assert.match(html, /class="header-right"/);
    assert.match(html, /id="btn-open-system-doctor"/);
    assert.match(html, /id="system-doctor-backdrop"[^>]*role="dialog"[^>]*aria-modal="true"[^>]*aria-labelledby="system-doctor-title"/);
    assert.match(html, /id="doctor-target-input"/);
    assert.match(html, /id="doctor-allow-private"/);
    assert.match(html, /id="btn-run-target-diagnose"/);

    assert.match(html, /id="custom-headers-input"/);
    assert.match(html, /id="btn-export-sarif"/);
    assert.match(html, /id="btn-generate-ai-summary"/);
    assert.match(html, /id="ai-summary-container"/);

    assert.equal(/\bon[a-z]+\s*=/i.test(html), false, 'ui/index.html must have zero inline on* attributes');
  });

  test('v2.3 ui/app.js & ui/components/evidence-viewer.js wire System Doctor, AI Advisor, SARIF, and Custom Headers cleanly', () => {
    const appJs = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');
    const evJs = fs.readFileSync(path.join(UI_COMPONENTS_DIR, 'evidence-viewer.js'), 'utf8');

    for (const content of [appJs, evJs]) {
      assert.equal(/\balert\s*\(/.test(content), false);
      assert.equal(/\beval\s*\(/.test(content), false);
    }

    assert.match(appJs, /\/api\/system\/doctor/);
    assert.match(appJs, /\/api\/system\/diagnose-target/);
    assert.match(appJs, /\/api\/ai\/remediate/);
    assert.match(appJs, /\/api\/ai\/summary/);
    assert.match(appJs, /\bsarif\b/i);
    assert.match(appJs, /\bops\b/);

    assert.match(evJs, /data-ev-action="ai-fix"/);
    assert.match(evJs, /data-role="ev-ai-fix-panel"/);
    assert.match(evJs, /\/api\/ai\/remediate/);

    // Pure helpers: parseCustomHeadersInput
    assert.deepEqual(parseCustomHeadersInput('   \n  '), { valid: true, headers: undefined });
    const parsedOk = parseCustomHeadersInput('X-Api-Key: secret-123\nX-Custom-Env: staging');
    assert.equal(parsedOk.valid, true);
    assert.deepEqual(parsedOk.headers, { 'X-Api-Key': 'secret-123', 'X-Custom-Env': 'staging' });
    assert.equal(parseCustomHeadersInput('InvalidLineNoColon').valid, false);
    assert.equal(parseCustomHeadersInput('X-Test: bad\x00value').valid, false);
    assert.equal(parseCustomHeadersInput('Host: evil.example').valid, false);
    assert.equal(parseCustomHeadersInput('Transfer-Encoding: chunked').valid, false);
    assert.equal(parseCustomHeadersInput('Keep-Alive: timeout=5').valid, false);
    assert.equal(parseCustomHeadersInput('__proto__: bad').valid, false);
    assert.equal(parseCustomHeadersInput(Array.from({ length: 33 }, (_, i) => `X-H-${i}: 1`).join('\n')).valid, false);
    assert.equal(parseCustomHeadersInput(`X-Big: ${'A'.repeat(8500)}`).valid, false);

    // C11: generateAiSummaryRoadmap sends { scanId, audience } without full scanResult when scanId exists
    assert.match(appJs, /const payload = scanId\s*\?\s*\{\s*scanId,\s*audience\s*\}/);

    // Pure helper: buildClientSarifReport produces valid SARIF 2.1.0
    const sarif = buildClientSarifReport({
      results: [
        {
          checkId: 'security-headers',
          status: 'VULNERABLE',
          severity: 'HIGH',
          target: 'https://example.com',
          detail: 'Missing CSP',
          cwe: 'CWE-693',
          cvssScore: 6.5
        },
        {
          checkId: 'ssl-tls',
          status: 'SAFE',
          severity: 'NONE',
          target: 'https://example.com'
        }
      ]
    });
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].level, 'error');

    // Pure helper: buildAiFixHtml escapes untrusted strings
    const fixHtml = buildAiFixHtml({
      mode: 'ai',
      provider: 'gemini',
      model: 'gemini-2.5-flash',
      audience: 'pro',
      plainExplanation: 'Missing <script>alert(1)</script> header',
      rootCause: 'No CSP configured',
      solutionSteps: ['Add CSP header'],
      patchSnippet: 'add_header Content-Security-Policy "default-src \'self\'";',
      patchLanguage: 'nginx',
      verifyCommand: 'curl -sI https://example.com',
      verifyExpected: 'CSP header present',
      developerPrompt: 'Fix CSP'
    });
    assert.match(fixHtml, /AI Powered/);
    assert.equal(fixHtml.includes('<script>alert(1)</script>'), false);
    assert.ok(fixHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  test('v2.3 ui/components/system-guardrails.js includes Gemini provider option, model hints, and masked key status', () => {
    const guardJs = fs.readFileSync(path.join(UI_COMPONENTS_DIR, 'system-guardrails.js'), 'utf8');
    assert.match(guardJs, /<option value="gemini">Google Gemini \(generateContent\)<\/option>/);
    assert.match(guardJs, /<option value="openai-responses">/);
    assert.match(guardJs, /Key Configured/);
    assert.match(guardJs, /No Key/);
    assert.equal(guardJs.includes('p.apiKey}</code>'), false, 'Raw/masked apiKey string must not be rendered');

    const geminiHint = getProviderModelHint('gemini');
    assert.equal(geminiHint.defaultModel, 'gemini-2.5-flash');
    assert.match(geminiHint.placeholder, /gemini-2\.5-flash/);
    assert.match(guardJs, /Auto-discovered/);
    assert.match(guardJs, /data-edit-profile/);
  });

  test('v2.3 ui/index.html & ui/app.js expose SPA API Communication preview, results card, and Ask AI triggers', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    // Tab 1 Tech Detect Banner API Communication row hooks
    assert.match(html, /id="tech-detect-api-row"/);
    assert.match(html, /id="tech-detect-api-badge"/);
    assert.match(html, /id="tech-detect-api-details"/);
    assert.match(html, /id="tech-detect-api-endpoints"/);
    assert.match(html, /id="btn-analyze-detect-api"/);
    assert.match(html, /id="tech-detect-api-ai-output"/);
    assert.match(html, /🤖 Ask AI About APIs/);

    // Tab 2 Scan Results API Card hooks
    assert.match(html, /id="results-api-card"/);
    assert.match(html, /id="results-api-summary"/);
    assert.match(html, /id="results-api-endpoints"/);
    assert.match(html, /id="btn-analyze-results-api"/);
    assert.match(html, /id="results-api-ai-output"/);

    const appJs = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');
    // Client wiring for POST /api/ai/analyze-api
    assert.match(appJs, /apiPost\('\/api\/ai\/analyze-api'/);
    assert.match(appJs, /data-scan-origin/);
    assert.match(appJs, /handleScanOriginTrigger/);
    assert.match(appJs, /renderApiCommunicationSection/);
    assert.match(appJs, /renderApiAiOutput/);

    // Prioritizes scanId on results analysis payload
    assert.match(appJs, /const payload = scanId\s*\?\s*\{\s*scanId,\s*audience\s*\}\s*:\s*\{/);

    // SSE fingerprint updates live-tech-chips when apiCommunication.usesApi is true
    assert.match(appJs, /apiComm\?\.usesApi/);
    assert.match(appJs, /chip-api-active/);
  });

  test('renderApiCommunicationSection populates status badge, chips, endpoints, and external backend scan triggers with XSS safety', () => {
    const mockBadge = { textContent: '', className: '' };
    const mockDetails = { innerHTML: '' };
    const mockEndpoints = { innerHTML: '', classList: { remove() {}, add() {} } };
    const mockBtn = { classList: { remove() {} }, disabled: false };

    // Case 1: Uses API with Angular HttpClient, same-origin endpoints & external backend origins
    renderApiCommunicationSection({
      statusBadgeEl: mockBadge,
      detailsEl: mockDetails,
      endpointsEl: mockEndpoints,
      analyzeBtnEl: mockBtn,
      apiComm: {
        usesApi: true,
        architecture: 'spa_rest',
        clients: ['Angular HttpClient', '<script>alert(1)</script>'],
        protocols: ['rest'],
        sameOriginEndpoints: ['/api/v1/orders', '/api/<img src=x onerror=alert(2)>/users'],
        externalApiOrigins: ['https://api.backend.example'],
        summary: 'Detected Angular HttpClient with 2 routes & 1 external API.'
      }
    });

    assert.equal(mockBadge.textContent, 'Yes — SPA / API Client');
    assert.match(mockBadge.className, /badge-api-active/);
    assert.match(mockDetails.innerHTML, /Angular HttpClient/);
    assert.match(mockDetails.innerHTML, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    assert.equal(mockDetails.innerHTML.includes('<script>alert(1)</script>'), false);
    assert.match(mockEndpoints.innerHTML, /class="api-endpoint-pill"/);
    assert.match(mockEndpoints.innerHTML, /\/api\/v1\/orders/);
    assert.match(mockEndpoints.innerHTML, /&lt;img src=x onerror=alert\(2\)&gt;/);
    assert.equal(mockEndpoints.innerHTML.includes('<img src=x onerror=alert(2)>'), false);
    assert.match(mockEndpoints.innerHTML, /class="api-external-pill"/);
    assert.match(mockEndpoints.innerHTML, /data-scan-origin="https:\/\/api\.backend\.example"/);
    assert.match(mockEndpoints.innerHTML, /🎯 Scan Backend API/);

    // Case 2: Not detected / usesApi: false
    renderApiCommunicationSection({
      statusBadgeEl: mockBadge,
      detailsEl: mockDetails,
      endpointsEl: mockEndpoints,
      analyzeBtnEl: mockBtn,
      apiComm: { usesApi: false }
    });

    assert.equal(mockBadge.textContent, 'Not Detected');
    assert.match(mockBadge.className, /badge-api-inactive/);
    assert.match(mockDetails.innerHTML, /No client-side SPA API frameworks/);
    assert.equal(mockEndpoints.innerHTML, '');
  });

  test('renderApiAiOutput renders AI vs playbook modes, recommendations, LLM pool settings navigation, and neutralizes XSS', () => {
    const mockContainer = {
      innerHTML: '',
      classList: { remove() {} },
      querySelector() { return null; }
    };

    // Case 1: Playbook fallback due to no LLM configured
    renderApiAiOutput(mockContainer, {
      mode: 'playbook',
      audience: 'pro',
      fallbackReason: 'no_llm_configured',
      headline: 'Deterministic Playbook: Secure Angular & SPA API Communication',
      explanation: 'Target uses client-side API requests to external servers with untrusted token: <svg onload=alert(3)>.',
      recommendations: [
        'Enforce strict CSP connect-src directives',
        'Verify CORS headers on backend APIs: <b onmouseover=alert(4)>test</b>'
      ],
      configGuidance: 'proxy.conf.json:\n{ "/api": { "target": "https://api.backend.example", "secure": true } }',
      nextScanTargets: ['https://api.backend.example'],
      developerPrompt: 'Audit Angular HttpClient authentication interceptors and token storage.'
    });

    assert.match(mockContainer.innerHTML, /Built-in Playbook/);
    assert.match(mockContainer.innerHTML, /Developer \/ Pro/);
    assert.match(mockContainer.innerHTML, /btn-goto-llm-pool/);
    assert.match(mockContainer.innerHTML, /Configure LLM in Settings \(Tab 7\)/);
    assert.match(mockContainer.innerHTML, /Deterministic Playbook/);
    assert.match(mockContainer.innerHTML, /&lt;svg onload=alert\(3\)&gt;/);
    assert.equal(mockContainer.innerHTML.includes('<svg onload=alert(3)>'), false);
    assert.match(mockContainer.innerHTML, /&lt;b onmouseover=alert\(4\)&gt;/);
    assert.equal(mockContainer.innerHTML.includes('<b onmouseover=alert(4)>'), false);
    assert.match(mockContainer.innerHTML, /proxy\.conf\.json/);
    assert.match(mockContainer.innerHTML, /data-scan-origin="https:\/\/api\.backend\.example"/);
    assert.match(mockContainer.innerHTML, /btn-copy-api-prompt/);

    // Case 2: Live AI response
    renderApiAiOutput(mockContainer, {
      mode: 'ai',
      provider: 'gemini',
      model: 'gemini-2.5-flash',
      audience: 'beginner',
      headline: 'AI Security Assessment: SPA Client Endpoints',
      explanation: 'Analysis performed with Gemini AI advisor.',
      recommendations: ['Do not store private API keys in client JavaScript bundles.'],
      nextScanTargets: []
    });

    assert.match(mockContainer.innerHTML, /AI Powered \(gemini \/ gemini-2\.5-flash\)/);
    assert.match(mockContainer.innerHTML, /Owner \/ Beginner/);
  });

  test('handleScanOriginTrigger enforces https?:// URL validation and rejects invalid/dangerous schemes', () => {
    // Dangerous or invalid schemes must be rejected
    assert.equal(handleScanOriginTrigger('javascript:alert(1)'), false);
    assert.equal(handleScanOriginTrigger('data:text/html,<script>alert(1)</script>'), false);
    assert.equal(handleScanOriginTrigger('file:///etc/passwd'), false);
    assert.equal(handleScanOriginTrigger('ftp://example.com'), false);
    assert.equal(handleScanOriginTrigger(''), false);
    assert.equal(handleScanOriginTrigger(null), false);
    assert.equal(handleScanOriginTrigger(undefined), false);

    // Valid http / https origins accepted
    assert.equal(handleScanOriginTrigger('https://api.backend.example'), true);
    assert.equal(handleScanOriginTrigger('http://127.0.0.1:8080'), true);
  });

  test('external CVE DB query URL builder, multi-format JSON parser, and Docker live auto-sync configuration', () => {
    assert.equal(
      buildCoverageQueryUrl({
        tech: 'laravel',
        feed: true,
        provider: 'osv',
        packages: 'laravel/framework@11.30.0'
      }),
      '/api/cves/coverage?tech=laravel&feed=1&provider=osv&packages=laravel%2Fframework%4011.30.0'
    );

    const nvdInput = parseCustomAdvisoriesInput(JSON.stringify({
      vulnerabilities: [{ cve: { id: 'CVE-2026-44001' } }]
    }));
    assert.equal(nvdInput.valid, true);
    assert.equal(nvdInput.advisories.length, 1);

    const osvBatchInput = parseCustomAdvisoriesInput(JSON.stringify({
      results: [{ vulns: [{ id: 'GHSA-1234', aliases: ['CVE-2026-44002'] }] }]
    }));
    assert.equal(osvBatchInput.valid, true);
    assert.equal(osvBatchInput.advisories.length, 1);

    // Verify Dockerfile, docker-compose.yml, .dockerignore, and package.json scripts exist and configure live auto-sync
    const dockerfile = fs.readFileSync(path.join(REPO_ROOT, 'Dockerfile'), 'utf8');
    assert.match(dockerfile, /FROM node:24-alpine/);
    assert.match(dockerfile, /HOST=0\.0\.0\.0/);
    assert.match(dockerfile, /EXPOSE 4321/);

    const compose = fs.readFileSync(path.join(REPO_ROOT, 'docker-compose.yml'), 'utf8');
    assert.match(compose, /"--watch"/);
    assert.match(compose, /\.\/checks:\/app\/checks/);
    assert.match(compose, /\.\/core:\/app\/core/);
    assert.match(compose, /\.\/ui:\/app\/ui/);
    assert.match(compose, /develop:/);

    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.ok(pkg.scripts['docker:up']);
    assert.ok(pkg.scripts['docker:watch']);
    assert.ok(pkg.scripts['ui:watch']);
  });

  test('M3 UI: normalizeTargetScheme mirrors validator.js for quoted, trailing-backslash, IPv6, localhost & bare domain inputs', () => {
    assert.equal(normalizeTargetScheme('"192.168.68.53\\"'), 'http://192.168.68.53');
    assert.equal(normalizeTargetScheme('192.168.68.53"'), 'http://192.168.68.53');
    assert.equal(normalizeTargetScheme('http://192.168.68.53\\'), 'http://192.168.68.53');
    assert.equal(normalizeTargetScheme('192.168.1.1:8443'), 'https://192.168.1.1:8443');
    assert.equal(normalizeTargetScheme('localhost:3000'), 'http://localhost:3000');
    assert.equal(normalizeTargetScheme('localhost:443'), 'https://localhost:443');
    assert.equal(normalizeTargetScheme('::1'), 'http://[::1]');
    assert.equal(normalizeTargetScheme('nas.local\\'), 'https://nas.local');
    assert.equal(normalizeTargetScheme('nas.local:80'), 'http://nas.local:80');
    assert.equal(normalizeTargetScheme('192.168.01.1'), 'https://192.168.01.1');
    assert.equal(normalizeTargetScheme('fe80::1%eth0'), 'http://[fe80::1%eth0]');
    for (const edge of ['192.168.01.1', 'fe80::1%eth0', 'fe80::1%', 'fe80::1%eth0%1', '192.168.0.1', '::1%lo']) {
      assert.equal(normalizeTargetScheme(edge), normalizeTargetInput(edge), `Parity failed for ${edge}`);
    }
  });

  test('R1 UI: isBareIpInput and preserveBareIpOrNormalize preserve scheme-less port-less IPs on blur/submit', () => {
    assert.equal(isBareIpInput('104.21.43.139'), true);
    assert.equal(isBareIpInput('"104.21.43.139\\"'), true);
    assert.equal(isBareIpInput('::1'), true);
    assert.equal(isBareIpInput('[::1]'), true);
    assert.equal(isBareIpInput('104.21.43.139:8080'), false);
    assert.equal(isBareIpInput('http://104.21.43.139'), false);
    assert.equal(isBareIpInput('example.com'), false);

    assert.equal(preserveBareIpOrNormalize('104.21.43.139'), '104.21.43.139');
    assert.equal(preserveBareIpOrNormalize('"104.21.43.139\\"'), '104.21.43.139');
    assert.equal(preserveBareIpOrNormalize('::1'), '::1');
    assert.equal(preserveBareIpOrNormalize('104.21.43.139:8443'), 'https://104.21.43.139:8443');
    assert.equal(preserveBareIpOrNormalize('example.com'), 'https://example.com');
  });

  test('M3 UI: ui/index.html & ui/app.js expose device preset, Device Category selector, allowPrivate auto-toggle & CSP compliance', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    assert.match(html, /id="device-category-wrap"/);
    assert.match(html, /id="opt-device-category"/);
    assert.match(html, /value="all"/);
    assert.match(html, /value="smart_tv"/);
    assert.match(html, /value="ip_camera"/);
    assert.match(html, /value="pc_workstation"/);
    assert.match(html, /id="tech-detect-device-row"/);
    assert.match(html, /id="live-device-summary"/);
    assert.match(html, /id="results-device-info"/);

    const appJs = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');
    assert.match(appJs, /id:\s*'device'/);
    assert.match(appJs, /allowPrivateEl\.checked\s*=\s*true/);
    assert.match(appJs, /deviceMode/);
    assert.match(appJs, /deviceCategory/);
  });

  test('M3 UI: normalizeStacksList, renderDeviceInfoHtml, and renderMatchedEvidenceHtml handle Array/Object stacks, device badges & XSS escaping', () => {
    const arrNorm = normalizeStacksList([{ target: 'http://192.168.68.53', primary: 'device' }]);
    assert.equal(arrNorm.length, 1);
    assert.equal(arrNorm[0].target, 'http://192.168.68.53');

    const objNorm = normalizeStacksList({
      'http://192.168.68.53': { primary: 'device', summary: 'Samsung Smart TV' }
    });
    assert.equal(objNorm.length, 1);
    assert.equal(objNorm[0].target, 'http://192.168.68.53');
    assert.equal(objNorm[0].summary, 'Samsung Smart TV');

    const singleNorm = normalizeStacksList({ primary: 'device', deviceInfo: { detected: true } });
    assert.equal(singleNorm.length, 1);

    const devHtml = renderDeviceInfoHtml({
      detected: true,
      category: 'smart_tv',
      categoryLabel: 'Smart TV & Streaming Media Device',
      vendor: 'Samsung <script>x</script>',
      modelName: 'UN55TU7000',
      os: 'Tizen 5.5',
      macAddress: 'AA:BB:CC:DD:EE:FF',
      openPorts: [8001, 8002],
      openServices: [{ port: 8001, scheme: 'http', label: 'Samsung TV API' }],
      basePortClosed: true
    });
    assert.match(devHtml, /Smart TV &amp; Streaming Media Device/);
    assert.match(devHtml, /UN55TU7000/);
    assert.match(devHtml, /8001\/HTTP/);
    assert.equal(devHtml.includes('<script>'), false);

    const evHtml = renderMatchedEvidenceHtml({
      files: [
        {
          name: 'Open RTSP Stream',
          port: 554,
          scheme: 'rtsp',
          method: 'RTSP',
          status: 200,
          statusTag: 'SUSPICIOUS',
          matchedSignal: 'RTSP DESCRIBE <img src=x>'
        }
      ]
    });
    assert.match(evHtml, /SUSPICIOUS/);
    assert.match(evHtml, /Port 554\/RTSP/);
    assert.match(evHtml, /\(RTSP\)/);
    assert.equal(evHtml.includes('(HTTP 200)'), false);
    assert.equal(evHtml.includes('<img src=x>'), false);
  });

  test('M3 UI: renderScanResults supports both Array stacks and keyed Object stacks with deviceInfo', () => {
    const prevDocument = globalThis.document;
    const makeEl = () => ({
      classList: {
        hidden: false,
        add(c) { if (c === 'hidden') this.hidden = true; },
        remove(c) { if (c === 'hidden') this.hidden = false; },
        toggle(c, force) { if (c === 'hidden') this.hidden = Boolean(force); }
      },
      textContent: '',
      innerHTML: '',
      className: '',
      value: '',
      checked: false,
      querySelectorAll: () => []
    });
    const elements = new Map();
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };
    globalThis.document = {
      getElementById: getEl,
      querySelectorAll: () => []
    };

    try {
      const sampleDevice = {
        detected: true,
        category: 'ip_camera',
        categoryLabel: 'IP Camera / NVR',
        vendor: 'Hikvision',
        modelName: 'DS-2CD2043',
        openPorts: [80, 554]
      };
      renderScanResults({
        results: [
          {
            checkId: 'device-security',
            name: 'device-security',
            target: 'http://192.168.1.50',
            status: 'SUSPICIOUS',
            severity: 'MEDIUM'
          }
        ],
        risk: { grade: 'B', score: 15, level: 'MEDIUM', summary: 'Camera exposed.' },
        stacks: {
          'http://192.168.1.50': {
            primary: 'device',
            summary: 'Hikvision IP Camera',
            detectedTags: ['device', 'ip_camera'],
            activeChecksCount: 8,
            skippedChecksCount: 40,
            deviceInfo: sampleDevice
          }
        }
      });

      assert.equal(getEl('results-stack-card').classList.hidden, false);
      assert.equal(getEl('results-device-info').classList.hidden, false);
      assert.match(getEl('results-device-info').innerHTML, /Hikvision/);
      assert.match(getEl('results-device-info').innerHTML, /DS-2CD2043/);
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('Dedicated Login & LSR Studio Tab (#tab-login-lsr), Compact Advanced LSR Selector, Top Token/Cookie Harvester Bar & renderAuthArtifactsCard XSS safety', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    // 1. Verify dedicated Login & LSR Studio tab button and panel
    assert.match(html, /id="tab-btn-login-lsr"/);
    assert.match(html, /id="tab-login-lsr"[^>]*role="tabpanel"|role="tabpanel"[^>]*id="tab-login-lsr"/);
    assert.match(html, /id="lsr-studio-token-vault-card"/);
    assert.match(html, /id="lsr-studio-token-vault-body"/);

    // 2. Verify Top-of-Scan Quick Auth, Token Harvester & Local Store Bar in #tab-new-scan
    assert.match(html, /id="top-auth-token-bar"/);
    assert.match(html, /id="top-lsr-select"/);
    assert.match(html, /id="btn-top-get-auth-token"/);
    assert.match(html, /id="btn-top-check-local-store"/);
    assert.match(html, /id="btn-top-create-lsr"/);
    assert.match(html, /id="btn-top-open-lsr-studio"/);
    assert.match(html, /id="top-auth-artifacts-card"/);
    assert.match(html, /id="top-auth-artifacts-body"/);

    // 3. Verify compact Advanced Options LSR selector (#adv-lsr-select)
    assert.match(html, /id="adv-lsr-select"/);
    assert.match(html, /id="btn-adv-create-lsr"/);
    assert.match(html, /id="btn-adv-open-lsr-studio"/);
    assert.match(html, /id="btn-adv-get-token"/);
    assert.match(html, /id="btn-adv-check-local-store"/);

    // 4. Verify getCanonicalOrigin & renderAuthArtifactsCard escape untrusted values
    assert.equal(getCanonicalOrigin('https://satprocess.com/broadbandAdmin/index.php/site/login'), 'https://satprocess.com');

    const prevDocument = globalThis.document;
    const makeEl = () => ({
      classList: {
        hidden: true,
        add(c) { if (c === 'hidden') this.hidden = true; },
        remove(c) { if (c === 'hidden') this.hidden = false; },
        toggle(c, force) { if (c === 'hidden') this.hidden = Boolean(force); }
      },
      textContent: '',
      innerHTML: '',
      className: '',
      dataset: {},
      addEventListener: () => {},
      querySelectorAll: () => []
    });
    const elements = new Map();
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };
    globalThis.document = {
      getElementById: getEl,
      querySelectorAll: () => []
    };

    try {
      renderAuthArtifactsCard(
        {
          origin: 'https://satprocess.com',
          sequenceName: 'BroadbandAdmin.lsr <img src=x onerror=alert(1)>',
          sessionId: 'sess_12345678',
          hasToken: true,
          bearerToken: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbDEzNDU2IiwiZXhwIjoxOTk5OTk5OTk5fQ.sig',
          bearerTokenPreview: 'eyJhbGciOiJI...',
          hasCookies: true,
          cookieNames: ['PHPSESSID', 'YII_CSRF_TOKEN'],
          cookieHeader: 'PHPSESSID=abc; YII_CSRF_TOKEN=xyz',
          hasLocalStorage: true,
          localStorageItems: { access_token: 'tok_123' },
          sessionStorageItems: {}
        },
        { sourceLabel: 'Found in Local Store' }
      );

      const topBodyHtml = getEl('top-auth-artifacts-body').innerHTML;
      assert.match(topBodyHtml, /https:\/\/satprocess\.com/);
      assert.match(topBodyHtml, /PHPSESSID/);
      assert.match(topBodyHtml, /access_token/);
      assert.equal(topBodyHtml.includes('<img src=x'), false, 'Must escape XSS in sequenceName');
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('Saved Target Systems Bar, 1-Click Clone, Fast Fix Verification & Schedule Manager UI + renderTargetSystemsUi XSS safety', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    const requiredTargetSystemIds = [
      'target-systems-quick-bar',
      'target-system-select',
      'target-system-name',
      'target-system-env',
      'btn-save-target-system',
      'btn-clone-target-system',
      'btn-run-target-system-fixes',
      'btn-toggle-target-systems-manager',
      'target-systems-manager-card',
      'target-system-editor-panel',
      'ts-edit-schedule-interval',
      'ts-edit-schedule-mode',
      'target-systems-list'
    ];

    for (const id of requiredTargetSystemIds) {
      assert.match(
        html,
        new RegExp(`id="${id}"`),
        `Expected id="${id}" in ui/index.html`
      );
    }

    const prevDocument = globalThis.document;
    const makeEl = () => ({
      classList: {
        hidden: false,
        add(c) { if (c === 'hidden') this.hidden = true; },
        remove(c) { if (c === 'hidden') this.hidden = false; },
        toggle(c, force) { if (c === 'hidden') this.hidden = Boolean(force); }
      },
      textContent: '',
      innerHTML: '',
      className: '',
      value: '',
      dataset: {},
      addEventListener: () => {},
      querySelectorAll: () => []
    });
    const elements = new Map();
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };
    globalThis.document = {
      getElementById: getEl,
      querySelectorAll: () => []
    };

    try {
      renderTargetSystemsUi([
        {
          id: 'ts_prod_1',
          name: 'Broadband Portal <script>alert(1)</script>',
          environment: 'production',
          targetUrl: 'https://satprocess.com/broadbandAdmin/index.php',
          profile: 'smart',
          sequenceId: 'seq_1',
          sequenceName: 'BroadbandYii.lsr <img src=x onerror=alert(2)>',
          schedule: {
            enabled: true,
            interval: 'daily',
            mode: 'open_issues_only',
            nextRunAt: '2026-11-27T00:00:00.000Z'
          },
          lastScanSummary: {
            lastGrade: 'C',
            fixedInLastRunCount: 2,
            unfixedCheckIds: ['xss', 'sqli']
          }
        }
      ]);

      const selectHtml = getEl('target-system-select').innerHTML;
      const listHtml = getEl('target-systems-list').innerHTML;

      assert.equal(getEl('target-systems-count-badge').textContent, '1');
      assert.match(getEl('ts-summary-scheduled-pill').textContent, /1 Scheduled/);
      assert.match(getEl('ts-summary-open-issues-pill').textContent, /2 Open Issues Tracked/);

      assert.match(selectHtml, /Broadband Portal &lt;script&gt;alert\(1\)&lt;\/script&gt;/);
      assert.match(selectHtml, /2 open issues/);
      assert.equal(selectHtml.includes('<script>alert(1)</script>'), false);

      // Verify environment badge, schedule pill, open-issue delta badges, and action buttons
      assert.match(listHtml, /ts-env-badge production/);
      assert.match(listHtml, /ts-schedule-pill active/);
      assert.match(listHtml, /daily · Open Issues Only/);
      assert.match(listHtml, /2 Open Check\(s\): xss, sqli/);
      assert.match(listHtml, /2 Fixed in Last Run!/);
      assert.match(listHtml, /data-ts-action="run-fixes"/);
      assert.match(listHtml, /data-ts-action="run-full"/);
      assert.match(listHtml, /data-ts-action="load"/);
      assert.match(listHtml, /data-ts-action="clone"/);
      assert.match(listHtml, /data-ts-action="edit"/);
      assert.match(listHtml, /data-ts-action="delete"/);
      assert.equal(listHtml.includes('<script>alert(1)</script>'), false);
      assert.equal(listHtml.includes('<img src=x'), false);
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('Login & LSR Studio Master-Detail Targets View shows only targets by default and opens detail config on Edit or Add Target Login', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    // Master view is visible by default; detail configuration view is hidden by default
    assert.match(html, /id="lsr-studio-targets-master-card"[^>]*class="[^"]*lsr-studio-targets-master-card"/);
    assert.match(html, /id="lsr-studio-detail-config-view"[^>]*class="[^"]*hidden"/);
    assert.match(html, /id="btn-lsr-studio-add-target"/);
    assert.match(html, /id="btn-lsr-studio-back-to-targets"/);
    assert.match(html, /id="btn-lsr-studio-open-visual-builder"/);
    assert.match(html, /id="btn-lsr-studio-save-detail"/);
    assert.match(html, /id="studio-sequence-name-input"/);
    assert.match(html, /id="studio-saved-target-select"/);
    assert.match(html, /id="lsr-studio-inline-steps-list"/);
    assert.match(html, /class="[^"]*unified-scan-options-bar"/);
    assert.match(html, /id="agentic-goal-wrap"[^>]*class="[^"]*hidden"/);
    assert.match(html, /<optgroup label="1-Click Scan Presets">/);

    const prevDocument = globalThis.document;
    const makeEl = (initialHidden = false) => ({
      classList: {
        hidden: initialHidden,
        add(c) { if (c === 'hidden') this.hidden = true; },
        remove(c) { if (c === 'hidden') this.hidden = false; },
        toggle(c, force) { if (c === 'hidden') this.hidden = Boolean(force); },
        contains(c) { return c === 'hidden' ? this.hidden : false; }
      },
      textContent: '',
      innerHTML: '',
      className: '',
      value: '',
      checked: false,
      dataset: {},
      focus: () => {},
      scrollIntoView: () => {},
      addEventListener: () => {},
      querySelectorAll: () => []
    });
    const elements = new Map();
    elements.set('lsr-studio-targets-master-card', makeEl(false));
    elements.set('lsr-studio-detail-config-view', makeEl(true));
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl(false));
      return elements.get(id);
    };
    globalThis.document = {
      getElementById: getEl,
      querySelectorAll: () => []
    };

    try {
      // 1. Default state: master card visible, detail config hidden
      assert.equal(getEl('lsr-studio-targets-master-card').classList.hidden, false);
      assert.equal(getEl('lsr-studio-detail-config-view').classList.hidden, true);

      // 2. Click Edit on a target sequence -> reveals detail configuration view and populates fields & steps
      openLsrStudioDetailView({
        sequenceId: 'seq_fearless',
        name: 'fearlessbull.lsr',
        targetUrl: 'https://fearlessbull.com/login',
        actions: [
          { type: 'navigate', url: 'https://fearlessbull.com/login' },
          { type: 'change_input', selectorType: 'id', selector: 'email', value: 'trader@example.com' },
          { type: 'click_button', selectorType: 'text', selector: 'Log in' }
        ]
      }, { isNew: false });

      assert.equal(getEl('lsr-studio-detail-config-view').classList.hidden, false);
      assert.equal(getEl('studio-target-url').value, 'https://fearlessbull.com/login');
      assert.equal(getEl('studio-sequence-name-input').value, 'fearlessbull.lsr');
      assert.match(getEl('lsr-studio-detail-mode-badge').textContent, /Edit Target/);
      assert.match(getEl('lsr-studio-inline-steps-list').innerHTML, /Step 1/);
      assert.match(getEl('lsr-studio-inline-steps-list').innerHTML, /fearlessbull\.com\/login/);

      // 3. Back to targets list -> hides detail configuration view and shows master targets list
      closeLsrStudioDetailView();
      assert.equal(getEl('lsr-studio-detail-config-view').classList.hidden, true);
      assert.equal(getEl('lsr-studio-targets-master-card').classList.hidden, false);

      // 4. Click + Add Target Login -> opens detail configuration view in Add mode
      openLsrStudioDetailView(null, { isNew: true });
      assert.equal(getEl('lsr-studio-detail-config-view').classList.hidden, false);
      assert.match(getEl('lsr-studio-detail-mode-badge').textContent, /Add New Target/);
      renderLsrInlineStepsSummary();
      assert.match(getEl('lsr-studio-inline-steps-list').innerHTML, /No login steps recorded yet/);
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('4-Step Guided Scan Stepper, Live Plain-English Summary Bar, Results Quick-Jump Bar & Login Studio Visual Guide', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    for (const id of [
      'scan-workflow-stepper',
      'step-chip-target',
      'step-chip-auth',
      'step-chip-preset',
      'step-chip-run',
      'top-auth-plain-hint',
      'active-scan-config-summary',
      'summary-pill-target',
      'summary-pill-system',
      'summary-pill-auth',
      'summary-pill-preset',
      'active-scan-plain-explainer',
      'results-quick-jump-bar',
      'jump-count-menus',
      'jump-count-sca',
      'jump-count-findings',
      'btn-results-verify-open-issues',
      'btn-results-save-target-system',
      'lsr-studio-how-it-works'
    ]) {
      assert.match(html, new RegExp(`id="${id}"`), `Expected id="${id}" in ui/index.html`);
    }

    const prevDocument = globalThis.document;
    const makeEl = () => ({
      classList: {
        hidden: false,
        completed: false,
        add(c) { if (c === 'hidden') this.hidden = true; if (c === 'completed') this.completed = true; },
        remove(c) { if (c === 'hidden') this.hidden = false; if (c === 'completed') this.completed = false; },
        toggle(c, force) {
          if (c === 'hidden') this.hidden = Boolean(force);
          if (c === 'completed') this.completed = Boolean(force);
        }
      },
      textContent: '',
      innerHTML: '',
      className: '',
      value: '',
      placeholder: '',
      checked: false,
      dataset: {},
      querySelectorAll: () => []
    });
    const elements = new Map();
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };
    globalThis.document = {
      getElementById: getEl,
      querySelectorAll: () => []
    };

    try {
      getEl('target-url').value = 'https://fearlessbull.com/<script>alert(1)</script>';
      getEl('adv-depth').value = '3';
      getEl('opt-noise-profile').value = 'balanced';

      updateActiveScanConfigSummary();

      assert.match(getEl('summary-pill-target').textContent, /https:\/\/fearlessbull\.com\//);
      assert.equal(getEl('step-chip-target').classList.completed, true);
      assert.match(getEl('active-scan-plain-explainer').innerHTML, /Ready to scan/);
      assert.equal(getEl('active-scan-plain-explainer').innerHTML.includes('<script>alert(1)</script>'), false);
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('Save Scan & Schedule Modal (#save-scan-schedule-modal) & Dedicated Saved Scans Navigation Tab (#tab-saved-scans)', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');

    for (const id of [
      'tab-btn-saved-scans',
      'saved-scans-tab-badge',
      'tab-saved-scans',
      'btn-open-save-scan-modal',
      'save-scan-schedule-modal',
      'save-scan-modal-summary',
      'save-scan-modal-schedule-interval',
      'save-scan-modal-schedule-mode',
      'btn-save-and-run-target-system',
      'btn-close-save-scan-modal'
    ]) {
      assert.match(html, new RegExp(`id="${id}"`), `Expected id="${id}" in ui/index.html`);
    }

    const prevDocument = globalThis.document;
    const makeEl = (initialHidden = false) => ({
      classList: {
        hidden: initialHidden,
        add(c) { if (c === 'hidden') this.hidden = true; },
        remove(c) { if (c === 'hidden') this.hidden = false; },
        toggle(c, force) { if (c === 'hidden') this.hidden = Boolean(force); }
      },
      textContent: '',
      innerHTML: '',
      className: '',
      value: '',
      checked: false,
      dataset: {},
      focus: () => {},
      querySelectorAll: () => []
    });
    const elements = new Map();
    elements.set('save-scan-schedule-modal', makeEl(true));
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl(false));
      return elements.get(id);
    };
    globalThis.document = {
      getElementById: getEl,
      querySelectorAll: () => []
    };

    try {
      // 1. Open Save Scan & Schedule Modal when #target-url has a URL
      getEl('target-url').value = 'https://fearlessbull.com/portal?x=<script>alert(1)</script>';
      getEl('target-system-name').value = '';
      getEl('adv-depth').value = '3';
      getEl('opt-noise-profile').value = 'balanced';

      const opened = openSaveScanScheduleModal();
      assert.equal(opened, true);
      assert.equal(getEl('save-scan-schedule-modal').classList.hidden, false);
      assert.equal(getEl('target-system-name').value, 'fearlessbull.com');
      assert.match(getEl('save-scan-modal-summary').innerHTML, /fearlessbull\.com\/portal/);
      assert.equal(getEl('save-scan-modal-summary').innerHTML.includes('<script>alert(1)</script>'), false);

      // 2. Close Save Scan & Schedule Modal hides modal
      closeSaveScanScheduleModal();
      assert.equal(getEl('save-scan-schedule-modal').classList.hidden, true);

      // 3. renderTargetSystemsUi updates #saved-scans-tab-badge with saved count
      renderTargetSystemsUi([
        {
          id: 'ts_1',
          name: 'FearlessBull Prod',
          environment: 'production',
          targetUrl: 'https://fearlessbull.com',
          profile: 'smart'
        },
        {
          id: 'ts_2',
          name: 'BroadbandAdmin Prod',
          environment: 'production',
          targetUrl: 'https://satprocess.com/broadbandAdmin/index.php',
          profile: 'smart'
        }
      ]);
      assert.equal(getEl('saved-scans-tab-badge').textContent, '2');
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('formatCveDbComparisonVerdictHtml renders neutral awaiting-check, all-covered, and missing-CVEs detected states with NEW IN DB badge, scaffold action & XSS escaping', () => {
    // 1. Neutral awaiting-check state (null)
    const neutralHtml = formatCveDbComparisonVerdictHtml(null, {
      enabled: true,
      interval: 'daily',
      nextRunAt: '2026-11-27T00:00:00.000Z'
    });
    assert.match(neutralHtml, /cve-db-verdict-banner neutral/);
    assert.match(neutralHtml, /Not Compared Yet/);
    assert.match(neutralHtml, /Automated Cron: <strong>daily<\/strong>/);

    // 2. All-covered state
    const allCoveredHtml = formatCveDbComparisonVerdictHtml({
      provider: 'osv',
      hasMissingCves: false,
      missingCount: 0,
      totalCompared: 99,
      coveredCount: 99,
      coveragePercent: 100,
      trigger: 'manual'
    });
    assert.match(allCoveredHtml, /cve-db-verdict-banner all-covered/);
    assert.match(allCoveredHtml, /UP TO DATE — 0 Missing CVEs vs OSV/);
    assert.match(allCoveredHtml, /100%<\/strong> coverage/);

    // 3. Missing-CVEs detected state with NEW IN DB badge, scaffold button & XSS escaping
    const missingHtml = formatCveDbComparisonVerdictHtml({
      provider: 'osv',
      hasMissingCves: true,
      missingCount: 1,
      newInExternalDbCount: 1,
      totalOurCatalogCves: 99,
      totalCompared: 100,
      coveredCount: 99,
      partialCount: 0,
      trigger: 'cron',
      missingCves: [
        {
          cveId: 'CVE-2099-12345',
          title: 'Test <script>alert(1)</script>',
          ecosystem: 'laravel',
          severity: 'CRITICAL',
          cvssScore: 9.8,
          missingFromCatalog: true
        }
      ]
    });
    assert.match(missingHtml, /cve-db-verdict-banner has-missing/);
    assert.match(missingHtml, /MISSING CVEs DETECTED: 1 Missing in OSV/);
    assert.match(missingHtml, /NEW IN DB/);
    assert.match(missingHtml, /data-cve-scaffold="CVE-2099-12345"/);
    assert.match(missingHtml, /Test &lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    assert.equal(missingHtml.includes('<script>alert(1)</script>'), false);
  });

  test('FINDING-8: cve-coverage.js binds explicit label/id/aria-label to custom JSON textarea and enforces 2 MiB file upload limit', async () => {
    assert.equal(MAX_CUSTOM_JSON_FILE_BYTES, 2 * 1024 * 1024);

    const makeMockNode = (tag = 'div', classNames = []) => {
      const listeners = new Map();
      const children = [];
      const classSet = new Set(classNames);
      const classList = {
        add: (...cls) => cls.forEach(c => classSet.add(c)),
        remove: (...cls) => cls.forEach(c => classSet.delete(c)),
        toggle: (c, force) => {
          if (force === undefined) {
            if (classSet.has(c)) classSet.delete(c);
            else classSet.add(c);
          } else if (force) {
            classSet.add(c);
          } else {
            classSet.delete(c);
          }
        },
        contains: c => classSet.has(c)
      };
      return {
        tagName: tag.toUpperCase(),
        type: '',
        set className(val) {
          classSet.clear();
          String(val || '').split(/\s+/).filter(Boolean).forEach(c => classSet.add(c));
        },
        get className() {
          return Array.from(classSet).join(' ');
        },
        classList,
        textContent: '',
        value: '',
        files: [],
        children,
        set innerHTML(val) {
          this._innerHTML = String(val);
          children.length = 0;
        },
        get innerHTML() {
          return this._innerHTML || '';
        },
        appendChild(child) {
          children.push(child);
          return child;
        },
        addEventListener(evt, fn) {
          if (!listeners.has(evt)) listeners.set(evt, []);
          listeners.get(evt).push(fn);
        },
        async dispatchEvent(evt) {
          const handlers = listeners.get(evt) || [];
          for (const fn of handlers) {
            await fn({ target: this });
          }
        },
        getAttribute() {
          return '';
        },
        querySelectorAll: () => []
      };
    };

    const roles = {
      'cve-feedback': makeMockNode('div', ['feedback-banner', 'hidden']),
      'cve-feed-status': makeMockNode('span'),
      'cve-tech-input': makeMockNode('input'),
      'cve-db-provider': makeMockNode('select'),
      'cve-packages-input': makeMockNode('input'),
      'cve-db-url-wrap': makeMockNode('label', ['hidden']),
      'cve-db-url-input': makeMockNode('input'),
      'cve-feed-toggle': makeMockNode('input'),
      'cve-kpi-grid': makeMockNode('div'),
      'cve-eco-grid': makeMockNode('div'),
      'cve-tbody': makeMockNode('tbody'),
      'cve-search-input': makeMockNode('input'),
      'cve-custom-json': makeMockNode('textarea'),
      'cve-file-input': makeMockNode('input'),
      'cve-cron-provider': makeMockNode('select'),
      'cve-cron-interval': makeMockNode('select'),
      'cve-cron-status-pill': makeMockNode('span'),
      'cve-verdict-pill': makeMockNode('span'),
      'cve-db-verdict-container': makeMockNode('div'),
      'cve-status-pills': makeMockNode('div')
    };

    const container = {
      innerHTML: '',
      querySelector(selector) {
        const roleMatch = selector.match(/^\[data-role="([^"]+)"\]$/);
        if (roleMatch) return roles[roleMatch[1]] || null;
        return null;
      },
      querySelectorAll: () => []
    };

    const prevDocument = globalThis.document;
    globalThis.document = {
      createElement: tag => makeMockNode(tag)
    };

    try {
      await renderCveCoveragePanel(container, {
        initialData: {
          summary: { totalAdvisories: 0, coveredCount: 0, partialCount: 0, missingCount: 0, kevMissing: 0, coveragePercent: 100 },
          source: { feedStatus: 'offline', customAdvisoriesCount: 0 },
          byEcosystem: {},
          missing: [],
          partial: [],
          covered: []
        }
      });

      // Verify explicit <label for="cve-custom-json-input">, id, aria-label, and zero inline styles/handlers
      assert.match(container.innerHTML, /<label\s+for="cve-custom-json-input"[^>]*>Custom CVE Advisories JSON:<\/label>/);
      assert.match(container.innerHTML, /<textarea[^>]*id="cve-custom-json-input"[^>]*data-role="cve-custom-json"/);
      assert.match(container.innerHTML, /<textarea[^>]*aria-label="Custom CVE advisories JSON"/);
      assert.equal(/\sstyle\s*=/i.test(container.innerHTML), false, 'Panel HTML must not contain inline style=');
      assert.equal(/\son[a-z]+\s*=/i.test(container.innerHTML), false, 'Panel HTML must not contain inline on* handlers');

      // Verify >2 MiB file is rejected BEFORE file.text() is called, resetting input & showing feedback
      let textCalled = false;
      roles['cve-custom-json'].value = '[]';
      roles['cve-file-input'].value = 'C:\\fakepath\\huge.json';
      roles['cve-file-input'].files = [
        {
          size: MAX_CUSTOM_JSON_FILE_BYTES + 1,
          async text() {
            textCalled = true;
            return 'should not read';
          }
        }
      ];

      await roles['cve-file-input'].dispatchEvent('change');
      assert.equal(textCalled, false, 'file.text() must NOT be called when file.size > 2 MiB');
      assert.equal(roles['cve-file-input'].value, '');
      assert.equal(roles['cve-custom-json'].value, '[]');
      assert.equal(roles['cve-feedback'].classList.contains('hidden'), false);
      assert.equal(roles['cve-feedback'].classList.contains('error'), true);
      assert.equal(roles['cve-feedback'].children[0]?.textContent, 'Selected JSON file exceeds the 2 MB limit.');

      // Verify <= 2 MiB file reads normally
      roles['cve-file-input'].files = [
        {
          size: 32,
          async text() {
            return '[{"cveId":"CVE-2025-29927"}]';
          }
        }
      ];
      await roles['cve-file-input'].dispatchEvent('change');
      assert.equal(roles['cve-custom-json'].value, '[{"cveId":"CVE-2025-29927"}]');
    } finally {
      globalThis.document = prevDocument;
    }
  });

  test('Tab 10 DevSecOps & Enterprise: WAI-ARIA attributes, P0 scan controls & app.js wiring', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    const appJs = fs.readFileSync(path.join(UI_DIR, 'app.js'), 'utf8');

    assert.match(html, /<link\s+rel="stylesheet"\s+href="\/enterprise-suite\.css">/);
    assert.match(html, /class="version-tag">v2\.8<\/span>/);

    // Tab 10 button WAI-ARIA attributes
    assert.match(html, /id="tab-btn-enterprise-suite"/);
    assert.match(html, /data-tab="enterprise-suite"/);
    assert.match(html, /aria-controls="tab-enterprise-suite"/);
    assert.match(html, /id="tab-btn-enterprise-suite"[^>]*tabindex="-1"|tabindex="-1"[^>]*id="tab-btn-enterprise-suite"/);
    assert.match(html, /DevSecOps &amp; Enterprise/);
    assert.equal(/Enterprise &amp; P0–P3 Suite/.test(html), false);

    // Tab 10 panel WAI-ARIA attributes
    assert.match(html, /id="tab-enterprise-suite"[^>]*role="tabpanel"|role="tabpanel"[^>]*id="tab-enterprise-suite"/);
    assert.match(html, /aria-labelledby="tab-btn-enterprise-suite"/);
    assert.match(html, /<div id="enterprise-suite-root"><\/div>/);

    // Tab 1 P0 Advanced Options controls
    assert.match(html, /id="opt-spa-crawl"/);
    assert.match(html, /id="opt-oast-mode"/);
    for (const mode of ['off', 'local-http', 'local-dns-http', 'interactsh', 'remote-relay']) {
      assert.match(html, new RegExp(`<option\\s+value="${mode}"`), `Missing OAST mode option ${mode}`);
    }
    assert.match(html, /id="opt-oast-relay"/);

    // app.js wiring
    assert.match(appJs, /import\s*\{\s*renderEnterpriseSuitePanel\s*\}\s*from\s*'\.\/components\/enterprise-suite\.js'/);
    assert.match(appJs, /tabId === 'enterprise-suite'/);
    assert.match(appJs, /renderEnterpriseSuitePanel\(/);
    assert.match(appJs, /onConfigureNewScan/);
    assert.match(appJs, /opt-spa-crawl/);
    assert.match(appJs, /opt-oast-mode/);
    assert.match(appJs, /opt-oast-relay/);
    assert.match(appJs, /\boastMode\b/);
    assert.match(appJs, /\boastRelay\b/);
  });

  test('ui/enterprise-suite.css matches Security Scanner dark theme (mobile-first, zero !important, zero max-width media queries)', () => {
    const css = fs.readFileSync(path.join(UI_DIR, 'enterprise-suite.css'), 'utf8');

    assert.match(css, /#tab-enterprise-suite\s*\{/);
    assert.match(css, /color-scheme:\s*dark\s*;/);

    for (const token of [
      '--es-bg:\\s*var\\(--bg-card',
      '--es-surface:\\s*var\\(--bg-nav',
      '--es-surface-2:\\s*var\\(--bg-subtle',
      '--es-text:\\s*var\\(--text-main',
      '--es-text-muted:\\s*var\\(--text-muted',
      '--es-border:\\s*var\\(--border-default',
      '--es-accent:\\s*var\\(--blue',
      '--es-danger:\\s*var\\(--red',
      '--es-success:\\s*var\\(--green',
      '--es-warning:\\s*var\\(--yellow'
    ]) {
      assert.match(css, new RegExp(token, 'i'), `Missing dark-theme CSS token ${token}`);
    }

    assert.match(css, /\.es-quickstart\s*\{/);
    assert.match(css, /\.es-howto\s*\{/);
    assert.match(css, /\.es-rotation-bar\s*\{/);
    assert.match(css, /@media\s*\(\s*min-width:\s*640px\s*\)/);
    assert.match(css, /@media\s*\(\s*min-width:\s*1024px\s*\)/);
    assert.match(css, /@media\s*\(\s*prefers-reduced-motion:\s*reduce\s*\)/);
    assert.match(css, /:focus-visible/);
    assert.match(css, /2px solid var\(--es-accent\)/);
    assert.match(css, /\.es-table-wrap\s*\{[^}]*overflow-x:\s*auto/s);
    assert.match(css, /min-height:\s*2\.75rem/);
    assert.match(css, /clamp\(/);

    assert.equal(/@media[^{]*max-width/i.test(css), false, 'Must have ZERO max-width media queries');
    assert.equal(/!important/i.test(css), false, 'Must have ZERO !important declarations');
  });

  test('Tab 10 includes Quick Guide, How-to-Use guides (including Key Rotation & Findings Triage), and Docker env vars match', () => {
    const js = fs.readFileSync(path.join(UI_COMPONENTS_DIR, 'enterprise-suite.js'), 'utf8');
    const composeYml = fs.readFileSync(path.join(UI_DIR, '..', 'docker-compose.yml'), 'utf8');
    const howToMatches = js.match(/class="es-howto"/g) || [];
    assert.ok(howToMatches.length >= 10, `Expected >= 10 How-to-Use tool guides, found ${howToMatches.length}`);
    assert.match(js, /class="es-quickstart"/);
    assert.match(js, /SECSCAN_VAULT_KEY/);
    assert.match(js, /SECSCAN_VAULT_PREVIOUS_KEYS/);
    assert.match(js, /SECSCAN_AUTH_ENABLED/);
    assert.match(composeYml, /SECSCAN_VAULT_KEY=/);
    assert.match(composeYml, /SECSCAN_VAULT_PREVIOUS_KEYS=/);
    assert.match(composeYml, /SECSCAN_AUTH_ENABLED=/);
    assert.match(composeYml, /\.\/templates:\/app\/templates/);
    assert.match(composeYml, /\.\/cve-labs:\/app\/cve-labs/);
  });

  test('ui/components/enterprise-suite.js removes competitor matrix, enforces CSP/XSS/secret hygiene, and wires Key Rotation, Triage & Load Latest Scan', async () => {
    const js = fs.readFileSync(path.join(UI_COMPONENTS_DIR, 'enterprise-suite.js'), 'utf8');

    // Competitor comparison table & marketing comparisons must be completely absent
    assert.equal(/\bPROFESSIONAL_TOOLS_MATRIX\b/.test(js), false, 'PROFESSIONAL_TOOLS_MATRIX must be removed');
    assert.equal(/\bCAPABILITY_DIMENSIONS\b/.test(js), false, 'CAPABILITY_DIMENSIONS must be removed');
    assert.equal(/\bmergeBenchmarkTools\b/.test(js), false, 'mergeBenchmarkTools must be removed');
    assert.equal(/\brenderComparisonMatrix\b/.test(js), false, 'renderComparisonMatrix must be removed');
    assert.equal(/SecScan v2\.8 vs\. 10 Professional Security Tools/i.test(js), false, 'Competitor table heading must be removed');
    assert.equal(/Invicti \/ Acunetix|Burp Suite Pro|Qualys WAS|Rapid7 InsightAppSec|Checkmarx DAST|Veracode DAST|StackHawk|OWASP ZAP/i.test(js), false, 'Competitor tool names must be removed from product UI');

    assert.equal(/\sstyle\s*=/i.test(js), false, 'Must have zero inline style= attributes');
    assert.equal(/\.style\b/.test(js), false, 'Must have zero element.style.* mutations');
    assert.equal(/\s+on(?:click|change|input|submit|load|error|keydown|keyup|mouseover)\s*=/i.test(js), false, 'Must have zero inline on* handlers');
    assert.equal(/\balert\s*\(/.test(js), false, 'Must not contain alert()');
    assert.equal(/\bconfirm\s*\(/.test(js), false, 'Must not contain confirm()');
    assert.equal(/\bprompt\s*\(/.test(js), false, 'Must not contain prompt()');
    assert.equal(/\beval\s*\(/.test(js), false, 'Must not contain eval()');
    assert.equal(/\bnew\s+Function\s*\(/.test(js), false, 'Must not contain new Function()');
    assert.equal(/localStorage|sessionStorage/i.test(js), false, 'Must NEVER store tokens/secrets in localStorage or sessionStorage');

    assert.equal(MAX_SBOM_CLIENT_BYTES, 2 * 1024 * 1024);
    assert.equal(escapeEnterpriseHtml(null), '');
    assert.equal(
      escapeEnterpriseHtml('<img src=x onerror="alert(\'xss\' & 1)">'),
      '&lt;img src=x onerror=&quot;alert(&#39;xss&#39; &amp; 1)&quot;&gt;'
    );

    assert.equal(isSafeExternalOrApiUrl('/api/reports/executive?format=html'), true);
    assert.equal(isSafeExternalOrApiUrl('https://example.com/report'), true);
    assert.equal(isSafeExternalOrApiUrl('javascript:alert(1)'), false);
    assert.equal(isSafeExternalOrApiUrl('data:text/html,<script>alert(1)</script>'), false);
    assert.equal(isSafeExternalOrApiUrl('file:///etc/passwd'), false);
    assert.equal(isSafeExternalOrApiUrl('//evil.example.com'), false);

    // Graceful null rootEl handling
    await renderEnterpriseSuitePanel(null);

    const prevFetch = globalThis.fetch;
    const dispatchedRequests = [];
    const makeMockEl = () => {
      const listeners = new Map();
      const attrs = new Map();
      return {
        innerHTML: '',
        textContent: '',
        value: '',
        checked: false,
        disabled: false,
        files: [],
        className: '',
        classList: {
          add() {},
          remove() {},
          toggle() {}
        },
        setAttribute(k, v) { attrs.set(k, v); },
        removeAttribute(k) { attrs.delete(k); },
        getAttribute(k) { return attrs.get(k) || ''; },
        addEventListener(evt, fn) {
          if (!listeners.has(evt)) listeners.set(evt, []);
          listeners.get(evt).push(fn);
        },
        async dispatchEvent(evt, extra = {}) {
          const handlers = listeners.get(evt) || [];
          for (const fn of handlers) {
            await fn({ target: this, currentTarget: this, preventDefault() {}, ...extra });
          }
        },
        querySelector() { return null; },
        querySelectorAll() { return []; }
      };
    };

    const roleMap = {
      'labs-list-tbody': makeMockEl(),
      'labs-loaded-pill': makeMockEl(),
      'kpi-labs-count': makeMockEl(),
      'header-auth-pill': makeMockEl(),
      'auth-status-box': makeMockEl(),
      'sbom-error': makeMockEl(),
      'ci-error': makeMockEl(),
      'issue-error': makeMockEl(),
      'issue-results': makeMockEl(),
      'vault-rotation-status': makeMockEl(),
      'vault-feedback': makeMockEl(),
      'vault-tbody': makeMockEl(),
      'triage-feedback': makeMockEl(),
      'triage-tbody': makeMockEl(),
      'exec-results': makeMockEl()
    };
    const idMap = {
      'es-sbom-file': makeMockEl(),
      'es-sbom-json': makeMockEl(),
      'es-ci-baseline': makeMockEl(),
      'es-ci-current': makeMockEl(),
      'es-issue-provider': Object.assign(makeMockEl(), { value: 'github' }),
      'es-issue-project': Object.assign(makeMockEl(), { value: 'acme/web' }),
      'es-issue-endpoint': makeMockEl(),
      'es-issue-email': makeMockEl(),
      'es-issue-token': Object.assign(makeMockEl(), { value: 'ghp_secret_token_value' }),
      'es-issue-min-sev': Object.assign(makeMockEl(), { value: 'MEDIUM' }),
      'es-issue-dry-run': Object.assign(makeMockEl(), { checked: true }),
      'es-issue-findings': Object.assign(makeMockEl(), { value: '[]' }),
      'es-triage-fingerprint': makeMockEl(),
      'es-triage-check': Object.assign(makeMockEl(), { value: 'cors' }),
      'es-triage-target': Object.assign(makeMockEl(), { value: 'https://app.example.com/api' }),
      'es-triage-status': Object.assign(makeMockEl(), { value: 'accepted_risk' }),
      'es-triage-reason': Object.assign(makeMockEl(), { value: 'Mitigated behind WAF' }),
      'es-triage-expires': Object.assign(makeMockEl(), { value: '2027-01-15T12:30' })
    };
    const formMap = {
      'issue-sync': makeMockEl(),
      'findings-triage': makeMockEl()
    };
    const actionMap = {
      'configure-p0-scan': makeMockEl(),
      'ci-load-latest-scan': makeMockEl(),
      'issues-load-latest-scan': makeMockEl(),
      'vault-reencrypt': makeMockEl(),
      'refresh-p3': makeMockEl()
    };

    const mockRoot = {
      innerHTML: '',
      querySelector(sel) {
        const roleMatch = sel.match(/^\[data-es-role="([^"]+)"\]$/);
        if (roleMatch && roleMap[roleMatch[1]]) return roleMap[roleMatch[1]];
        const idMatch = sel.match(/^#([A-Za-z0-9_-]+)$/);
        if (idMatch && idMap[idMatch[1]]) return idMap[idMatch[1]];
        const formMatch = sel.match(/^\[data-es-form="([^"]+)"\]$/);
        if (formMatch && formMap[formMatch[1]]) return formMap[formMatch[1]];
        const actMatch = sel.match(/^\[data-es-action="([^"]+)"\]$/);
        if (actMatch && actionMap[actMatch[1]]) return actionMap[actMatch[1]];
        return makeMockEl();
      },
      querySelectorAll() {
        return [];
      }
    };

    let vaultRotated = false;
    let triageRecords = [
      {
        tenantId: 'default',
        fingerprint: 'trg_existing123456',
        checkId: 'xss',
        target: 'https://app.example.com/<script>alert(1)</script>',
        status: 'false_positive',
        reason: 'Encoded in JSON response <img src=x>',
        expiresAt: null,
        activeSuppression: true,
        expired: false
      }
    ];

    globalThis.fetch = async (url, init = {}) => {
      const urlStr = String(url);
      dispatchedRequests.push({ url: urlStr, method: init.method || 'GET', body: init.body || null });

      if (urlStr.includes('/api/cves/labs')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              labs: [
                {
                  cveId: 'CVE-2026-124827',
                  ecosystem: 'django',
                  checkId: 'cve-django-2026',
                  cvssScore: 8.8,
                  cwe: 'CWE-73',
                  title: 'Django <script>alert(1)</script> Lab',
                  loopbackBound: true,
                  capDropAll: true,
                  nonRootUser: true
                }
              ]
            };
          }
        };
      }
      if (urlStr === '/api/history') {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              history: [
                { id: 'scan-latest.json', targets: ['https://app.example.com'], timestamp: '2026-12-03T12:00:00Z' },
                { id: 'scan-prev.json', targets: ['https://app.example.com'], timestamp: '2026-12-02T12:00:00Z' }
              ]
            };
          }
        };
      }
      if (urlStr.includes('/api/history/scan-latest.json')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              record: {
                results: [
                  { checkId: 'cors', status: 'VULNERABLE', severity: 'HIGH', target: 'https://app.example.com/api' },
                  { checkId: 'security-headers', status: 'SAFE', severity: 'INFO', target: 'https://app.example.com/' }
                ]
              }
            };
          }
        };
      }
      if (urlStr.includes('/api/history/scan-prev.json')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              record: {
                results: [
                  { checkId: 'exposed-env', status: 'VULNERABLE', severity: 'CRITICAL', target: 'https://app.example.com/.env' }
                ]
              }
            };
          }
        };
      }
      if (urlStr.includes('/api/issues/sync')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              provider: 'github',
              dryRun: true,
              created: [],
              updated: [],
              closed: [],
              unchanged: [],
              summary: { createdCount: 0, updatedCount: 0, closedCount: 0, unchangedCount: 0, errorCount: 0 }
            };
          }
        };
      }
      if (urlStr.includes('/api/vault/status')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              activeKeyId: 'abcd1234ef567890',
              previousKeysCount: 1,
              vault: {
                currentKeyCount: vaultRotated ? 2 : 1,
                staleKeyCount: vaultRotated ? 0 : 1,
                totalSecrets: 2,
                canRetirePreviousKeys: vaultRotated
              },
              systemVariables: {
                currentKeyCount: vaultRotated ? 3 : 2,
                staleKeyCount: vaultRotated ? 0 : 1,
                totalVariables: 3
              },
              canRetirePreviousKeys: vaultRotated
            };
          }
        };
      }
      if (urlStr.includes('/api/vault/reencrypt')) {
        vaultRotated = true;
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              activeKeyId: 'abcd1234ef567890',
              vault: { rotatedCount: 1, alreadyCurrentCount: 1, failedCount: 0 },
              systemVariables: { rotatedCount: 1, alreadyCurrentCount: 2, failedCount: 0 },
              failedCount: 0,
              canRetirePreviousKeys: true
            };
          }
        };
      }
      if (urlStr.includes('/api/vault/secrets')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              tenantId: 'default',
              secrets: [
                {
                  name: 'legacy_token',
                  maskedPreview: 'gh****99',
                  keyId: vaultRotated ? 'abcd1234ef567890' : '0000oldkey111111',
                  needsRotation: !vaultRotated,
                  updatedAt: '2026-12-03T10:00:00Z'
                }
              ]
            };
          }
        };
      }
      if (urlStr.includes('/api/findings/triage') && init.method === 'DELETE') {
        const fpParam = new URL(urlStr, 'http://127.0.0.1').searchParams.get('fingerprint');
        triageRecords = triageRecords.filter(r => r.fingerprint !== fpParam);
        return {
          ok: true,
          status: 200,
          async json() {
            return { deleted: true, fingerprint: fpParam };
          }
        };
      }
      if (urlStr.includes('/api/findings/triage') && init.method === 'POST') {
        const parsedBody = JSON.parse(init.body || '{}');
        const created = {
          tenantId: parsedBody.tenantId || 'default',
          fingerprint: 'trg_newcreated999999',
          checkId: parsedBody.checkId || null,
          target: parsedBody.target || null,
          status: parsedBody.status,
          reason: parsedBody.reason,
          expiresAt: parsedBody.expiresAt || null,
          activeSuppression: parsedBody.status === 'accepted_risk' || parsedBody.status === 'false_positive',
          expired: false
        };
        triageRecords = [created, ...triageRecords];
        return {
          ok: true,
          status: 201,
          async json() {
            return { record: created };
          }
        };
      }
      if (urlStr.includes('/api/findings/triage')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return { tenantId: 'default', records: triageRecords };
          }
        };
      }
      if (urlStr.includes('/api/reports/executive')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              latestGrade: 'B',
              latestRiskScore: 18,
              riskTrend: 'IMPROVING',
              totalScans: 4,
              uniqueTargets: 1,
              slaCompliancePct: 100,
              slaBreaches: [],
              overallMttrHours: 4.5,
              resolvedCount: 2,
              openFindingsCount: 1,
              acceptedRiskCount: 1,
              falsePositiveSuppressedCount: 2,
              complianceReadiness: { overallReadinessPct: 92, frameworks: [] }
            };
          }
        };
      }
      if (urlStr.includes('/api/runners')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return { runners: [], jobs: [] };
          }
        };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return { authenticated: false, mode: 'local-single-user' };
        }
      };
    };

    // Wire triage-tbody querySelectorAll to parse rendered [data-es-triage-delete] buttons
    roleMap['triage-tbody'].querySelectorAll = sel => {
      if (sel !== '[data-es-triage-delete]') return [];
      const btns = [];
      const re = /data-es-triage-delete="([^"]+)"/g;
      let m;
      while ((m = re.exec(roleMap['triage-tbody'].innerHTML)) !== null) {
        const b = makeMockEl();
        b.setAttribute('data-es-triage-delete', m[1]);
        btns.push(b);
      }
      roleMap['triage-tbody']._deleteButtons = btns;
      return btns;
    };

    let configureCalled = false;
    try {
      await renderEnterpriseSuitePanel(mockRoot, {
        onConfigureNewScan: () => { configureCalled = true; }
      });
      assert.equal(/\sstyle\s*=/i.test(mockRoot.innerHTML), false);
      assert.equal(/\s+on[a-z]+\s*=/i.test(mockRoot.innerHTML), false);
      assert.match(mockRoot.innerHTML, /132 CVEs/);
      assert.match(mockRoot.innerHTML, /36 Django \/ 33 2026/);
      assert.match(mockRoot.innerHTML, /11 Tri-State Labs/);
      assert.match(mockRoot.innerHTML, /86 Checks/);
      assert.match(mockRoot.innerHTML, /🧪 CVE Verification Labs/);
      assert.match(mockRoot.innerHTML, /SECSCAN_VAULT_PREVIOUS_KEYS/);
      assert.match(mockRoot.innerHTML, /data-es-action="vault-reencrypt"/);
      assert.match(mockRoot.innerHTML, /data-es-form="findings-triage"/);
      assert.match(mockRoot.innerHTML, /data-es-action="ci-load-latest-scan"/);
      assert.match(mockRoot.innerHTML, /data-es-action="issues-load-latest-scan"/);
      assert.match(mockRoot.innerHTML, /id="es-issue-dry-run" checked/);
      assert.match(mockRoot.innerHTML, /type="password"[^>]*autocomplete="off"/);
      assert.match(mockRoot.innerHTML, /href="\/api\/reports\/executive\?format=html"[^>]*target="_blank"[^>]*rel="noopener noreferrer"/);

      assert.match(roleMap['labs-list-tbody'].innerHTML, /CVE-2026-124827/);
      assert.equal(roleMap['labs-list-tbody'].innerHTML.includes('<script>alert(1)</script>'), false);
      assert.match(roleMap['labs-list-tbody'].innerHTML, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

      // P0 1-click navigation callback
      await actionMap['configure-p0-scan'].dispatchEvent('click');
      assert.equal(configureCalled, true);

      // P1 SBOM 2 MiB size guard rejects oversized file before reading .text()
      let sbomTextCalled = false;
      idMap['es-sbom-file'].value = 'C:\\fakepath\\huge-sbom.json';
      idMap['es-sbom-file'].files = [{
        size: MAX_SBOM_CLIENT_BYTES + 1,
        async text() {
          sbomTextCalled = true;
          return '{}';
        }
      }];
      await idMap['es-sbom-file'].dispatchEvent('change');
      assert.equal(sbomTextCalled, false);
      assert.equal(idMap['es-sbom-file'].value, '');
      assert.match(roleMap['sbom-error'].textContent, /2 MiB/);

      // P1 CI Gate: Load From Latest Scan populates Current & Baseline from /api/history
      await actionMap['ci-load-latest-scan'].dispatchEvent('click');
      const loadedCiCurrent = JSON.parse(idMap['es-ci-current'].value);
      const loadedCiBaseline = JSON.parse(idMap['es-ci-baseline'].value);
      assert.equal(loadedCiCurrent.length, 2);
      assert.equal(loadedCiCurrent[0].checkId, 'cors');
      assert.equal(loadedCiBaseline.length, 1);
      assert.equal(loadedCiBaseline[0].checkId, 'exposed-env');

      // P2 Issue Sync: Load From Latest Scan filters to actionable findings only
      await actionMap['issues-load-latest-scan'].dispatchEvent('click');
      const loadedIssueFindings = JSON.parse(idMap['es-issue-findings'].value);
      assert.equal(loadedIssueFindings.length, 1);
      assert.equal(loadedIssueFindings[0].checkId, 'cors');

      // P2 Issue Sync submits dryRun: true by default and immediately clears password field
      await formMap['issue-sync'].dispatchEvent('submit');
      assert.equal(idMap['es-issue-token'].value, '', 'Tracker token input must be cleared immediately on submit');
      const syncCall = dispatchedRequests.find(r => r.url === '/api/issues/sync');
      assert.ok(syncCall, 'Expected POST /api/issues/sync call');
      assert.equal(JSON.parse(syncCall.body).dryRun, true);

      // Enterprise Ops: Refresh loads Vault Key Rotation Status, Triage rules, and Exec Report pills
      await actionMap['refresh-p3'].dispatchEvent('click');
      assert.match(roleMap['vault-rotation-status'].innerHTML, /abcd1234ef567890/);
      assert.match(roleMap['vault-rotation-status'].innerHTML, /Stale Keys Need Re-Encryption/);
      assert.match(roleMap['vault-tbody'].innerHTML, /Needs Rotation/);
      assert.match(roleMap['triage-tbody'].innerHTML, /trg_existing123456/);
      assert.equal(roleMap['triage-tbody'].innerHTML.includes('<script>alert(1)</script>'), false);
      assert.match(roleMap['triage-tbody'].innerHTML, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
      assert.match(roleMap['exec-results'].innerHTML, /Accepted Risk: 1/);
      assert.match(roleMap['exec-results'].innerHTML, /False Positive Suppressed: 2/);

      // Clicking Re-Encrypt All calls POST /api/vault/reencrypt and transitions to Ready to Retire
      await actionMap['vault-reencrypt'].dispatchEvent('click');
      const reencryptCall = dispatchedRequests.find(r => r.url === '/api/vault/reencrypt');
      assert.ok(reencryptCall, 'Expected POST /api/vault/reencrypt call');
      assert.match(roleMap['vault-rotation-status'].innerHTML, /Ready to Retire Previous Keys/);
      assert.match(roleMap['vault-tbody'].innerHTML, /Current/);

      // Triage validation rejects accepted_risk without >= 3 char reason before sending POST
      const prevReason = idMap['es-triage-reason'].value;
      idMap['es-triage-reason'].value = 'no';
      await formMap['findings-triage'].dispatchEvent('submit');
      assert.equal(dispatchedRequests.some(r => r.url === '/api/findings/triage' && r.method === 'POST'), false);
      assert.match(roleMap['triage-feedback'].textContent, /min 3 characters/i);
      idMap['es-triage-reason'].value = prevReason;

      // Submitting Findings Triage form posts ISO-8601 expiry and updates table
      await formMap['findings-triage'].dispatchEvent('submit');
      const triagePost = dispatchedRequests.find(r => r.url === '/api/findings/triage' && r.method === 'POST');
      assert.ok(triagePost, 'Expected POST /api/findings/triage call');
      const triagePayload = JSON.parse(triagePost.body);
      assert.equal(triagePayload.status, 'accepted_risk');
      assert.equal(triagePayload.reason, 'Mitigated behind WAF');
      assert.match(triagePayload.expiresAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
      assert.match(roleMap['triage-tbody'].innerHTML, /trg_newcreated999999/);

      // Clicking Delete on a triage row calls DELETE /api/findings/triage and removes row
      const delBtns = roleMap['triage-tbody']._deleteButtons || [];
      assert.ok(delBtns.length >= 1, 'Expected rendered triage delete button');
      await delBtns[0].dispatchEvent('click');
      const triageDelete = dispatchedRequests.find(r => r.url.startsWith('/api/findings/triage?') && r.method === 'DELETE');
      assert.ok(triageDelete, 'Expected DELETE /api/findings/triage call');
    } finally {
      globalThis.fetch = prevFetch;
    }
  });

  test('FINDING-4: .es-subnav implements WAI-ARIA roving tabindex and ArrowRight/ArrowLeft/Home/End navigation', async () => {
    const prevFetch = globalThis.fetch;
    const prevDocument = globalThis.document;

    const mockDocument = { activeElement: null };

    const makeSubtabEl = (initialClasses = [], initialAttrs = {}) => {
      const classes = new Set(initialClasses);
      const attrs = new Map(Object.entries(initialAttrs));
      const listeners = new Map();
      return {
        classList: {
          add(c) { classes.add(c); },
          remove(c) { classes.delete(c); },
          contains(c) { return classes.has(c); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) { classes.delete(c); return false; }
              classes.add(c); return true;
            }
            if (force) classes.add(c);
            else classes.delete(c);
            return !!force;
          }
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        removeAttribute(k) { attrs.delete(k); },
        getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
        focus() { mockDocument.activeElement = this; },
        addEventListener(evt, fn) {
          if (!listeners.has(evt)) listeners.set(evt, []);
          listeners.get(evt).push(fn);
        },
        async dispatchEvent(evt, eventObj = {}) {
          const handlers = listeners.get(evt) || [];
          for (const fn of handlers) {
            await fn(eventObj);
          }
        },
        querySelector() { return null; },
        querySelectorAll() { return []; }
      };
    };

    let subNavEl = makeSubtabEl(['es-subnav']);
    let subTabButtons = [];
    const subPanels = new Map();
    const fallbackEl = makeSubtabEl();
    let renderedHtml = '';

    const mockRoot = {
      get innerHTML() {
        return renderedHtml;
      },
      set innerHTML(html) {
        renderedHtml = String(html);
        subNavEl = makeSubtabEl(['es-subnav']);
        subTabButtons = [];
        subPanels.clear();

        const btnRegex = /<button\b([^>]*)>/gi;
        let btnMatch;
        while ((btnMatch = btnRegex.exec(renderedHtml)) !== null) {
          const attrText = btnMatch[1];
          if (!/es-subnav-btn/.test(attrText)) continue;
          const attrs = {};
          const attrRegex = /([a-zA-Z0-9_-]+)="([^"]*)"/g;
          let aMatch;
          while ((aMatch = attrRegex.exec(attrText)) !== null) {
            attrs[aMatch[1]] = aMatch[2];
          }
          const classes = (attrs.class || '').split(/\s+/).filter(Boolean);
          subTabButtons.push(makeSubtabEl(classes, attrs));
        }

        const panelRegex = /<section\b([^>]*)>/gi;
        let pMatch;
        while ((pMatch = panelRegex.exec(renderedHtml)) !== null) {
          const attrText = pMatch[1];
          const idMatch = attrText.match(/id="(es-subpanel-[^"]+)"/);
          if (!idMatch) continue;
          const classMatch = attrText.match(/class="([^"]*)"/);
          const classes = (classMatch ? classMatch[1] : '').split(/\s+/).filter(Boolean);
          subPanels.set(idMatch[1], makeSubtabEl(classes, { id: idMatch[1] }));
        }
      },
      querySelector(sel) {
        if (sel === '.es-subnav') return subNavEl;
        const idMatch = sel.match(/^#(es-subpanel-[A-Za-z0-9_-]+)$/);
        if (idMatch && subPanels.has(idMatch[1])) return subPanels.get(idMatch[1]);
        return fallbackEl;
      },
      querySelectorAll(sel) {
        if (sel === '[data-es-subtab]') return subTabButtons;
        return [];
      }
    };

    globalThis.document = mockDocument;
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      async json() {
        return {};
      }
    });

    try {
      await renderEnterpriseSuitePanel(mockRoot);

      assert.equal(subTabButtons.length, 5, 'Expected 5 .es-subnav-btn tabs');
      assert.equal(subPanels.size, 5, 'Expected 5 #es-subpanel-* panels');

      const expectedIds = [
        'labs',
        'p0-discovery',
        'p1-sbom-ci',
        'p2-templates-sync',
        'p3-enterprise'
      ];

      const assertActiveIndex = activeIdx => {
        subTabButtons.forEach((btn, idx) => {
          const id = expectedIds[idx];
          const isExpected = idx === activeIdx;
          assert.equal(btn.getAttribute('data-es-subtab'), id);
          assert.equal(btn.getAttribute('tabindex'), isExpected ? '0' : '-1', `Tab ${id} tabindex mismatch`);
          assert.equal(btn.getAttribute('aria-selected'), isExpected ? 'true' : 'false', `Tab ${id} aria-selected mismatch`);
          assert.equal(btn.classList.contains('is-active'), isExpected, `Tab ${id} is-active mismatch`);

          const panel = subPanels.get(`es-subpanel-${id}`);
          assert.ok(panel, `Missing panel #es-subpanel-${id}`);
          assert.equal(panel.classList.contains('es-hidden'), !isExpected, `Panel ${id} visibility mismatch`);
        });
      };

      // Initial render: first tab tabindex="0", other 4 tabindex="-1"
      assertActiveIndex(0);

      // Focus first tab and exercise ArrowRight, ArrowLeft (incl. wrap), End, Home
      subTabButtons[0].focus();

      const pressKey = async key => {
        let prevented = false;
        await subNavEl.dispatchEvent('keydown', {
          key,
          target: mockDocument.activeElement,
          preventDefault() { prevented = true; }
        });
        assert.equal(prevented, true, `Expected preventDefault() on ${key}`);
      };

      await pressKey('ArrowRight');
      assertActiveIndex(1);
      assert.equal(mockDocument.activeElement, subTabButtons[1]);

      await pressKey('ArrowLeft');
      assertActiveIndex(0);
      assert.equal(mockDocument.activeElement, subTabButtons[0]);

      // Wrap-around left from first -> last
      await pressKey('ArrowLeft');
      assertActiveIndex(4);
      assert.equal(mockDocument.activeElement, subTabButtons[4]);

      // Wrap-around right from last -> first
      await pressKey('ArrowRight');
      assertActiveIndex(0);
      assert.equal(mockDocument.activeElement, subTabButtons[0]);

      // End -> last
      await pressKey('End');
      assertActiveIndex(4);
      assert.equal(mockDocument.activeElement, subTabButtons[4]);

      // Home -> first
      await pressKey('Home');
      assertActiveIndex(0);
      assert.equal(mockDocument.activeElement, subTabButtons[0]);

      // Flush fire-and-forget P3 refresh microtasks before restoring globalThis.fetch
      await new Promise(resolve => setTimeout(resolve, 10));
    } finally {
      globalThis.fetch = prevFetch;
      globalThis.document = prevDocument;
    }
  });
});

describe('OAST Live Telemetry & Interactive OAST Workbench UI', () => {
  test('ui/index.html exposes live OAST monitor and results OAST telemetry hooks', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    for (const id of [
      'live-oast-panel',
      'live-oast-mode-pill',
      'live-oast-endpoint',
      'live-oast-hits-pill',
      'results-oast-card'
    ]) {
      assert.match(html, new RegExp(`id="${id}"`), `Missing #${id} in ui/index.html`);
    }
  });

  test('renderOastTelemetryCardHtml escapes XSS payloads and handles empty & truncated states', () => {
    assert.equal(renderOastTelemetryCardHtml(null), '');
    assert.equal(renderOastTelemetryCardHtml(undefined), '');

    const emptyHtml = renderOastTelemetryCardHtml({
      mode: 'auto',
      resolvedMode: 'off',
      reason: 'Public target defaults to off',
      enabled: false,
      httpBaseUrl: null,
      issuedTokensCount: 0,
      verifiedInteractionsCount: 0,
      interactions: [],
      interactionsTruncated: false
    });
    assert.match(emptyHtml, /No blind out-of-band callbacks received during this scan/);
    assert.match(emptyHtml, /auto → off/);
    assert.equal(emptyHtml.includes('oast-truncation-note'), false);

    const xssImg = '<img src=x onerror=alert(1)>';
    const xssScript = '"><script>alert(1)</script>';
    const xssHtml = renderOastTelemetryCardHtml({
      mode: 'auto',
      resolvedMode: 'local-http',
      reason: `Local target ${xssImg}`,
      enabled: true,
      httpBaseUrl: `http://127.0.0.1:4567/${xssScript}`,
      dnsPort: 5353,
      baseDomain: 'oast.local',
      issuedTokensCount: 2,
      verifiedInteractionsCount: 55,
      interactionsTruncated: true,
      interactions: [
        {
          protocol: 'http',
          method: 'GET',
          path: `/oast/tok1/abcd...1234/${xssImg}`,
          remoteAddress: `127.0.0.1${xssScript}`,
          userAgent: `${xssImg}${xssScript}`,
          hmacPreview: 'abcd...1234',
          verified: true,
          timestamp: Date.parse('2026-12-03T12:00:00.000Z')
        },
        {
          protocol: 'dns',
          qtype: 'A',
          qname: `tok2.efgh...5678.${xssScript}.oast.local`,
          remoteAddress: xssImg,
          userAgent: null,
          hmacPreview: 'efgh...5678',
          verified: false,
          timestamp: Date.parse('2026-12-03T12:01:00.000Z')
        }
      ]
    });

    assert.equal(xssHtml.includes('<img'), false, 'Unescaped <img> tag in renderOastTelemetryCardHtml');
    assert.equal(xssHtml.includes('<script>'), false, 'Unescaped <script> tag in renderOastTelemetryCardHtml');
    assert.equal(/<[^>]*\sstyle\s*=/i.test(xssHtml), false);
    assert.equal(/<[^>]*\s+on[a-z]+\s*=/i.test(xssHtml), false);
    assert.ok(xssHtml.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(xssHtml.includes('&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.match(xssHtml, /oast-truncation-note/);
    assert.match(xssHtml, /Showing capped OAST interaction telemetry/);
    assert.match(xssHtml, /Verified ✓/);
    assert.match(xssHtml, /Unverified/);
  });

  test('ui/components/enterprise-suite.js exposes OAST Workbench controls, escapes telemetry XSS, and obeys CSP hygiene', async () => {
    const src = fs.readFileSync(path.join(UI_COMPONENTS_DIR, 'enterprise-suite.js'), 'utf8');
    assert.match(src, /id="es-oast-workbench-card"/);
    assert.match(src, /id="es-oast-wb-mode"/);
    for (const action of ['oast-wb-start', 'oast-wb-probe', 'oast-wb-selftest', 'oast-wb-stop']) {
      assert.match(src, new RegExp(`data-es-action="${action}"`), `Missing ${action} in enterprise-suite.js`);
    }

    const prevFetch = globalThis.fetch;
    const makeMockEl = () => {
      const listeners = new Map();
      const classes = new Set();
      const attrs = new Map();
      return {
        value: '',
        innerHTML: '',
        textContent: '',
        checked: false,
        files: [],
        classList: {
          add(c) { classes.add(c); },
          remove(c) { classes.delete(c); },
          contains(c) { return classes.has(c); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) { classes.delete(c); return false; }
              classes.add(c); return true;
            }
            if (force) classes.add(c);
            else classes.delete(c);
            return !!force;
          }
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(evt, fn) {
          if (!listeners.has(evt)) listeners.set(evt, []);
          listeners.get(evt).push(fn);
        },
        async dispatchEvent(evt, payload = {}) {
          for (const fn of listeners.get(evt) || []) {
            await fn({ preventDefault() {}, ...payload });
          }
        },
        querySelector() { return makeMockEl(); },
        querySelectorAll() { return []; }
      };
    };

    const idMap = {
      'es-oast-wb-mode': Object.assign(makeMockEl(), { value: 'local-dns-http' }),
      'es-oast-wb-check': Object.assign(makeMockEl(), { value: 'ssrf-wb-test' }),
      'es-oast-wb-param': Object.assign(makeMockEl(), { value: 'webhookUrl' }),
      'es-oast-wb-status': makeMockEl(),
      'es-oast-wb-feedback': makeMockEl(),
      'es-oast-wb-generated-probe': makeMockEl(),
      'es-oast-wb-selftest-result': makeMockEl(),
      'es-oast-wb-probes-body': makeMockEl(),
      'es-oast-wb-hits-body': makeMockEl()
    };
    const actionMap = {
      'oast-wb-start': makeMockEl(),
      'oast-wb-probe': makeMockEl(),
      'oast-wb-selftest': makeMockEl(),
      'oast-wb-stop': makeMockEl(),
      'oast-wb-refresh': makeMockEl()
    };
    const fallbackEl = makeMockEl();

    const mockRoot = {
      innerHTML: '',
      querySelector(sel) {
        const idMatch = sel.match(/^#([A-Za-z0-9_-]+)$/);
        if (idMatch && idMap[idMatch[1]]) return idMap[idMatch[1]];
        const actMatch = sel.match(/^\[data-es-action="([^"]+)"\]$/);
        if (actMatch && actionMap[actMatch[1]]) return actionMap[actMatch[1]];
        return fallbackEl;
      },
      querySelectorAll() {
        return [];
      }
    };

    const calls = [];
    const activeSnapshot = {
      running: true,
      mode: 'local-dns-http',
      httpBaseUrl: 'http://127.0.0.1:49999',
      dnsPort: 53535,
      baseDomain: 'oast.local',
      issuedTokensCount: 1,
      verifiedInteractionsCount: 1,
      probes: [
        {
          tokenId: 'tok_wb_1',
          hmacPreview: 'abcd...1234',
          checkId: '<img src=x onerror=alert(1)>',
          parameter: '"><script>alert(1)</script>',
          interactionsCount: 1,
          expiresAt: Date.now() + 60000
        }
      ],
      interactions: [
        {
          protocol: 'http',
          method: 'GET',
          path: '/oast/tok_wb_1/abcd...1234/<img src=x onerror=alert(1)>',
          remoteAddress: '127.0.0.1',
          userAgent: '"><script>alert(1)</script>',
          bodyPreview: '<img src=x onerror=alert(1)>',
          timestamp: Date.now()
        }
      ]
    };

    globalThis.fetch = async (url, init = {}) => {
      const urlStr = String(url);
      calls.push({ url: urlStr, method: init.method || 'GET', body: init.body || null });
      if (urlStr.includes('/api/oast/workbench/start')) {
        return { ok: true, status: 200, async json() { return activeSnapshot; } };
      }
      if (urlStr.includes('/api/oast/workbench/probe')) {
        return {
          ok: true,
          status: 201,
          async json() {
            return {
              tokenId: 'tok_wb_1',
              hmacPreview: 'abcd...1234',
              callbackUrl: 'http://127.0.0.1:49999/oast/tok_wb_1/0123456789abcdef0123',
              dnsHost: 'tok_wb_1.0123456789abcdef0123.oast.local',
              ttlMs: 900000,
              expiresAt: Date.now() + 900000,
              status: activeSnapshot
            };
          }
        };
      }
      if (urlStr.includes('/api/oast/workbench/self-test')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              ok: true,
              validProbe: { status: 200, body: 'oast_ack_tok_wb_1' },
              spoofCheck: { status: 403, rejected: true },
              status: activeSnapshot
            };
          }
        };
      }
      if (urlStr.includes('/api/oast/workbench/stop')) {
        return { ok: true, status: 200, async json() { return { stopped: true, running: false }; } };
      }
      if (urlStr.includes('/api/oast/workbench/status')) {
        return {
          ok: true,
          status: 200,
          async json() {
            return { running: false, probes: [], interactions: [] };
          }
        };
      }
      return { ok: true, status: 200, async json() { return {}; } };
    };

    try {
      await renderEnterpriseSuitePanel(mockRoot);
      assert.match(mockRoot.innerHTML, /id="es-oast-workbench-card"/);
      assert.match(mockRoot.innerHTML, /id="es-oast-wb-mode"/);
      assert.equal(/\sstyle\s*=/i.test(mockRoot.innerHTML), false);
      assert.equal(/\s+on[a-z]+\s*=/i.test(mockRoot.innerHTML), false);

      await actionMap['oast-wb-start'].dispatchEvent('click');
      await actionMap['oast-wb-probe'].dispatchEvent('click');
      await actionMap['oast-wb-selftest'].dispatchEvent('click');

      assert.ok(calls.some(c => c.url === '/api/oast/workbench/start' && c.method === 'POST'));
      assert.ok(calls.some(c => c.url === '/api/oast/workbench/probe' && c.method === 'POST'));
      assert.ok(calls.some(c => c.url === '/api/oast/workbench/self-test' && c.method === 'POST'));

      // Verify rendered workbench tables escape XSS payloads & have zero inline styles/handlers
      for (const fragment of [
        idMap['es-oast-wb-status'].innerHTML,
        idMap['es-oast-wb-generated-probe'].innerHTML,
        idMap['es-oast-wb-selftest-result'].innerHTML,
        idMap['es-oast-wb-probes-body'].innerHTML,
        idMap['es-oast-wb-hits-body'].innerHTML
      ]) {
        assert.equal(fragment.includes('<img'), false);
        assert.equal(fragment.includes('<script>'), false);
        assert.equal(/<[^>]*\sstyle\s*=/i.test(fragment), false);
        assert.equal(/<[^>]*\s+on[a-z]+\s*=/i.test(fragment), false);
      }
      assert.ok(idMap['es-oast-wb-probes-body'].innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;'));
      assert.ok(idMap['es-oast-wb-hits-body'].innerHTML.includes('&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;'));

      await actionMap['oast-wb-stop'].dispatchEvent('click');
      assert.ok(calls.some(c => c.url === '/api/oast/workbench/stop' && c.method === 'POST'));
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});

describe('Interactive Documentation & Video Guides Hub (Tab 11 & /docs)', () => {
  test('ui/index.html exposes Tab 11 (#tab-btn-docs-guides, #tab-docs-guides) with matching WAI-ARIA, #docs-hub-root, #btn-open-docs-guide, and /docs-hub.css', () => {
    const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
    assert.match(html, /<link\s+rel="stylesheet"\s+href="\/docs-hub\.css"/i);
    assert.match(html, /id="btn-open-docs-guide"/);
    assert.match(html, /id="tab-btn-docs-guides"/);
    assert.match(html, /data-tab="docs-guides"[^>]*role="tab"|role="tab"[^>]*data-tab="docs-guides"/);
    assert.match(html, /aria-controls="tab-docs-guides"/);
    assert.match(html, /id="tab-docs-guides"[^>]*role="tabpanel"|role="tabpanel"[^>]*id="tab-docs-guides"/);
    assert.match(html, /aria-labelledby="tab-btn-docs-guides"/);
    assert.match(html, /id="docs-hub-root"/);
  });

  test('ui/docs.html loads /styles.css, /docs-hub.css, and /docs-standalone.js (type="module") with zero inline scripts, styles, or event handlers', () => {
    const docsHtml = fs.readFileSync(path.join(UI_DIR, 'docs.html'), 'utf8');
    assert.match(docsHtml, /<link\s+rel="stylesheet"\s+href="\/styles\.css"/i);
    assert.match(docsHtml, /<link\s+rel="stylesheet"\s+href="\/docs-hub\.css"/i);
    assert.match(docsHtml, /<script\s+type="module"\s+src="\/docs-standalone\.js"><\/script>/i);
    assert.match(docsHtml, /id="docs-standalone-root"/);

    const scriptTags = docsHtml.match(/<script\b[^>]*>/gi) || [];
    assert.equal(scriptTags.length, 1, 'ui/docs.html must contain exactly one external module <script>');
    assert.ok(/\bsrc="\/docs-standalone\.js"/.test(scriptTags[0]));
    assert.equal(/\sstyle\s*=/i.test(docsHtml), false, 'ui/docs.html must not contain inline style= attributes');
    assert.equal(/\s+on[a-z]+\s*=/i.test(docsHtml), false, 'ui/docs.html must not contain inline on* event handlers');
  });

  test('ui/docs-hub.css obeys mobile-first CSS rules with zero !important and zero max-width media queries', () => {
    const css = fs.readFileSync(path.join(UI_DIR, 'docs-hub.css'), 'utf8');
    assert.equal(css.includes('!important'), false, 'ui/docs-hub.css must not use !important');
    assert.equal(/@media[^{]*max-width/i.test(css), false, 'ui/docs-hub.css must not use max-width media queries');
    assert.match(css, /@media\s*\(\s*min-width:/i, 'ui/docs-hub.css should use mobile-first min-width media queries');
  });

  test('DOCS_GUIDES contains 9 distinct guides with existing MP4 & GIF assets on disk, non-empty sections, and zero real secrets', () => {
    assert.equal(DOCS_GUIDES.length, 9);
    const seenIds = new Set();
    const seenNumbers = new Set();
    const realSecretPatterns = [
      /\bsk-[A-Za-z0-9]{20,}\b/,
      /\bghp_[A-Za-z0-9]{20,}\b/,
      /\bAIza[0-9A-Za-z_-]{30,}\b/,
      /\bAKIA[0-9A-Z]{16}\b/,
      /\bxoxb-[0-9A-Za-z-]{20,}\b/,
      /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/
    ];

    for (const guide of DOCS_GUIDES) {
      assert.ok(guide.id && !seenIds.has(guide.id), `Duplicate or empty guide id: ${guide.id}`);
      seenIds.add(guide.id);
      assert.ok(Number.isInteger(guide.number) && !seenNumbers.has(guide.number), `Duplicate guide number: ${guide.number}`);
      seenNumbers.add(guide.number);

      assert.match(guide.mp4Url, /^\/docs\/media\/[a-z0-9._-]+\.mp4$/);
      assert.match(guide.gifUrl, /^\/docs\/media\/[a-z0-9._-]+\.gif$/);

      const mp4DiskPath = path.join(REPO_ROOT, guide.mp4Url.replace(/^\//, ''));
      const gifDiskPath = path.join(REPO_ROOT, guide.gifUrl.replace(/^\//, ''));
      assert.ok(fs.existsSync(mp4DiskPath) && fs.statSync(mp4DiskPath).size > 0, `Missing MP4 on disk: ${mp4DiskPath}`);
      assert.ok(fs.existsSync(gifDiskPath) && fs.statSync(gifDiskPath).size > 0, `Missing GIF on disk: ${gifDiskPath}`);

      assert.ok(Array.isArray(guide.steps) && guide.steps.length > 0, `Guide ${guide.id} must have non-empty steps`);
      assert.ok(Array.isArray(guide.cliSnippets) && guide.cliSnippets.length > 0, `Guide ${guide.id} must have non-empty cliSnippets`);
      assert.ok(Array.isArray(guide.troubleshooting) && guide.troubleshooting.length > 0, `Guide ${guide.id} must have non-empty troubleshooting`);

      const serialized = JSON.stringify(guide);
      for (const re of realSecretPatterns) {
        assert.equal(re.test(serialized), false, `Real secret pattern ${re} detected in guide ${guide.id}`);
      }
    }
  });

  test('filterDocsGuides filters accurately by category and search query (title, CLI flags, API paths, symptoms)', () => {
    assert.equal(filterDocsGuides(DOCS_GUIDES, { category: 'all', query: '' }).length, 9);

    const oastCat = filterDocsGuides(DOCS_GUIDES, { category: 'oast' });
    assert.equal(oastCat.length, 1);
    assert.equal(oastCat[0].id, 'oast-blind-callbacks');

    const byFlag = filterDocsGuides(DOCS_GUIDES, { query: '--oast-mode' });
    assert.ok(byFlag.some(g => g.id === 'oast-blind-callbacks'));
    assert.ok(byFlag.some(g => g.id === 'cli-api'));

    const byApiPath = filterDocsGuides(DOCS_GUIDES, { query: '/api/oast/workbench/self-test' });
    assert.equal(byApiPath.length, 1);
    assert.equal(byApiPath[0].id, 'oast-blind-callbacks');

    const bySymptom = filterDocsGuides(DOCS_GUIDES, { query: 'HTTP 413 Payload too large' });
    assert.equal(bySymptom.length, 1);
    assert.equal(bySymptom[0].id, 'cli-api');

    const byTitle = filterDocsGuides(DOCS_GUIDES, { query: 'Login Sequence Recorder' });
    assert.equal(byTitle.length, 1);
    assert.equal(byTitle[0].id, 'login-lsr');

    assert.equal(filterDocsGuides(DOCS_GUIDES, { category: 'oast', query: 'SARIF' }).length, 0);
  });

  test('resolveGuideIdFromHash validates allowlisted guide IDs and falls back strictly to overview for XSS/prototype/unknown hashes', () => {
    assert.equal(resolveGuideIdFromHash('#oast-blind-callbacks'), 'oast-blind-callbacks');
    assert.equal(resolveGuideIdFromHash('new-scan'), 'new-scan');
    assert.equal(resolveGuideIdFromHash('#overview'), 'overview');
    assert.equal(resolveGuideIdFromHash(''), 'overview');
    assert.equal(resolveGuideIdFromHash(null), 'overview');
    assert.equal(resolveGuideIdFromHash('#<img src=x>'), 'overview');
    assert.equal(resolveGuideIdFromHash('#__proto__'), 'overview');
    assert.equal(resolveGuideIdFromHash('#constructor'), 'overview');
    assert.equal(resolveGuideIdFromHash('#toString'), 'overview');
    assert.equal(resolveGuideIdFromHash('#nonexistent'), 'overview');
  });

  test('renderDocsHubPanel renders overview & guide views, supports MP4/GIF switcher, checklist progress, XSS-safe search, and Try It Now navigation', async () => {
    function createMockNode(attrs = {}, tagName = 'DIV') {
      const listeners = new Map();
      const classes = new Set();
      const attrMap = new Map(Object.entries(attrs).map(([k, v]) => [k, String(v)]));
      return {
        tagName,
        value: '',
        innerHTML: '',
        textContent: '',
        checked: false,
        classList: {
          add(c) { classes.add(c); },
          remove(c) { classes.delete(c); },
          contains(c) { return classes.has(c); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) { classes.delete(c); return false; }
              classes.add(c); return true;
            }
            if (force) classes.add(c);
            else classes.delete(c);
            return !!force;
          }
        },
        setAttribute(k, v) { attrMap.set(k, String(v)); },
        getAttribute(k) { return attrMap.get(k) ?? null; },
        removeAttribute(k) { attrMap.delete(k); },
        addEventListener(evt, fn) {
          if (!listeners.has(evt)) listeners.set(evt, []);
          listeners.get(evt).push(fn);
        },
        async dispatchEvent(evt, payload = {}) {
          for (const fn of listeners.get(evt) || []) {
            await fn({ preventDefault() {}, ...payload });
          }
        },
        matches(sel) {
          if (sel === '.docs-step-check') return classes.has('docs-step-check');
          const attrMatch = sel.match(/^\[([a-z0-9-]+)(?:="([^"]*)")?\]$/i);
          if (attrMatch) {
            const [, name, expected] = attrMatch;
            if (!attrMap.has(name)) return false;
            return expected === undefined ? true : attrMap.get(name) === expected;
          }
          return false;
        },
        closest(sel) {
          return this.matches(sel) ? this : null;
        }
      };
    }

    const searchInputEl = createMockNode({ id: 'docs-search-input' }, 'INPUT');
    const navListEl = createMockNode({ id: 'docs-nav-list' }, 'NAV');
    const overviewNavBtn = createMockNode({ id: 'docs-nav-overview', 'data-docs-guide': 'overview' }, 'BUTTON');
    const progressTextEl = createMockNode({ 'data-docs-role': 'progress-text' }, 'SPAN');
    const progressEl = createMockNode({}, 'PROGRESS');
    const stageEl = Object.assign(createMockNode({ id: 'docs-stage' }, 'SECTION'), {
      querySelector(sel) {
        if (sel === '[data-docs-role="progress-text"]') return progressTextEl;
        if (sel === '.docs-progress') return progressEl;
        return null;
      }
    });
    const categoryButtons = DOCS_CATEGORIES.map(c =>
      createMockNode({ 'data-docs-category': c.id }, 'BUTTON')
    );

    const rootEl = Object.assign(createMockNode({ id: 'docs-hub-root' }, 'DIV'), {
      querySelector(sel) {
        if (sel === '#docs-search-input') return searchInputEl;
        if (sel === '#docs-nav-list') return navListEl;
        if (sel === '#docs-nav-overview') return overviewNavBtn;
        if (sel === '#docs-stage') return stageEl;
        return null;
      },
      querySelectorAll(sel) {
        if (sel === '[data-docs-category]') return categoryButtons;
        if (sel === 'video') return [];
        return [];
      }
    });

    const navCalls = [];
    const controller = renderDocsHubPanel(rootEl, {
      standalone: false,
      onNavigateToFeature: payload => navCalls.push(payload)
    });

    // 1. Overview stage initially rendered
    assert.ok(controller);
    assert.equal(controller.getActiveGuideId(), 'overview');
    assert.match(rootEl.innerHTML, /class="docs-hub-shell"/);
    assert.match(rootEl.innerHTML, /All 9 Interactive Feature Guides/);

    // 2. Search XSS payload must be escaped in empty-state banner
    searchInputEl.value = '<script>alert(1)</script>';
    await searchInputEl.dispatchEvent('input');
    assert.equal(stageEl.innerHTML.includes('<script>alert(1)</script>'), false);
    assert.ok(stageEl.innerHTML.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Clear search
    searchInputEl.value = '';
    await searchInputEl.dispatchEvent('input');
    assert.match(stageEl.innerHTML, /All 9 Interactive Feature Guides/);

    // 3. Navigate to OAST guide
    await rootEl.dispatchEvent('click', {
      target: createMockNode({ 'data-docs-guide': 'oast-blind-callbacks' }, 'BUTTON')
    });
    assert.equal(controller.getActiveGuideId(), 'oast-blind-callbacks');
    assert.match(stageEl.innerHTML, /data-docs-active-guide="oast-blind-callbacks"/);
    assert.match(stageEl.innerHTML, /<video[^>]+src="\/docs\/media\/02-oast-blind-callbacks\.mp4"/);

    // 4. Switch MP4 -> GIF and back to MP4
    await rootEl.dispatchEvent('click', {
      target: createMockNode({ 'data-docs-media': 'gif' }, 'BUTTON')
    });
    assert.match(stageEl.innerHTML, /<img[^>]+src="\/docs\/media\/02-oast-blind-callbacks\.gif"/);
    assert.equal(/<video\b/.test(stageEl.innerHTML), false);

    await rootEl.dispatchEvent('click', {
      target: createMockNode({ 'data-docs-media': 'mp4' }, 'BUTTON')
    });
    assert.match(stageEl.innerHTML, /<video[^>]+src="\/docs\/media\/02-oast-blind-callbacks\.mp4"/);

    // 5. Toggle checklist checkbox & verify progress update
    const stepItemEl = createMockNode({}, 'LI');
    const stepCheckbox = Object.assign(
      createMockNode({ 'data-docs-step-index': '0' }, 'INPUT'),
      {
        checked: true,
        closest(sel) {
          return sel === '.docs-step-item' ? stepItemEl : null;
        }
      }
    );
    stepCheckbox.classList.add('docs-step-check');
    await rootEl.dispatchEvent('change', { target: stepCheckbox });

    const oastGuide = DOCS_GUIDES.find(g => g.id === 'oast-blind-callbacks');
    assert.equal(stepItemEl.classList.contains('is-done'), true);
    assert.equal(progressTextEl.textContent, `1 / ${oastGuide.steps.length} Steps Completed`);
    assert.equal(progressEl.value, 1);
    assert.equal(progressEl.getAttribute('value'), '1');

    // 6. Click "Try It Now" and verify onNavigateToFeature callback
    await rootEl.dispatchEvent('click', {
      target: createMockNode({
        'data-docs-action': 'try-in-scanner',
        'data-tab-target': oastGuide.tabTarget,
        'data-subtab-target': oastGuide.subtabTarget
      }, 'BUTTON')
    });
    assert.equal(navCalls.length, 1);
    assert.deepEqual(navCalls[0], {
      tab: 'enterprise-suite',
      subtab: 'p0-discovery',
      guideId: 'oast-blind-callbacks'
    });

    // 7. Standalone initializer returns null cleanly when #docs-standalone-root is absent
    const prevDoc = globalThis.document;
    globalThis.document = { getElementById: () => null };
    try {
      assert.equal(initDocsStandalonePage(), null);
    } finally {
      globalThis.document = prevDoc;
    }
  });
});
