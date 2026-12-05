/**
 * SecScan v2.8 · DevSecOps & Enterprise Control Plane
 * Exposes Tri-State CVE Verification Labs, SPA & OAST discovery, CycloneDX+DAST & CI PR Gate,
 * Nuclei-v3 YAML runner, bidirectional issue sync, Multi-Tenant RBAC, AES-256-GCM Secret Vault
 * with Zero-Downtime Key Rotation, Persistent Findings Triage & Risk Acceptance, VPC Runners,
 * EASM drift, and Executive Board Reports.
 */

import {
  applyPermissionVisibility,
  formatPermissionDeniedMessage,
  getAuthState,
  getAuthHeaders,
  hasPermission,
  logoutSession,
  mountAdminAccessPanel,
  refreshAuthPermissions,
  subscribeAuthChange,
  syncAuthSessionFromResponse
} from './auth-gate.js';

export const MAX_SBOM_CLIENT_BYTES = 2 * 1024 * 1024; // 2 MiB

// Module-local memory only — NEVER persist bearer tokens in Web Storage.
let activeBearerToken = '';
let unsubscribeEnterpriseAuth = null;

/**
 * Escapes HTML special characters to neutralize XSS in rendered templates.
 * @param {unknown} str
 * @returns {string}
 */
export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates that a navigation/report URL is either a safe local `/api/` path
 * or an explicit `http:`/`https:` URL without control characters or traversal.
 * @param {unknown} rawUrl
 * @returns {boolean}
 */
export function isSafeExternalOrApiUrl(rawUrl) {
  const s = String(rawUrl ?? '').trim();
  if (!s || /[\x00-\x1f\x7f\s]/.test(s)) return false;
  if (/^\/api\/[A-Za-z0-9/_?=&.%-]+$/.test(s) && !s.includes('..')) {
    return true;
  }
  try {
    const parsed = new URL(s);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Returns whether an in-memory RBAC bearer token is currently active without exposing it.
 * @returns {{ hasToken: boolean }}
 */
export function getActiveBearerTokenStatus() {
  return { hasToken: Boolean(activeBearerToken || getAuthState().hasToken) };
}

/**
 * Clears the in-memory RBAC bearer token.
 */
export function clearActiveBearerToken() {
  activeBearerToken = '';
}

const CURATED_YAML_TEMPLATES = Object.freeze({
  'cve-2025-29927-template': `id: cve-2025-29927-template
info:
  name: Next.js Middleware Authorization Bypass (Declarative Template)
  severity: critical
  description: Detects Next.js CVE-2025-29927 middleware bypass via x-middleware-subrequest recursion header.
  remediation: Upgrade Next.js to 14.2.25+, 15.1.8+, or 15.2.3+ and strip x-middleware-subrequest at the reverse proxy.
  classification:
    cvss-score: 9.1
    cve-id: CVE-2025-29927
    cwe-id: CWE-287

http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    headers:
      x-middleware-subrequest: "middleware:middleware:middleware:middleware:middleware"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        condition: or
        words:
          - "Admin Dashboard"
          - "Admin Panel"
          - "Internal Admin"
      - type: word
        part: body
        negative: true
        words:
          - "This page could not be found"
          - "next-error-h1"`,
  'cve-2026-124827-django-exposure': `id: cve-2026-124827-django-exposure
info:
  name: Django 2026 Vulnerable Version & Debug Exposure (CVE-2026-124827)
  author: secscan
  severity: high
  description: Detects publicly exposed /requirements.txt manifests or Django debug error pages disclosing vulnerable Django releases (< 5.2.20, 6.0.x < 6.0.11, 6.1.x < 6.1.4).
  remediation: Upgrade Django to 5.2.20+, 6.0.11+, or 6.1.4+ and disable DEBUG mode in production.
  classification:
    cve-id: CVE-2026-124827
    cwe-id: CWE-73
    cvss-score: 8.8
  tags: cve,cve2026,django,python,exposure

http:
  - method: GET
    path:
      - "{{BaseURL}}/requirements.txt"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body
        regex:
          - 'django\\s*={2,3}\\s*(?:[34]\\.[0-9]{1,2}\\.[0-9]{1,3}|5\\.[01]\\.[0-9]{1,3}|5\\.2\\.(?:[0-9]|1[0-9])|6\\.0\\.(?:[0-9]|10)|6\\.1\\.[0-3])(?:[^0-9.+~]|$)'
      - type: word
        part: body
        negative: true
        words:
          - "<!doctype html"
          - "<html"`,
  'exposed-env-file': `id: exposed-env-file
info:
  name: Exposed Environment Variables File (.env)
  author: secscan
  severity: critical
  description: Detects publicly exposed .env configuration files leaking application keys, database credentials, and API secrets.
  remediation: Move .env files outside the web root and deny dotfile access at the web server.
  classification:
    cwe-id: CWE-200
    cvss-score: 9.1
  tags: config,env,secrets,exposure

http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        condition: or
        words:
          - "APP_KEY="
          - "DB_PASSWORD="
          - "SECRET_KEY="
      - type: word
        part: body
        negative: true
        words:
          - "<!doctype html"
          - "<html"`,
  'exposed-git-config': `id: exposed-git-config
info:
  name: Exposed Git Configuration (.git/config)
  author: secscan
  severity: medium
  description: Detects publicly accessible .git/config files leaking repository configuration and remote URLs.
  remediation: Remove .git directories from the public web root and block /.git/* requests.
  classification:
    cwe-id: CWE-200
    cvss-score: 5.3

http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        condition: and
        words:
          - "[core]"
          - "[remote"`,
  'graphql-introspection': `id: graphql-introspection
info:
  name: GraphQL Introspection Enabled
  author: secscan
  severity: medium
  description: Detects GraphQL endpoints with introspection enabled via schema root query.
  remediation: Disable GraphQL introspection in production environments.
  classification:
    cwe-id: CWE-200
    cvss-score: 5.3

http:
  - method: POST
    path:
      - "{{BaseURL}}/graphql"
      - "{{BaseURL}}/api/graphql"
    headers:
      Content-Type: application/json
      Accept: application/json
    body: '{"query":"{ __schema { queryType { name } } }"}'
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        condition: and
        words:
          - "__schema"
          - "queryType"`,
  'spring-actuator-exposure': `id: spring-actuator-exposure-template
info:
  name: Spring Boot Actuator Environment & Classpath Disclosure
  severity: high
  description: Detects publicly exposed Spring Boot /actuator/env or /actuator/info endpoints.
  remediation: Disable public exposure of Spring Boot Actuator endpoints.
  classification:
    cvss-score: 7.5
    cwe-id: CWE-200

http:
  - method: GET
    path:
      - "{{BaseURL}}/actuator/env"
      - "{{BaseURL}}/actuator/info"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        condition: or
        words:
          - "propertySources"
          - "springFramework"
          - "springBoot"`,
  'swagger-openapi-exposure': `id: swagger-openapi-exposure
info:
  name: Public Swagger / OpenAPI Specification Exposure
  author: secscan
  severity: medium
  description: Detects publicly exposed /openapi.json or /swagger.json API specification documents.
  remediation: Restrict OpenAPI/Swagger endpoints to authenticated or internal consumers.
  classification:
    cwe-id: CWE-200
    cvss-score: 5.3

http:
  - method: GET
    path:
      - "{{BaseURL}}/openapi.json"
      - "{{BaseURL}}/swagger.json"
    headers:
      Accept: application/json
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        condition: or
        words:
          - '"openapi"'
          - '"swagger"'
      - type: word
        part: body
        words:
          - '"paths"'`
});

const SAMPLE_CYCLONEDX_SBOM = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
  version: 1,
  components: [
    {
      type: 'library',
      name: 'django',
      version: '5.2.16',
      purl: 'pkg:pypi/django@5.2.16'
    },
    {
      type: 'framework',
      name: 'next',
      version: '15.1.0',
      purl: 'pkg:npm/next@15.1.0'
    }
  ]
};

const SAMPLE_CI_BASELINE = [
  {
    checkId: 'security-headers',
    name: 'security-headers',
    title: 'Missing Strict-Transport-Security Header',
    status: 'VULNERABLE',
    severity: 'MEDIUM',
    target: 'https://app.example.com/'
  },
  {
    checkId: 'exposed-env',
    name: 'exposed-env',
    title: 'Exposed .env Configuration File',
    status: 'VULNERABLE',
    severity: 'CRITICAL',
    target: 'https://app.example.com/.env'
  }
];

const SAMPLE_CI_CURRENT = [
  {
    checkId: 'security-headers',
    name: 'security-headers',
    title: 'Missing Strict-Transport-Security Header',
    status: 'VULNERABLE',
    severity: 'MEDIUM',
    target: 'https://app.example.com/'
  },
  {
    checkId: 'cve-nextjs-react',
    name: 'cve-nextjs-react',
    title: 'Next.js Middleware Authorization Bypass (CVE-2025-29927)',
    status: 'VULNERABLE',
    severity: 'CRITICAL',
    cveIds: ['CVE-2025-29927'],
    target: 'https://app.example.com/admin'
  }
];

const SAMPLE_EASM_BASELINE = {
  domain: 'example.com',
  assets: [
    {
      host: 'www.example.com',
      alive: true,
      ports: [80, 443],
      tlsIssuer: "Let's Encrypt R3",
      tlsExpiresAt: '2026-10-01T00:00:00.000Z'
    },
    {
      host: 'legacy.example.com',
      alive: true,
      ports: [443],
      tlsIssuer: 'DigiCert TLS RSA',
      tlsExpiresAt: '2026-11-15T00:00:00.000Z'
    }
  ]
};

const SAMPLE_EASM_CURRENT = {
  domain: 'example.com',
  assets: [
    {
      host: 'www.example.com',
      alive: true,
      ports: [80, 443, 6379],
      tlsIssuer: 'ZeroSSL RSA Domain Secure',
      tlsExpiresAt: '2027-01-15T00:00:00.000Z'
    },
    {
      host: 'staging-api.example.com',
      alive: true,
      ports: [443, 8080],
      tlsIssuer: "Let's Encrypt E5",
      tlsExpiresAt: '2027-02-01T00:00:00.000Z'
    }
  ]
};

const SAMPLE_ISSUE_FINDINGS = [
  {
    checkId: 'cve-nextjs-react',
    name: 'cve-nextjs-react',
    title: 'Next.js Middleware Authorization Bypass',
    status: 'VULNERABLE',
    severity: 'CRITICAL',
    cveIds: ['CVE-2025-29927'],
    cwe: 'CWE-287',
    target: 'https://app.example.com/admin',
    detail: 'Bypassed middleware auth via x-middleware-subrequest header.'
  },
  {
    checkId: 'cve-django-2026',
    name: 'cve-django-2026',
    title: 'Django 5.2.16 Vulnerable Release Exposure',
    status: 'VULNERABLE',
    severity: 'HIGH',
    cveIds: ['CVE-2026-124827'],
    cwe: 'CWE-73',
    target: 'https://app.example.com/requirements.txt',
    detail: 'Exposed requirements.txt lists Django==5.2.16.'
  }
];

function severityPillHtml(sev) {
  const upper = String(sev || 'INFO').toUpperCase();
  const cls =
    upper === 'CRITICAL' || upper === 'HIGH'
      ? 'es-pill--danger'
      : upper === 'MEDIUM'
      ? 'es-pill--warning'
      : 'es-pill--neutral';
  return `<span class="es-pill ${cls}">${escapeHtml(upper)}</span>`;
}

function statusPillHtml(status) {
  const upper = String(status || 'SAFE').toUpperCase();
  const cls =
    upper === 'VULNERABLE' || upper === 'FAIL'
      ? 'es-pill--danger'
      : upper === 'SUSPICIOUS' || upper === 'PARTIAL'
      ? 'es-pill--warning'
      : upper === 'SAFE' || upper === 'PASS' || upper === 'NOT_VULNERABLE'
      ? 'es-pill--success'
      : 'es-pill--neutral';
  return `<span class="es-pill ${cls}">${escapeHtml(upper)}</span>`;
}

function triageStatusPillHtml(status) {
  const norm = String(status || 'open').toLowerCase();
  const cls =
    norm === 'accepted_risk'
      ? 'es-pill--warning'
      : norm === 'false_positive'
      ? 'es-pill--info'
      : norm === 'fixed'
      ? 'es-pill--success'
      : norm === 'in_progress'
      ? 'es-pill--accent'
      : 'es-pill--danger';
  return `<span class="es-pill ${cls}">${escapeHtml(norm)}</span>`;
}

async function apiFetchJson(url, fetchOpts = {}) {
  const method = String(fetchOpts.method || 'GET').toUpperCase();
  const headers = {
    Accept: 'application/json',
    ...(fetchOpts.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...getAuthHeaders(method),
    ...(activeBearerToken ? { Authorization: `Bearer ${activeBearerToken}` } : {}),
    ...(fetchOpts.headers || {})
  };
  const res = await fetch(url, { credentials: 'same-origin', ...fetchOpts, headers });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.code = data?.code || null;
    err.payload = data;
    throw err;
  }
  return data;
}

function showAlert(el, message, variant = 'info') {
  if (!el) return;
  el.className = `es-alert es-alert--${variant}`;
  el.textContent = message;
  el.classList.remove('es-hidden');
}

function hideAlert(el) {
  if (!el) return;
  el.classList.add('es-hidden');
}

function setFieldInvalid(inputEl, errorEl, message) {
  if (inputEl && typeof inputEl.setAttribute === 'function') {
    inputEl.setAttribute('aria-invalid', 'true');
  }
  if (errorEl) {
    showAlert(errorEl, message, 'danger');
  }
}

function clearFieldInvalid(inputEl, errorEl) {
  if (inputEl && typeof inputEl.removeAttribute === 'function') {
    inputEl.removeAttribute('aria-invalid');
  }
  hideAlert(errorEl);
}

/**
 * Converts an optional `<input type="datetime-local">` or ISO date string into UTC ISO-8601,
 * rejecting malformed dates or calendar rollovers.
 * @param {unknown} rawValue
 * @returns {{ valid: boolean, iso: string|null, error?: string }}
 */
function normalizeOptionalExpiryIso(rawValue) {
  const trimmed = String(rawValue ?? '').trim();
  if (!trimmed) return { valid: true, iso: null };

  const calMatch = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2}))?)?/);
  if (calMatch && !/(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed)) {
    const year = Number(calMatch[1]);
    const month = Number(calMatch[2]);
    const day = Number(calMatch[3]);
    const hour = Number(calMatch[4] || 0);
    const minute = Number(calMatch[5] || 0);
    const second = Number(calMatch[6] || 0);
    const localDate = new Date(year, month - 1, day, hour, minute, second);
    if (
      localDate.getFullYear() !== year ||
      localDate.getMonth() !== month - 1 ||
      localDate.getDate() !== day ||
      localDate.getHours() !== hour ||
      localDate.getMinutes() !== minute
    ) {
      return { valid: false, iso: null, error: 'Expiry date is not a valid calendar date.' };
    }
    return { valid: true, iso: localDate.toISOString() };
  }

  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    return { valid: false, iso: null, error: 'Expiry date must be a valid ISO-8601 date/time.' };
  }
  return { valid: true, iso: new Date(parsedMs).toISOString() };
}

/**
 * Normalizes `GET /api/vault/status` payloads across flat and nested server shapes.
 * @param {object|null|undefined} data
 */
function normalizeVaultStatusData(data) {
  const vaultObj = (data?.vault?.status && typeof data.vault.status === 'object')
    ? data.vault.status
    : (data?.vault && typeof data.vault === 'object')
    ? data.vault
    : (data?.status && typeof data.status === 'object')
    ? data.status
    : (data || {});

  const sysObj = (data?.systemVariables && typeof data.systemVariables === 'object')
    ? data.systemVariables
    : (data?.sysVars && typeof data.sysVars === 'object')
    ? data.sysVars
    : {};

  const vaultCurrent = Number(vaultObj.currentKeyCount ?? data?.currentKeyCount ?? data?.vaultCurrentCount ?? 0) || 0;
  const vaultStale = Number(vaultObj.staleKeyCount ?? data?.staleKeyCount ?? data?.vaultStaleCount ?? 0) || 0;
  const sysCurrent = Number(
    sysObj.currentKeyCount ?? sysObj.alreadyCurrentCount ?? data?.systemVariablesCurrentCount ?? 0
  ) || 0;
  const sysStale = Number(
    sysObj.staleKeyCount ?? sysObj.needsRotationCount ?? data?.systemVariablesStaleCount ?? 0
  ) || 0;

  const activeKeyId = data?.activeKeyId ?? vaultObj.activeKeyId ?? '—';
  const previousKeysCount = Number(data?.previousKeysCount ?? vaultObj.previousKeysCount ?? 0) || 0;
  const canRetirePreviousKeys = data?.canRetirePreviousKeys !== undefined
    ? Boolean(data.canRetirePreviousKeys)
    : (vaultStale === 0 && sysStale === 0);

  return {
    activeKeyId: String(activeKeyId || '—'),
    previousKeysCount,
    vaultCurrent,
    vaultStale,
    sysCurrent,
    sysStale,
    canRetirePreviousKeys
  };
}

/**
 * Normalizes `POST /api/vault/reencrypt` payloads across nested and flat shapes.
 * @param {object|null|undefined} data
 */
function normalizeVaultReencryptData(data) {
  const vaultObj = (data?.vault && typeof data.vault === 'object') ? data.vault : (data || {});
  const sysObj = (data?.systemVariables && typeof data.systemVariables === 'object')
    ? data.systemVariables
    : (data?.sysVars && typeof data.sysVars === 'object')
    ? data.sysVars
    : {};

  const vaultRotated = Number(vaultObj.rotatedCount ?? data?.vaultRotatedCount ?? 0) || 0;
  const vaultCurrent = Number(vaultObj.alreadyCurrentCount ?? vaultObj.currentKeyCount ?? 0) || 0;
  const vaultFailed = Number(vaultObj.failedCount ?? 0) || 0;

  const sysRotated = Number(sysObj.rotatedCount ?? data?.systemVariablesRotatedCount ?? 0) || 0;
  const sysCurrent = Number(sysObj.alreadyCurrentCount ?? sysObj.currentKeyCount ?? 0) || 0;
  const sysFailed = Number(sysObj.failedCount ?? 0) || 0;

  const activeKeyId = String(data?.activeKeyId ?? vaultObj.activeKeyId ?? 'current');
  const totalFailed = Number(data?.failedCount ?? (vaultFailed + sysFailed)) || 0;

  return {
    activeKeyId,
    vaultRotated,
    vaultCurrent,
    vaultFailed,
    sysRotated,
    sysCurrent,
    sysFailed,
    totalFailed
  };
}

/**
 * Renders the Tab 10 DevSecOps & Enterprise workspace inside `rootEl`.
 * @param {HTMLElement|null} rootEl
 * @param {{ onConfigureNewScan?: () => void, getCurrentResults?: () => object|null, totalChecks?: number }} [opts]
 */
export async function renderEnterpriseSuitePanel(rootEl, opts = {}) {
  if (!rootEl) return;

  const subTabs = [
    { id: 'labs', label: '🧪 CVE Verification Labs', reqAny: 'scans:read,scans:write' },
    { id: 'p0-discovery', label: '🕸️ SPA & OAST Discovery', reqAny: 'scans:read,scans:write' },
    { id: 'p1-sbom-ci', label: '📦 SBOM & CI Gate', reqAny: 'scans:read,scans:write' },
    { id: 'p2-templates-sync', label: '🧩 YAML Templates & Issue Sync', reqAny: 'scans:read,scans:write,issues:sync' },
    {
      id: 'p3-enterprise',
      label: '🔐 Enterprise Ops',
      reqAny: 'vault:read,vault:write,scans:read,reports:read,easm:read,runners:manage,users:manage,targets:verify,apikeys:manage,audit:read'
    }
  ];

  let activeSubTab = 'labs';
  let currentTenantId = 'default';

  const templateOptionsHtml = Object.keys(CURATED_YAML_TEMPLATES)
    .map(id => `<option value="${escapeHtml(id)}">${escapeHtml(id)}</option>`)
    .join('');

  rootEl.innerHTML = `
    <div class="es-shell">
      <header class="es-header">
        <div>
          <p class="es-eyebrow">SecScan v2.8 · DevSecOps &amp; Enterprise Control Plane</p>
          <h2 class="es-title">DevSecOps &amp; Enterprise Suite</h2>
          <p class="es-subtitle">Tri-State CVE Verification Labs, SPA &amp; OAST discovery, CycloneDX+DAST reachability, CI PR gates, Nuclei-v3 YAML runner, bidirectional issue sync, multi-tenant RBAC, zero-downtime vault key rotation, findings triage &amp; risk acceptance, VPC runners, EASM drift, and executive compliance board.</p>
        </div>
        <div class="es-header-meta">
          <span class="es-pill es-pill--info" data-es-role="header-auth-pill">Auth: Checking...</span>
          <span class="es-pill es-pill--success">WCAG 2.2 AA · Dark Theme</span>
        </div>
      </header>

      <section class="es-quickstart" aria-label="DevSecOps and Enterprise Quick Start Guide">
        <h3 class="es-quickstart-title">🧭 Quick Guide — How to Use Every Tool in This Suite</h3>
        <div class="es-quickstart-grid">
          <div class="es-quickstart-item"><strong>1. 🧪 CVE Verification Labs</strong>Verify SecScan precision (0% FPR) and S1 PoE L3 receipts across 11 deterministic Tri-State CVE Docker &amp; emulated labs.</div>
          <div class="es-quickstart-item"><strong>2. 🕸️ SPA &amp; OAST Discovery</strong>Crawl modern JS SPAs (<code class="es-code">--spa</code>) and catch blind SSRF/XXE via DNS/HTTP/Interactsh/Relay OAST from Tab 1.</div>
          <div class="es-quickstart-item"><strong>3. 📦 SBOM &amp; CI Gate</strong>Correlate CycloneDX SBOMs for reachable CVEs and diff baseline vs. current scans (honoring Findings Triage) to gate PRs.</div>
          <div class="es-quickstart-item"><strong>4. 🧩 YAML &amp; Issue Sync</strong>Run safe Nuclei-v3 HTTP YAML templates and preview/sync latest scan findings to GitHub, Jira, or Linear (dry-run default).</div>
          <div class="es-quickstart-item"><strong>5. 🔐 Enterprise Ops</strong>Manage RBAC, AES-256-GCM Secret Vault &amp; key rotation, Findings Triage &amp; Risk Acceptance, VPC Runners, EASM drift, and Board reports.</div>
        </div>
      </section>

      <div class="es-subnav" role="tablist" aria-label="DevSecOps &amp; Enterprise Capabilities">
        ${subTabs.map((t, idx) => `
          <button
            type="button"
            class="es-subnav-btn ${idx === 0 ? 'is-active' : ''}"
            role="tab"
            id="es-subtab-btn-${t.id}"
            aria-selected="${idx === 0 ? 'true' : 'false'}"
            aria-controls="es-subpanel-${t.id}"
            tabindex="${idx === 0 ? '0' : '-1'}"
            data-es-subtab="${t.id}"
            data-require-any-perm="${escapeHtml(t.reqAny)}"
          >${escapeHtml(t.label)}</button>
        `).join('')}
      </div>

      <!-- SECTION 1: CVE VERIFICATION LABS -->
      <section id="es-subpanel-labs" class="es-section-panel" role="tabpanel" aria-labelledby="es-subtab-btn-labs">
        <div class="es-kpi-grid" data-es-role="labs-kpis">
          <article class="es-kpi-card">
            <span class="es-kpi-label">CVE Advisory Catalog</span>
            <strong class="es-kpi-value">132 CVEs</strong>
            <span class="es-kpi-note">Multi-ecosystem coverage + KEV</span>
          </article>
          <article class="es-kpi-card es-kpi-card--warning">
            <span class="es-kpi-label">Django Advisory Depth</span>
            <strong class="es-kpi-value">36 Django / 33 2026</strong>
            <span class="es-kpi-note">GeoDjango, Admin, ASGI &amp; Cache gated</span>
          </article>
          <article class="es-kpi-card es-kpi-card--success">
            <span class="es-kpi-label">Tri-State CVE Labs</span>
            <strong class="es-kpi-value" data-es-role="kpi-labs-count">11 Tri-State Labs</strong>
            <span class="es-kpi-note">Vulnerable, Patched &amp; FP-Trap personas</span>
          </article>
          <article class="es-kpi-card">
            <span class="es-kpi-label">Active Security Checks</span>
            <strong class="es-kpi-value" data-es-role="kpi-checks-count">${escapeHtml(opts.totalChecks ?? 86)} Checks</strong>
            <span class="es-kpi-note">S1 PoE L3 Verbatim Receipt Verified</span>
          </article>
        </div>

        <article class="es-card">
          <div class="es-card-header">
            <div>
              <h3 class="es-section-title">Tri-State CVE Verification Labs &amp; S1 PoE L3 Receipts</h3>
              <p class="es-muted">Execute deterministic Tri-State CVE verification personas (<code class="es-code">vulnerable</code>, <code class="es-code">patched</code>, <code class="es-code">fp_trap</code>) to verify detection precision and S1 verbatim receipts.</p>
            </div>
            <div class="es-card-actions">
              <button type="button" class="es-btn es-btn--secondary" data-es-action="refresh-labs">🔄 Refresh Labs</button>
              <button type="button" class="es-btn es-btn--primary" data-es-action="run-labs">🧪 Run Tri-State CVE Lab Benchmark</button>
            </div>
          </div>

          <details class="es-howto">
            <summary class="es-howto-summary">📖 How to Use: Tri-State CVE Verification Labs</summary>
            <div class="es-howto-body">
              <p><strong>What it does:</strong> Runs 11 deterministic Tri-State CVE Labs (<code class="es-code">vulnerable</code> true-positive targets, <code class="es-code">patched</code> true-negative targets, and <code class="es-code">fp_trap</code> soft-404 negative controls) to verify true precision, 0% false positives, and bound S1 PoE L3 receipts.</p>
              <ol class="es-howto-steps">
                <li><strong>Verify scanner accuracy:</strong> Click <strong>🧪 Run Tri-State CVE Lab Benchmark</strong> to execute all 33 personas live (<code class="es-code">POST /api/cves/labs/run</code>) and inspect the Confusion Matrix + S1 PoE L3 receipts.</li>
                <li><strong>Inspect registered labs:</strong> Review container hardening (<code class="es-code">127.0.0.1</code>, <code class="es-code">cap_drop:ALL</code>, <code class="es-code">non-root</code>) and CVSS/CWE mappings below via <code class="es-code">GET /api/cves/labs</code>.</li>
                <li><strong>CLI equivalent:</strong> Run <code class="es-code">node bin/cli.js --cve-lab</code> in your terminal or CI pipeline.</li>
              </ol>
            </div>
          </details>

          <div class="es-alert es-hidden" data-es-role="labs-feedback" role="alert"></div>
        </article>

        <article class="es-card es-hidden" data-es-role="labs-benchmark-card">
          <div class="es-card-header">
            <h3 class="es-card-title">Tri-State CVE Lab Confusion Matrix &amp; S1 PoE L3 Receipt Verification</h3>
            <div class="es-inline-list" data-es-role="labs-benchmark-badges"></div>
          </div>
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">CVE ID</th>
                  <th scope="col">Ecosystem</th>
                  <th scope="col">Check ID</th>
                  <th scope="col">Vulnerable (TP)</th>
                  <th scope="col">Patched (TN)</th>
                  <th scope="col">FP Trap (TN)</th>
                  <th scope="col">S1 Receipt</th>
                  <th scope="col">Verdict</th>
                </tr>
              </thead>
              <tbody data-es-role="labs-benchmark-tbody"></tbody>
            </table>
          </div>
        </article>

        <article class="es-card">
          <div class="es-card-header">
            <h3 class="es-card-title">Registered Tri-State CVE Docker &amp; Emulated Labs</h3>
            <span class="es-pill es-pill--neutral" data-es-role="labs-loaded-pill">Loading...</span>
          </div>
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">CVE ID</th>
                  <th scope="col">Ecosystem</th>
                  <th scope="col">Check Module</th>
                  <th scope="col">CVSS / CWE</th>
                  <th scope="col">Container Security</th>
                  <th scope="col">Title</th>
                </tr>
              </thead>
              <tbody data-es-role="labs-list-tbody"></tbody>
            </table>
          </div>
        </article>
      </section>

      <!-- SECTION 2: SPA & OAST DISCOVERY -->
      <section id="es-subpanel-p0-discovery" class="es-section-panel es-hidden" role="tabpanel" aria-labelledby="es-subtab-btn-p0-discovery">
        <article class="es-card">
          <div class="es-card-header">
            <div>
              <h3 class="es-section-title">SPA Discovery &amp; Multi-Protocol OAST</h3>
              <p class="es-muted">Launch interactive client-side crawling and out-of-band blind vulnerability detection directly from New Scan.</p>
            </div>
            <button type="button" class="es-btn es-btn--primary" data-es-action="configure-p0-scan">🚀 Configure SPA &amp; OAST in New Scan</button>
          </div>
          <details class="es-howto" open>
            <summary class="es-howto-summary">📖 How to Use: SPA Crawler &amp; Multi-Protocol OAST</summary>
            <div class="es-howto-body">
              <p><strong>When to use:</strong> Enable SPA Discovery for React, Next.js, Angular, or Vue apps with client-side routers; enable OAST when testing for blind SSRF, blind XXE, or out-of-band command execution where the server gives no direct HTTP response.</p>
              <ol class="es-howto-steps">
                <li><strong>Open SPA &amp; OAST Controls:</strong> Click <strong>🚀 Configure SPA &amp; OAST in New Scan</strong> above (or go to <strong>Tab 1: New Scan → Advanced Options</strong>).</li>
                <li><strong>Enable SPA Discovery:</strong> Check <code class="es-code">Enable SPA Headless/Static Crawler</code> (<code class="es-code">#opt-spa-crawl</code>) to extract client routes, XHR/fetch endpoints, and DOM XSS sinks.</li>
                <li><strong>Select an OAST Mode:</strong> Leave on <code class="es-code">auto</code> (default — automatically starts <code class="es-code">local-http</code> on localhost/private targets, stays off on public targets unless a Relay URL is set), or explicitly pick <code class="es-code">off</code>, <code class="es-code">local-http</code>, <code class="es-code">local-dns-http</code>, <code class="es-code">interactsh</code>, or <code class="es-code">remote-relay</code> (provide an HTTPS Relay URL in <code class="es-code">#opt-oast-relay</code>).</li>
                <li><strong>CLI equivalent:</strong> <code class="es-code">node bin/cli.js https://target.example --spa --oast-mode local-dns-http</code></li>
              </ol>
            </div>
          </details>
          <div class="es-grid-cards">
            <article class="es-card es-card--subtle">
              <h4 class="es-card-title">🕸️ Headless / Static SPA Crawler (<code class="es-code">--spa</code>)</h4>
              <p class="es-muted">Extracts client-side routes, React/Next.js/Angular/Vue navigation trees, XHR/fetch endpoints, and DOM XSS sinks (<code class="es-code">innerHTML</code>, <code class="es-code">postMessage</code>, <code class="es-code">eval</code>) using Playwright when present or hardened static JS AST analysis fallback.</p>
              <div class="es-inline-list">
                <span class="es-pill es-pill--accent">Control: #opt-spa-crawl</span>
                <span class="es-pill es-pill--success">Zero-Crash Fallback</span>
              </div>
            </article>
            <article class="es-card es-card--subtle">
              <h4 class="es-card-title">📡 Multi-Protocol OAST Callback Engine</h4>
              <p class="es-muted">Detects blind SSRF, blind XXE, and out-of-band command execution across four modes: <code class="es-code">local-http</code>, <code class="es-code">local-dns-http</code>, <code class="es-code">interactsh</code>, and <code class="es-code">remote-relay</code> with token-bound callback verification.</p>
              <div class="es-inline-list">
                <span class="es-pill es-pill--accent">Controls: #opt-oast-mode &amp; #opt-oast-relay</span>
                <span class="es-pill es-pill--info">DNS + HTTP + Relay</span>
              </div>
            </article>
          </div>
        </article>

        <article id="es-oast-workbench-card" class="es-card">
          <div class="es-card-header">
            <div>
              <h3 class="es-card-title">📡 Local OAST Callback Generator &amp; Live Inspector</h3>
              <p class="es-muted">Start a loopback-bound HMAC-authenticated OAST listener (<code class="es-code">127.0.0.1</code>), generate probe callback URLs, verify anti-spoofing, and inspect verified incoming callbacks.</p>
            </div>
            <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="oast-wb-refresh">🔄 Refresh Hits</button>
          </div>

          <div id="es-oast-wb-status" class="es-rotation-bar" data-es-role="oast-wb-status">
            <div class="es-rotation-metrics">
              <div class="es-rotation-metric">
                <span class="es-rotation-label">Listener State</span>
                <span class="es-rotation-value"><span class="es-pill es-pill--neutral">Stopped</span></span>
              </div>
              <div class="es-rotation-metric">
                <span class="es-rotation-label">HTTP Listener</span>
                <code class="es-code">Not listening</code>
              </div>
              <div class="es-rotation-metric">
                <span class="es-rotation-label">Issued Probes</span>
                <span class="es-rotation-value">0</span>
              </div>
              <div class="es-rotation-metric">
                <span class="es-rotation-label">Verified Callbacks</span>
                <span class="es-rotation-value">0</span>
              </div>
            </div>
          </div>

          <div class="es-form-row">
            <div class="es-field">
              <label class="es-label" for="es-oast-wb-mode">Listener Mode</label>
              <select id="es-oast-wb-mode" class="es-select">
                <option value="local-http">local-http (Loopback HTTP Callback Listener)</option>
                <option value="local-dns-http">local-dns-http (Loopback UDP DNS + HTTP Listener)</option>
              </select>
            </div>
            <div class="es-field">
              <label class="es-label" for="es-oast-wb-check">Probe Check / Label (Optional)</label>
              <input type="text" id="es-oast-wb-check" class="es-input" autocomplete="off" placeholder="e.g. ssrf-manual-probe">
            </div>
          </div>

          <div class="es-form-row">
            <div class="es-field">
              <label class="es-label" for="es-oast-wb-param">Tested Parameter Label (Optional)</label>
              <input type="text" id="es-oast-wb-param" class="es-input" autocomplete="off" placeholder="e.g. webhookUrl">
            </div>
            <div class="es-field">
              <span class="es-label">Workbench Controls</span>
              <div class="es-card-actions">
                <button type="button" class="es-btn es-btn--primary es-btn--compact" data-es-action="oast-wb-start">▶️ Start Local Listener</button>
                <button type="button" class="es-btn es-btn--danger es-btn--compact" data-es-action="oast-wb-stop">⏹️ Stop Listener</button>
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="oast-wb-probe">🔑 Generate Callback URL</button>
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="oast-wb-selftest">🧪 Run Loopback Self-Test</button>
              </div>
            </div>
          </div>

          <div id="es-oast-wb-feedback" class="es-alert es-hidden" data-es-role="oast-wb-feedback" role="status"></div>

          <div id="es-oast-wb-generated-probe" class="es-oast-probe-box es-hidden" data-es-role="oast-wb-generated-probe"></div>

          <div id="es-oast-wb-selftest-result" class="es-alert es-hidden" data-es-role="oast-wb-selftest-result" role="status"></div>

          <div class="es-stack">
            <div class="es-stack">
              <h4 class="es-card-title">🔑 Issued Probes</h4>
              <div class="es-table-wrap">
                <table class="es-table">
                  <thead>
                    <tr>
                      <th>Token ID</th>
                      <th>Masked HMAC</th>
                      <th>Label / Param</th>
                      <th>Hits</th>
                      <th>Expiry</th>
                    </tr>
                  </thead>
                  <tbody id="es-oast-wb-probes-body" data-es-role="oast-wb-probes-body">
                    <tr><td colspan="5">Start the local listener and generate a callback URL to issue probes.</td></tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div class="es-stack">
              <h4 class="es-card-title">📥 Verified Incoming Callbacks</h4>
              <div class="es-table-wrap">
                <table class="es-table">
                  <thead>
                    <tr>
                      <th>Protocol</th>
                      <th>Method / Type</th>
                      <th>Masked Path / QNAME</th>
                      <th>Source IP</th>
                      <th>User-Agent</th>
                      <th>Body Preview</th>
                      <th>Timestamp</th>
                    </tr>
                  </thead>
                  <tbody id="es-oast-wb-hits-body" data-es-role="oast-wb-hits-body">
                    <tr><td colspan="7">No verified incoming callbacks recorded yet.</td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </article>
      </section>

      <!-- SECTION 3: SBOM & CI GATE -->
      <section id="es-subpanel-p1-sbom-ci" class="es-section-panel es-hidden" role="tabpanel" aria-labelledby="es-subtab-btn-p1-sbom-ci">
        <div class="es-grid-two">
          <!-- SBOM + DAST Correlator -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">📦 CycloneDX SBOM + DAST Reachability Correlator</h3>
                <p class="es-muted">Correlate CycloneDX JSON against live DAST signals (<code class="es-code">POST /api/sbom/correlate</code>). 2 MiB size limit.</p>
              </div>
              <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="load-sample-sbom">Load Sample CycloneDX SBOM</button>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: CycloneDX SBOM + DAST Correlator</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Combines your static package inventory (CycloneDX SBOM) with observed live DAST stacks to separate <em>Reachable Confirmed</em> CVEs from unexposed libraries.</p>
                <ol class="es-howto-steps">
                  <li><strong>Try it instantly:</strong> Click <strong>Load Sample CycloneDX SBOM</strong> to load a Django 5.2.16 + Next.js 15.1.0 example, or upload your own <code class="es-code">bom.json</code> (max 2 MiB).</li>
                  <li><strong>Add live stacks:</strong> Optionally enter stacks observed during scanning (e.g. <code class="es-code">django,nextjs</code>) so matching CVEs upgrade to <em>Reachable Confirmed</em>.</li>
                  <li><strong>Correlate:</strong> Click <strong>🔍 Correlate SBOM</strong>. CLI equivalent: <code class="es-code">node bin/cli.js --repo . --json</code> or <code class="es-code">--sbom bom.json</code>.</li>
                </ol>
              </div>
            </details>
            <form class="es-form" data-es-form="sbom" novalidate>
              <div class="es-field">
                <label class="es-label" for="es-sbom-file">Upload CycloneDX JSON File (Optional, max 2 MiB)</label>
                <input type="file" id="es-sbom-file" class="es-file-input" accept=".json,application/json">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-sbom-stacks">Observed DAST Stacks (comma-separated, optional)</label>
                <input type="text" id="es-sbom-stacks" class="es-input" autocomplete="off" placeholder="e.g. django,nextjs">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-sbom-json">CycloneDX SBOM JSON</label>
                <textarea id="es-sbom-json" class="es-textarea es-textarea--mono" rows="7" aria-describedby="es-sbom-error" placeholder='{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"django","version":"5.2.16","purl":"pkg:pypi/django@5.2.16"}]}'></textarea>
              </div>
              <div id="es-sbom-error" class="es-alert es-hidden" data-es-role="sbom-error" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">🔍 Correlate SBOM</button>
              </div>
            </form>
            <div class="es-stack es-hidden" data-es-role="sbom-results"></div>
          </article>

          <!-- CI Baseline Diff & PR Gate -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">🚦 CI Baseline Diff &amp; PR Comment Gate</h3>
                <p class="es-muted">Evaluate baseline vs. current findings and preview PR gate Markdown (<code class="es-code">POST /api/ci/diff</code>).</p>
              </div>
              <div class="es-card-actions">
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="ci-load-latest-scan">📥 Load From Latest Scan</button>
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="load-sample-diff">Load Sample Diff</button>
              </div>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: CI Baseline Diff &amp; PR Comment Gate</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Compares a previous baseline scan against a new PR/branch scan so CI pipelines only fail when <em>newly introduced</em> vulnerabilities exceed your severity threshold. Active <strong>Findings Triage</strong> suppressions (<code class="es-code">accepted_risk</code> / <code class="es-code">false_positive</code>) are automatically honored by <code class="es-code">POST /api/ci/diff</code>.</p>
                <ol class="es-howto-steps">
                  <li><strong>Load inputs:</strong> Click <strong>📥 Load From Latest Scan</strong> to pull your latest scan (and previous scan as baseline if 2+ scans exist) from history, click <strong>Load Sample Diff</strong>, or paste JSON directly.</li>
                  <li><strong>Choose gate threshold:</strong> Select <code class="es-code">HIGH and above</code> (default) or <code class="es-code">CRITICAL only</code>, then click <strong>⚖️ Evaluate CI Gate &amp; PR Diff</strong>.</li>
                  <li><strong>Use in CI/CD:</strong> Copy the generated Markdown PR comment, or run <code class="es-code">node bin/cli.js https://staging.app --baseline base.json --fail-on-new high --pr-comment pr.md</code>.</li>
                </ol>
              </div>
            </details>
            <p class="es-help">Active Findings Triage suppressions (<code class="es-code">accepted_risk</code> / <code class="es-code">false_positive</code>) are automatically honored by <code class="es-code">POST /api/ci/diff</code>; expired exceptions automatically re-block.</p>
            <form class="es-form" data-es-form="ci-diff" novalidate>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-ci-threshold">Fail-On-New Severity Threshold</label>
                  <select id="es-ci-threshold" class="es-select">
                    <option value="critical">CRITICAL only</option>
                    <option value="high" selected>HIGH and above</option>
                    <option value="medium">MEDIUM and above</option>
                    <option value="low">LOW and above</option>
                    <option value="any">Any actionable finding</option>
                    <option value="none">Report only (never fail)</option>
                  </select>
                </div>
                <div class="es-field">
                  <label class="es-checkbox-label" for="es-ci-include-suspicious">
                    <input type="checkbox" id="es-ci-include-suspicious">
                    <span>Block on SUSPICIOUS findings</span>
                  </label>
                </div>
              </div>
              <div class="es-field">
                <label class="es-label" for="es-ci-baseline">Baseline Findings JSON</label>
                <textarea id="es-ci-baseline" class="es-textarea es-textarea--mono" rows="4" aria-describedby="es-ci-error" placeholder='[{"checkId":"security-headers","status":"VULNERABLE","severity":"MEDIUM","target":"https://app.example.com/"}]'></textarea>
              </div>
              <div class="es-field">
                <label class="es-label" for="es-ci-current">Current Findings JSON</label>
                <textarea id="es-ci-current" class="es-textarea es-textarea--mono" rows="4" aria-describedby="es-ci-error" placeholder='[{"checkId":"cve-nextjs-react","status":"VULNERABLE","severity":"CRITICAL","target":"https://app.example.com/admin"}]'></textarea>
              </div>
              <div id="es-ci-error" class="es-alert es-hidden" data-es-role="ci-error" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">⚖️ Evaluate CI Gate &amp; PR Diff</button>
              </div>
            </form>
            <div class="es-stack es-hidden" data-es-role="ci-results"></div>
          </article>
        </div>
      </section>

      <!-- SECTION 4: YAML TEMPLATES & ISSUE SYNC -->
      <section id="es-subpanel-p2-templates-sync" class="es-section-panel es-hidden" role="tabpanel" aria-labelledby="es-subtab-btn-p2-templates-sync">
        <div class="es-grid-two">
          <!-- Nuclei-v3 YAML Template Runner -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">🧩 Nuclei-v3 YAML Template Runner</h3>
                <p class="es-muted">Execute safe declarative HTTP YAML templates (<code class="es-code">POST /api/templates/run</code>).</p>
              </div>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: Nuclei-v3 YAML Template Runner</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Runs declarative Nuclei-v3 HTTP templates with built-in Soft-404 suppression, ReDoS guardrails, and SSRF protection (no shell execution allowed).</p>
                <ol class="es-howto-steps">
                  <li><strong>Enter Target URL:</strong> Type an authorized target (check <em>Allow Authorized Internal / Private Targets</em> for localhost or RFC1918 labs).</li>
                  <li><strong>Pick or edit YAML:</strong> Select one of the 7 curated <code class="es-code">templates/*.yaml</code> checks (e.g. Django 2026 or Next.js CVE-2025-29927) or paste your own safe HTTP template.</li>
                  <li><strong>Execute:</strong> Click <strong>▶️ Run YAML Template</strong> to view matched findings and extracted evidence.</li>
                </ol>
              </div>
            </details>
            <form class="es-form" data-es-form="template-run" novalidate>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-tpl-target">Target URL</label>
                  <input type="url" id="es-tpl-target" class="es-input" inputmode="url" autocomplete="off" spellcheck="false" aria-describedby="es-tpl-error" placeholder="https://example.com" required>
                </div>
                <div class="es-field">
                  <label class="es-label" for="es-tpl-preset">Curated Template (<code class="es-code">templates/*.yaml</code>)</label>
                  <select id="es-tpl-preset" class="es-select">
                    ${templateOptionsHtml}
                  </select>
                </div>
              </div>
              <label class="es-checkbox-label" for="es-tpl-allow-private">
                <input type="checkbox" id="es-tpl-allow-private">
                <span>Allow Authorized Internal / Private Targets</span>
              </label>
              <div class="es-field">
                <label class="es-label" for="es-tpl-yaml">Template YAML Definition</label>
                <textarea id="es-tpl-yaml" class="es-textarea es-textarea--mono" rows="8" aria-describedby="es-tpl-error">${escapeHtml(CURATED_YAML_TEMPLATES['cve-2025-29927-template'])}</textarea>
              </div>
              <div id="es-tpl-error" class="es-alert es-hidden" data-es-role="tpl-error" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">▶️ Run YAML Template</button>
              </div>
            </form>
            <div class="es-stack es-hidden" data-es-role="tpl-results"></div>
          </article>

          <!-- Bidirectional Issue Tracker Sync -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">🔄 Bidirectional Issue Tracker Sync</h3>
                <p class="es-muted">Create, update, deduplicate, and auto-close verified findings (<code class="es-code">POST /api/issues/sync</code>).</p>
              </div>
              <div class="es-card-actions">
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="issues-load-latest-scan">📥 Load From Latest Scan</button>
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="load-sample-issues">Load Sample Findings</button>
              </div>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: Bidirectional Issue Tracker Sync</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Automatically creates tickets for new findings, deduplicates existing issues by fingerprint, and auto-closes tickets once a re-scan confirms the fix.</p>
                <ol class="es-howto-steps">
                  <li><strong>Load actionable findings:</strong> Click <strong>📥 Load From Latest Scan</strong> to pull actionable (<code class="es-code">VULNERABLE</code> / <code class="es-code">SUSPICIOUS</code>) findings from your latest scan, or click <strong>Load Sample Findings</strong> with <strong>Dry-Run Preview Mode</strong> checked (default).</li>
                  <li><strong>Connect a tracker:</strong> Pick GitHub (<code class="es-code">owner/repo</code>), Jira (project key + base URL + account email), or Linear (Team ID) and paste your PAT/API token (cleared on submit, never saved in browser storage).</li>
                  <li><strong>Sync:</strong> Uncheck Dry-Run only when ready to create/close live tickets. CLI: <code class="es-code">node bin/cli.js --sync-issues github --dry-run</code>.</li>
                </ol>
              </div>
            </details>
            <form class="es-form" data-es-form="issue-sync" novalidate>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-issue-provider">Tracker Provider</label>
                  <select id="es-issue-provider" class="es-select">
                    <option value="github" selected>GitHub Issues</option>
                    <option value="jira">Jira Cloud / Server</option>
                    <option value="linear">Linear GraphQL</option>
                  </select>
                </div>
                <div class="es-field">
                  <label class="es-label" for="es-issue-project">Project / Repository (<code class="es-code">owner/repo</code>, Jira Key, or Team ID)</label>
                  <input type="text" id="es-issue-project" class="es-input" autocomplete="off" aria-describedby="es-issue-error" placeholder="acme-org/web-app">
                </div>
              </div>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-issue-endpoint">API Endpoint URL (Required for Jira, optional for GitHub/Linear)</label>
                  <input type="url" id="es-issue-endpoint" class="es-input" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://api.github.com">
                </div>
                <div class="es-field es-hidden" data-es-role="issue-email-wrap">
                  <label class="es-label" for="es-issue-email">Jira Account Email</label>
                  <input type="email" id="es-issue-email" class="es-input" inputmode="email" autocomplete="off" placeholder="secops@example.com">
                </div>
              </div>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-issue-token">API Token (Sent once, never stored, cleared on submit)</label>
                  <input type="password" id="es-issue-token" class="es-input" autocomplete="off" aria-describedby="es-issue-error" placeholder="Enter tracker PAT / API token">
                </div>
                <div class="es-field">
                  <label class="es-label" for="es-issue-min-sev">Minimum Severity</label>
                  <select id="es-issue-min-sev" class="es-select">
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM" selected>MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
              </div>
              <label class="es-checkbox-label" for="es-issue-dry-run">
                <input type="checkbox" id="es-issue-dry-run" checked>
                <span>Dry-Run Preview Mode (recommended — previews create/update/close plan without mutating tracker)</span>
              </label>
              <div class="es-field">
                <label class="es-label" for="es-issue-findings">Findings JSON Array</label>
                <textarea id="es-issue-findings" class="es-textarea es-textarea--mono" rows="4" aria-describedby="es-issue-error">${escapeHtml(JSON.stringify(SAMPLE_ISSUE_FINDINGS, null, 2))}</textarea>
              </div>
              <div id="es-issue-error" class="es-alert es-hidden" data-es-role="issue-error" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">🔄 Sync Issue Tracker</button>
              </div>
            </form>
            <div class="es-stack es-hidden" data-es-role="issue-results"></div>
          </article>
        </div>
      </section>

      <!-- SECTION 5: ENTERPRISE OPS -->
      <section id="es-subpanel-p3-enterprise" class="es-section-panel es-hidden" role="tabpanel" aria-labelledby="es-subtab-btn-p3-enterprise">
        <div class="es-grid-two">
          <!-- Multi-Tenant RBAC Principal & Login -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">👤 Multi-Tenant RBAC Principal &amp; Session</h3>
                <p class="es-muted">Token stays in module memory only (<code class="es-code">GET /api/auth/me</code>, <code class="es-code">POST /api/auth/login</code>).</p>
              </div>
              <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="refresh-p3">🔄 Refresh Status</button>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: Multi-Tenant RBAC (Docker &amp; Local Setup)</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Protects all API routes with tenant-isolated role permissions (<code class="es-code">admin</code>, <code class="es-code">analyst</code>, <code class="es-code">viewer</code>, <code class="es-code">runner</code>) and signed HMAC bearer tokens kept strictly in page memory.</p>
                <ol class="es-howto-steps">
                  <li><strong>Local single-user mode (default):</strong> Works immediately without login when <code class="es-code">SECSCAN_AUTH_ENABLED=0</code>.</li>
                  <li><strong>Enable in Docker (<code class="es-code">.env</code> + <code class="es-code">docker-compose.yml</code>):</strong> Set <code class="es-code">SECSCAN_AUTH_ENABLED=1</code>, <code class="es-code">SECSCAN_TOKEN_SECRET</code> (16+ chars), <code class="es-code">SECSCAN_ADMIN_EMAIL</code>, and <code class="es-code">SECSCAN_ADMIN_PASSWORD</code>, then restart (<code class="es-code">docker compose up -d --build</code>).</li>
                  <li><strong>Sign in here:</strong> Enter your email, tenant (default: <code class="es-code">default</code>), and password to attach an in-memory bearer session.</li>
                </ol>
              </div>
            </details>
            <div class="es-alert es-alert--info" data-es-role="auth-status-box">Checking current RBAC principal...</div>
            <form class="es-form" data-es-form="rbac-login" novalidate>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-auth-email">User Email or ID</label>
                  <input type="text" id="es-auth-email" class="es-input" autocomplete="off" placeholder="admin@tenant.example">
                </div>
                <div class="es-field">
                  <label class="es-label" for="es-auth-tenant">Tenant ID (Optional)</label>
                  <input type="text" id="es-auth-tenant" class="es-input" autocomplete="off" placeholder="default">
                </div>
              </div>
              <div class="es-field">
                <label class="es-label" for="es-auth-password">Password (Cleared immediately on submit)</label>
                <input type="password" id="es-auth-password" class="es-input" autocomplete="off" placeholder="Enter RBAC password">
              </div>
              <div class="es-alert es-hidden" data-es-role="auth-error" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">🔐 Sign In (In-Memory Token)</button>
                <button type="button" class="es-btn es-btn--secondary" data-es-action="auth-logout">Clear Memory Token</button>
              </div>
            </form>
          </article>

          <!-- AES-256-GCM Secret Vault & Key Rotation -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">🗝️ AES-256-GCM Secret Vault &amp; Zero-Downtime Key Rotation</h3>
                <p class="es-muted">Masked previews only (<code class="es-code">/api/vault/secrets</code>, <code class="es-code">/api/vault/status</code>, <code class="es-code">/api/vault/reencrypt</code>).</p>
              </div>
              <div class="es-card-actions">
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="refresh-vault">🔄 Refresh Vault</button>
                <button type="button" class="es-btn es-btn--primary es-btn--compact" data-es-action="vault-reencrypt">🔁 Re-Encrypt All Under Current Key</button>
              </div>
            </div>

            <div class="es-rotation-bar" data-es-role="vault-rotation-status" aria-live="polite">
              <div class="es-rotation-metrics">
                <div class="es-rotation-metric">
                  <span class="es-rotation-label">Active Key ID</span>
                  <span class="es-rotation-value"><code class="es-code">—</code></span>
                </div>
                <div class="es-rotation-metric">
                  <span class="es-rotation-label">Previous Keys Loaded</span>
                  <span class="es-rotation-value">0</span>
                </div>
                <div class="es-rotation-metric">
                  <span class="es-rotation-label">Vault Secrets (Current / Stale)</span>
                  <span class="es-rotation-value">0 / 0</span>
                </div>
                <div class="es-rotation-metric">
                  <span class="es-rotation-label">Encrypted System Variables (Current / Stale)</span>
                  <span class="es-rotation-value">0 / 0</span>
                </div>
              </div>
              <span class="es-pill es-pill--neutral">Checking Key Status...</span>
            </div>

            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: AES-256-GCM Secret Vault (Docker &amp; Local Setup)</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Encrypts scan credentials, tracker PATs, and OAST tokens using AES-256-GCM with per-tenant AAD binding and per-record <code class="es-code">kdfSalt</code>. Raw values are never echoed back to the browser — only masked previews.</p>
                <ol class="es-howto-steps">
                  <li><strong>Configure master key:</strong> Add <code class="es-code">SECSCAN_VAULT_KEY=your-32-char-random-key</code> in <code class="es-code">.env</code> (read automatically by <code class="es-code">docker-compose.yml</code>) or set <code class="es-code">$env:SECSCAN_VAULT_KEY="..."</code> before <code class="es-code">npm run ui</code>.</li>
                  <li><strong>Store or update:</strong> Enter a key name (e.g. <code class="es-code">github_sync_token</code>) and secret value, then click <strong>💾 Store / Update Secret</strong>.</li>
                  <li><strong>Audit or delete:</strong> Review <code class="es-code">Key ID</code> and rotation state below or remove obsolete keys in one click.</li>
                </ol>
              </div>
            </details>

            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Rotate SECSCAN_VAULT_KEY Safely (Zero Downtime)</summary>
              <div class="es-howto-body">
                <p><strong>Zero-Downtime Keyring Rotation:</strong> Rotate master keys across <code class="es-code">vault.enc.json</code> and encrypted <code class="es-code">system-variables.json</code> without service interruption using <code class="es-code">.env</code> and <code class="es-code">docker-compose.yml</code>:</p>
                <ol class="es-howto-steps">
                  <li><strong>Step 1 — Keep the old key readable:</strong> In <code class="es-code">.env</code> (passed into <code class="es-code">docker-compose.yml</code>), move your existing key into <code class="es-code">SECSCAN_VAULT_PREVIOUS_KEYS=&lt;old-key&gt;</code> (comma/newline-separated if multiple) and set <code class="es-code">SECSCAN_VAULT_KEY=&lt;new-key&gt;</code>, then restart (<code class="es-code">docker compose up -d</code>).</li>
                  <li><strong>Step 2 — Re-encrypt all records:</strong> Click <strong>🔁 Re-Encrypt All Under Current Key</strong> above (<code class="es-code">POST /api/vault/reencrypt</code>) or run <code class="es-code">node bin/cli.js --vault-rotate</code> (in Docker: <code class="es-code">docker compose exec secscan node bin/cli.js --vault-rotate</code>).</li>
                  <li><strong>Step 3 — Retire previous keys:</strong> Confirm the Status Bar above shows <code class="es-code">0</code> stale secrets and <code class="es-code">0</code> stale system variables (<code class="es-code">✅ Ready to Retire Previous Keys</code>), then remove <code class="es-code">SECSCAN_VAULT_PREVIOUS_KEYS</code> from <code class="es-code">.env</code> and restart.</li>
                </ol>
              </div>
            </details>

            <form class="es-form" data-es-form="vault-set" novalidate>
              <div class="es-form-row">
                <div class="es-field">
                  <label class="es-label" for="es-vault-name">Secret Key Name</label>
                  <input type="text" id="es-vault-name" class="es-input" autocomplete="off" placeholder="e.g. github_sync_token">
                </div>
                <div class="es-field">
                  <label class="es-label" for="es-vault-value">Secret Value (Encrypted, cleared on submit)</label>
                  <input type="password" id="es-vault-value" class="es-input" autocomplete="off" placeholder="Enter secret value">
                </div>
              </div>
              <div class="es-alert es-hidden" data-es-role="vault-feedback" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">💾 Store / Update Secret</button>
              </div>
            </form>
            <div class="es-table-wrap">
              <table class="es-table">
                <thead>
                  <tr>
                    <th scope="col">Secret Name</th>
                    <th scope="col">Masked Preview</th>
                    <th scope="col">Key ID</th>
                    <th scope="col">Rotation Status</th>
                    <th scope="col">Updated</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody data-es-role="vault-tbody"></tbody>
              </table>
            </div>
          </article>
        </div>

        <!-- Findings Triage & Risk Acceptance Manager -->
        <article class="es-card">
          <div class="es-card-header">
            <div>
              <h3 class="es-card-title">🏷️ Findings Triage &amp; Risk Acceptance Manager</h3>
              <p class="es-muted">Persistently suppress accepted risks or false positives with optional expiry auto-reactivation (<code class="es-code">GET/POST/DELETE /api/findings/triage</code>).</p>
            </div>
            <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="refresh-triage">🔄 Refresh Triage</button>
          </div>
          <details class="es-howto">
            <summary class="es-howto-summary">📖 How to Use: Findings Triage &amp; Risk Acceptance</summary>
            <div class="es-howto-body">
              <p><strong>What it does:</strong> Persists tenant-isolated finding triage states (<code class="es-code">open</code>, <code class="es-code">in_progress</code>, <code class="es-code">accepted_risk</code>, <code class="es-code">false_positive</code>, <code class="es-code">fixed</code>) across scans and automatically integrates with <strong>CI PR Gate</strong> (<code class="es-code">POST /api/ci/diff</code>) and <strong>Executive Board Reports</strong> (<code class="es-code">GET /api/reports/executive</code>).</p>
              <ol class="es-howto-steps">
                <li><strong>Identify a finding:</strong> Enter an existing finding Fingerprint (e.g. <code class="es-code">trg_...</code>) or specify both Check ID (<code class="es-code">cors</code>) and Target URL (<code class="es-code">https://app.example.com/api</code>) to compute a deterministic cross-scan fingerprint.</li>
                <li><strong>Set status &amp; justification:</strong> Choose <code class="es-code">accepted_risk</code> or <code class="es-code">false_positive</code> (justification required, minimum 3 characters) to suppress the finding from CI Gate blocking, or use <code class="es-code">in_progress</code> / <code class="es-code">fixed</code> / <code class="es-code">open</code> for tracking.</li>
                <li><strong>Time-bound risk acceptance:</strong> Optionally set an Expiry Date. Once expired, <code class="es-code">activeSuppression</code> automatically turns off so CI Gates re-block and findings re-activate without manual cleanup.</li>
              </ol>
            </div>
          </details>
          <form class="es-form" data-es-form="findings-triage" novalidate>
            <div class="es-form-row">
              <div class="es-field">
                <label class="es-label" for="es-triage-fingerprint">Finding Fingerprint (Optional if Check ID / Target set)</label>
                <input type="text" id="es-triage-fingerprint" class="es-input" autocomplete="off" spellcheck="false" aria-describedby="es-triage-error" placeholder="e.g. trg_a1b2c3d4e5f6...">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-triage-check">Check ID</label>
                <input type="text" id="es-triage-check" class="es-input" autocomplete="off" spellcheck="false" aria-describedby="es-triage-error" placeholder="e.g. cors or cve-nextjs-react">
              </div>
            </div>
            <div class="es-form-row">
              <div class="es-field">
                <label class="es-label" for="es-triage-target">Target URL</label>
                <input type="url" id="es-triage-target" class="es-input" inputmode="url" autocomplete="off" spellcheck="false" aria-describedby="es-triage-error" placeholder="https://app.example.com/admin">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-triage-status">Triage Status</label>
                <select id="es-triage-status" class="es-select">
                  <option value="accepted_risk" selected>accepted_risk (Suppresses CI Gate)</option>
                  <option value="false_positive">false_positive (Suppresses CI Gate &amp; Executive Reports)</option>
                  <option value="in_progress">in_progress (Tracking Only)</option>
                  <option value="fixed">fixed (Resolved)</option>
                  <option value="open">open (Active / Re-activated)</option>
                </select>
              </div>
            </div>
            <div class="es-form-row">
              <div class="es-field">
                <label class="es-label" for="es-triage-reason">Reason / Justification (Required for suppressions)</label>
                <input type="text" id="es-triage-reason" class="es-input" autocomplete="off" aria-describedby="es-triage-error" placeholder="e.g. Mitigated behind mTLS WAF policy; scheduled Q2 fix">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-triage-expires">Optional Expiry Date (UTC Auto-Reactivation)</label>
                <input type="datetime-local" id="es-triage-expires" class="es-input" aria-describedby="es-triage-error">
              </div>
            </div>
            <div id="es-triage-error" class="es-alert es-hidden" data-es-role="triage-feedback" role="alert"></div>
            <div class="es-card-actions">
              <button type="submit" class="es-btn es-btn--primary">💾 Save Triage Rule</button>
            </div>
          </form>
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">Fingerprint</th>
                  <th scope="col">Check / Target</th>
                  <th scope="col">Status</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Expires</th>
                  <th scope="col">Active Suppression</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody data-es-role="triage-tbody"></tbody>
            </table>
          </div>
        </article>

        <!-- Outbound VPC Runner Fleet -->
        <article class="es-card">
          <div class="es-card-header">
            <div>
              <h3 class="es-card-title">🛰️ Outbound VPC Runner Fleet &amp; Job Queue</h3>
              <p class="es-muted">Dispatch tenant-isolated scans to outbound HMAC-signed VPC runners (<code class="es-code">/api/runners</code>, <code class="es-code">/api/runners/jobs</code>).</p>
            </div>
            <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="refresh-runners">🔄 Refresh Fleet</button>
          </div>
          <details class="es-howto">
            <summary class="es-howto-summary">📖 How to Use: Outbound VPC Runner Fleet</summary>
            <div class="es-howto-body">
              <p><strong>What it does:</strong> Scans private internal/VPC applications without opening inbound firewall ports. Remote runners poll this server outbound over HTTPS with HMAC-SHA256 nonce-signed requests.</p>
              <ol class="es-howto-steps">
                <li><strong>Register &amp; start a runner inside your VPC:</strong> Register via <code class="es-code">POST /api/runners/register</code>, export <code class="es-code">SECSCAN_RUNNER_ID</code> &amp; <code class="es-code">SECSCAN_RUNNER_SECRET</code>, and run <code class="es-code">node bin/cli.js --runner-agent https://your-secscan-host</code>.</li>
                <li><strong>Enqueue a job here:</strong> Enter the internal target URL, optional label tags (e.g. <code class="es-code">vpc-prod</code>), check <em>Allow Private RFC1918 Targets</em>, and click <strong>📤 Enqueue VPC Runner Job</strong>.</li>
                <li><strong>Track execution:</strong> Watch active runners and leased job status update in the two fleet tables below.</li>
              </ol>
            </div>
          </details>
          <form class="es-form" data-es-form="runner-enqueue" novalidate>
            <div class="es-form-row">
              <div class="es-field">
                <label class="es-label" for="es-runner-target">Job Target URL</label>
                <input type="url" id="es-runner-target" class="es-input" inputmode="url" autocomplete="off" spellcheck="false" placeholder="https://app.internal.example">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-runner-profile">Scan Profile</label>
                <select id="es-runner-profile" class="es-select">
                  <option value="smart" selected>smart</option>
                  <option value="quick">quick</option>
                  <option value="full">full</option>
                  <option value="api">api</option>
                  <option value="modern">modern</option>
                </select>
              </div>
            </div>
            <div class="es-form-row">
              <div class="es-field">
                <label class="es-label" for="es-runner-labels">Required Runner Labels (comma-separated, optional)</label>
                <input type="text" id="es-runner-labels" class="es-input" autocomplete="off" placeholder="vpc-prod,us-east-1">
              </div>
              <div class="es-field">
                <label class="es-checkbox-label" for="es-runner-allow-private">
                  <input type="checkbox" id="es-runner-allow-private">
                  <span>Allow Private RFC1918 Targets on VPC Runner</span>
                </label>
              </div>
            </div>
            <div class="es-alert es-hidden" data-es-role="runner-feedback" role="alert"></div>
            <div class="es-card-actions">
              <button type="submit" class="es-btn es-btn--primary">📤 Enqueue VPC Runner Job</button>
            </div>
          </form>
          <div class="es-grid-two">
            <div class="es-table-wrap">
              <table class="es-table">
                <thead>
                  <tr>
                    <th scope="col">Runner ID</th>
                    <th scope="col">Name</th>
                    <th scope="col">Labels</th>
                    <th scope="col">Last Seen</th>
                  </tr>
                </thead>
                <tbody data-es-role="runners-tbody"></tbody>
              </table>
            </div>
            <div class="es-table-wrap">
              <table class="es-table">
                <thead>
                  <tr>
                    <th scope="col">Job ID</th>
                    <th scope="col">Target</th>
                    <th scope="col">Status</th>
                    <th scope="col">Leased By</th>
                  </tr>
                </thead>
                <tbody data-es-role="runner-jobs-tbody"></tbody>
              </table>
            </div>
          </div>
        </article>

        <div class="es-grid-two">
          <!-- EASM Drift Monitor -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">🌍 EASM Attack Surface Drift Monitor</h3>
                <p class="es-muted">Detect new/removed hosts, exposed ports, and TLS changes (<code class="es-code">POST /api/easm/diff</code>).</p>
              </div>
              <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="load-sample-easm">Load Sample Drift</button>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: EASM Attack Surface Drift Monitor</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Compares two external asset snapshots to flag newly exposed subdomains, unexpected open ports, and TLS certificate or expiry changes.</p>
                <ol class="es-howto-steps">
                  <li><strong>Test with sample data:</strong> Click <strong>Load Sample Drift</strong>, then click <strong>📡 Analyze EASM Drift</strong> to inspect new/removed host and port badges.</li>
                  <li><strong>Run live discovery via CLI:</strong> Execute <code class="es-code">node bin/cli.js --easm example.com</code> to passively enumerate CT logs and track drift over time.</li>
                </ol>
              </div>
            </details>
            <form class="es-form" data-es-form="easm-diff" novalidate>
              <div class="es-field">
                <label class="es-label" for="es-easm-domain">Root Public Domain</label>
                <input type="text" id="es-easm-domain" class="es-input" autocomplete="off" spellcheck="false" value="example.com" placeholder="example.com">
              </div>
              <div class="es-field">
                <label class="es-label" for="es-easm-baseline">Baseline Asset Inventory JSON (Optional)</label>
                <textarea id="es-easm-baseline" class="es-textarea es-textarea--mono" rows="4"></textarea>
              </div>
              <div class="es-field">
                <label class="es-label" for="es-easm-current">Current Asset Inventory JSON</label>
                <textarea id="es-easm-current" class="es-textarea es-textarea--mono" rows="4"></textarea>
              </div>
              <div class="es-alert es-hidden" data-es-role="easm-error" role="alert"></div>
              <div class="es-card-actions">
                <button type="submit" class="es-btn es-btn--primary">📡 Analyze EASM Drift</button>
              </div>
            </form>
            <div class="es-stack es-hidden" data-es-role="easm-results"></div>
          </article>

          <!-- Executive Board Report -->
          <article class="es-card">
            <div class="es-card-header">
              <div>
                <h3 class="es-card-title">📊 Executive Board &amp; Compliance Report</h3>
                <p class="es-muted">Live security grade, trend, SLA compliance, MTTR &amp; 5-framework readiness (<code class="es-code">/api/reports/executive</code>).</p>
              </div>
              <div class="es-card-actions">
                <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="refresh-exec">🔄 Refresh</button>
                <a
                  href="/api/reports/executive?format=html"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="es-btn es-btn--primary es-btn--compact"
                  data-es-role="exec-html-link"
                >📄 Open HTML Board Report</a>
              </div>
            </div>
            <details class="es-howto">
              <summary class="es-howto-summary">📖 How to Use: Executive Board &amp; Compliance Report</summary>
              <div class="es-howto-body">
                <p><strong>What it does:</strong> Aggregates your scan history and active triage rules into board-ready KPIs: overall Security Grade (A+–F), Risk Trend, SLA breach rate, Mean Time to Resolve (MTTR), Accepted Risk / False Positive exclusions, and 5-framework readiness (PCI-DSS v4.0, ISO 27001:2022, SOC 2, HIPAA, NIST SP 800-53).</p>
                <ol class="es-howto-steps">
                  <li><strong>View live metrics:</strong> Click <strong>🔄 Refresh</strong> after completing scans or updating triage rules to recalculate grades and SLA compliance.</li>
                  <li><strong>Export PDF / Share with leadership:</strong> Click <strong>📄 Open HTML Board Report</strong> and press <code class="es-code">Ctrl + P</code> → <em>Save as PDF</em>, or generate via CLI: <code class="es-code">node bin/cli.js --executive-report board.html</code>.</li>
                </ol>
              </div>
            </details>
            <div class="es-alert es-hidden" data-es-role="exec-error" role="alert"></div>
            <div class="es-stack" data-es-role="exec-results">
              <p class="es-muted">Click Refresh or switch to this tab to load live executive metrics.</p>
            </div>
          </article>
        </div>

        <!-- Domain Verification, API Keys, Users & Audit Log -->
        <article class="es-card" data-es-role="admin-access-card" data-require-any-perm="targets:verify,apikeys:manage,users:manage,audit:read">
          <div class="es-card-header">
            <div>
              <h3 class="es-card-title">🛡️ Domain Verification, API Keys, Users &amp; Audit Log</h3>
              <p class="es-muted">Manage target ownership proofs (<code class="es-code">/api/targets/verify</code>), tenant API keys, RBAC users, and SHA-256 audit log.</p>
            </div>
          </div>
          <div data-es-role="admin-access-mount"></div>
        </article>
      </section>
    </div>
  `;

  // ── Element References ──────────────────────────────────────────────────
  const headerAuthPill = rootEl.querySelector('[data-es-role="header-auth-pill"]');
  const kpiLabsCountEl = rootEl.querySelector('[data-es-role="kpi-labs-count"]');
  const kpiChecksCountEl = rootEl.querySelector('[data-es-role="kpi-checks-count"]');
  const labsFeedbackEl = rootEl.querySelector('[data-es-role="labs-feedback"]');
  const labsBenchmarkCardEl = rootEl.querySelector('[data-es-role="labs-benchmark-card"]');
  const labsBenchmarkBadgesEl = rootEl.querySelector('[data-es-role="labs-benchmark-badges"]');
  const labsBenchmarkTbodyEl = rootEl.querySelector('[data-es-role="labs-benchmark-tbody"]');
  const labsLoadedPillEl = rootEl.querySelector('[data-es-role="labs-loaded-pill"]');
  const labsListTbodyEl = rootEl.querySelector('[data-es-role="labs-list-tbody"]');

  // SBOM & CI Gate
  const sbomFormEl = rootEl.querySelector('[data-es-form="sbom"]');
  const sbomFileEl = rootEl.querySelector('#es-sbom-file');
  const sbomStacksEl = rootEl.querySelector('#es-sbom-stacks');
  const sbomJsonEl = rootEl.querySelector('#es-sbom-json');
  const sbomErrorEl = rootEl.querySelector('[data-es-role="sbom-error"]');
  const sbomResultsEl = rootEl.querySelector('[data-es-role="sbom-results"]');

  const ciFormEl = rootEl.querySelector('[data-es-form="ci-diff"]');
  const ciThresholdEl = rootEl.querySelector('#es-ci-threshold');
  const ciIncludeSuspEl = rootEl.querySelector('#es-ci-include-suspicious');
  const ciBaselineEl = rootEl.querySelector('#es-ci-baseline');
  const ciCurrentEl = rootEl.querySelector('#es-ci-current');
  const ciErrorEl = rootEl.querySelector('[data-es-role="ci-error"]');
  const ciResultsEl = rootEl.querySelector('[data-es-role="ci-results"]');

  // YAML Templates & Issue Sync
  const tplFormEl = rootEl.querySelector('[data-es-form="template-run"]');
  const tplTargetEl = rootEl.querySelector('#es-tpl-target');
  const tplPresetEl = rootEl.querySelector('#es-tpl-preset');
  const tplAllowPrivEl = rootEl.querySelector('#es-tpl-allow-private');
  const tplYamlEl = rootEl.querySelector('#es-tpl-yaml');
  const tplErrorEl = rootEl.querySelector('[data-es-role="tpl-error"]');
  const tplResultsEl = rootEl.querySelector('[data-es-role="tpl-results"]');

  const issueFormEl = rootEl.querySelector('[data-es-form="issue-sync"]');
  const issueProviderEl = rootEl.querySelector('#es-issue-provider');
  const issueProjectEl = rootEl.querySelector('#es-issue-project');
  const issueEndpointEl = rootEl.querySelector('#es-issue-endpoint');
  const issueEmailWrapEl = rootEl.querySelector('[data-es-role="issue-email-wrap"]');
  const issueEmailEl = rootEl.querySelector('#es-issue-email');
  const issueTokenEl = rootEl.querySelector('#es-issue-token');
  const issueMinSevEl = rootEl.querySelector('#es-issue-min-sev');
  const issueDryRunEl = rootEl.querySelector('#es-issue-dry-run');
  const issueFindingsEl = rootEl.querySelector('#es-issue-findings');
  const issueErrorEl = rootEl.querySelector('[data-es-role="issue-error"]');
  const issueResultsEl = rootEl.querySelector('[data-es-role="issue-results"]');

  // Enterprise Ops
  const authStatusBoxEl = rootEl.querySelector('[data-es-role="auth-status-box"]');
  const authFormEl = rootEl.querySelector('[data-es-form="rbac-login"]');
  const authEmailEl = rootEl.querySelector('#es-auth-email');
  const authTenantEl = rootEl.querySelector('#es-auth-tenant');
  const authPasswordEl = rootEl.querySelector('#es-auth-password');
  const authErrorEl = rootEl.querySelector('[data-es-role="auth-error"]');

  const vaultRotationStatusEl = rootEl.querySelector('[data-es-role="vault-rotation-status"]');
  const vaultFormEl = rootEl.querySelector('[data-es-form="vault-set"]');
  const vaultNameEl = rootEl.querySelector('#es-vault-name');
  const vaultValueEl = rootEl.querySelector('#es-vault-value');
  const vaultFeedbackEl = rootEl.querySelector('[data-es-role="vault-feedback"]');
  const vaultTbodyEl = rootEl.querySelector('[data-es-role="vault-tbody"]');
  const vaultReencryptBtnEl = rootEl.querySelector('[data-es-action="vault-reencrypt"]');

  const triageFormEl = rootEl.querySelector('[data-es-form="findings-triage"]');
  const triageFpEl = rootEl.querySelector('#es-triage-fingerprint');
  const triageCheckEl = rootEl.querySelector('#es-triage-check');
  const triageTargetEl = rootEl.querySelector('#es-triage-target');
  const triageStatusEl = rootEl.querySelector('#es-triage-status');
  const triageReasonEl = rootEl.querySelector('#es-triage-reason');
  const triageExpiresEl = rootEl.querySelector('#es-triage-expires');
  const triageFeedbackEl = rootEl.querySelector('[data-es-role="triage-feedback"]');
  const triageTbodyEl = rootEl.querySelector('[data-es-role="triage-tbody"]');

  const runnerFormEl = rootEl.querySelector('[data-es-form="runner-enqueue"]');
  const runnerTargetEl = rootEl.querySelector('#es-runner-target');
  const runnerProfileEl = rootEl.querySelector('#es-runner-profile');
  const runnerLabelsEl = rootEl.querySelector('#es-runner-labels');
  const runnerAllowPrivEl = rootEl.querySelector('#es-runner-allow-private');
  const runnerFeedbackEl = rootEl.querySelector('[data-es-role="runner-feedback"]');
  const runnersTbodyEl = rootEl.querySelector('[data-es-role="runners-tbody"]');
  const runnerJobsTbodyEl = rootEl.querySelector('[data-es-role="runner-jobs-tbody"]');

  const easmFormEl = rootEl.querySelector('[data-es-form="easm-diff"]');
  const easmDomainEl = rootEl.querySelector('#es-easm-domain');
  const easmBaselineEl = rootEl.querySelector('#es-easm-baseline');
  const easmCurrentEl = rootEl.querySelector('#es-easm-current');
  const easmErrorEl = rootEl.querySelector('[data-es-role="easm-error"]');
  const easmResultsEl = rootEl.querySelector('[data-es-role="easm-results"]');

  const execErrorEl = rootEl.querySelector('[data-es-role="exec-error"]');
  const execResultsEl = rootEl.querySelector('[data-es-role="exec-results"]');
  const execHtmlLinkEl = rootEl.querySelector('[data-es-role="exec-html-link"]');

  const oastModeEl = rootEl.querySelector('#es-oast-wb-mode');
  const oastCheckEl = rootEl.querySelector('#es-oast-wb-check');
  const oastParamEl = rootEl.querySelector('#es-oast-wb-param');
  const oastStatusEl = rootEl.querySelector('#es-oast-wb-status');
  const oastFeedbackEl = rootEl.querySelector('#es-oast-wb-feedback');
  const oastGeneratedProbeEl = rootEl.querySelector('#es-oast-wb-generated-probe');
  const oastSelftestResultEl = rootEl.querySelector('#es-oast-wb-selftest-result');
  const oastProbesBodyEl = rootEl.querySelector('#es-oast-wb-probes-body');
  const oastHitsBodyEl = rootEl.querySelector('#es-oast-wb-hits-body');
  let lastGeneratedCallbackUrl = '';

  // ── Shared History Scan Loader ──────────────────────────────────────────
  async function loadLatestScanHistory({ includePrevious = false } = {}) {
    const data = await apiFetchJson('/api/history');
    const history = Array.isArray(data?.history) ? data.history : [];
    if (history.length === 0) {
      const memScan = typeof opts.getCurrentResults === 'function' ? opts.getCurrentResults() : null;
      if (Array.isArray(memScan?.results)) {
        return {
          source: 'memory',
          latestFindings: memScan.results,
          previousFindings: null,
          latestLabel: memScan.historyFile || 'Current Scan',
          historyCount: 0
        };
      }
      return { source: 'none', latestFindings: null, previousFindings: null, latestLabel: '', historyCount: 0 };
    }

    const latestId = history[0]?.id;
    const latestRes = await apiFetchJson(`/api/history/${encodeURIComponent(latestId)}`);
    const latestRecord = latestRes?.record || latestRes || {};
    const latestFindings = Array.isArray(latestRecord.results) ? latestRecord.results : [];

    let previousFindings = null;
    let previousLabel = '';
    if (includePrevious && history.length >= 2 && history[1]?.id) {
      const prevRes = await apiFetchJson(`/api/history/${encodeURIComponent(history[1].id)}`);
      const prevRecord = prevRes?.record || prevRes || {};
      previousFindings = Array.isArray(prevRecord.results) ? prevRecord.results : [];
      previousLabel = history[1]?.targets?.[0] || history[1].id;
    }

    return {
      source: 'history',
      latestFindings,
      previousFindings,
      latestLabel: history[0]?.targets?.[0] || latestId,
      previousLabel,
      historyCount: history.length
    };
  }

  // ── Sub-Tab Navigation ──────────────────────────────────────────────────
  const subNavEl = rootEl.querySelector('.es-subnav');
  const subTabButtons = Array.from(rootEl.querySelectorAll('[data-es-subtab]') || []);

  function selectSubTab(tabId) {
    activeSubTab = tabId;
    subTabButtons.forEach(btn => {
      const active = btn.getAttribute('data-es-subtab') === tabId;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.setAttribute('tabindex', active ? '0' : '-1');
    });
    subTabs.forEach(t => {
      const panel = rootEl.querySelector(`#es-subpanel-${t.id}`);
      if (panel) panel.classList.toggle('es-hidden', t.id !== tabId);
    });
    if (tabId === 'p0-discovery') {
      refreshOastWorkbenchStatus().catch(() => {});
    } else if (tabId === 'p3-enterprise') {
      refreshAllP3().catch(() => {});
    }
  }

  subTabButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const tabId = btn.getAttribute('data-es-subtab');
      if (tabId) selectSubTab(tabId);
    });
  });

  if (subNavEl && subTabButtons.length > 0) {
    subNavEl.addEventListener('keydown', event => {
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      const currentEl = subTabButtons.includes(activeEl) ? activeEl : event.target;
      const currentIdx = subTabButtons.indexOf(currentEl);
      if (currentIdx === -1) return;

      let nextIdx = -1;
      if (event.key === 'ArrowRight') {
        nextIdx = (currentIdx + 1) % subTabButtons.length;
      } else if (event.key === 'ArrowLeft') {
        nextIdx = (currentIdx - 1 + subTabButtons.length) % subTabButtons.length;
      } else if (event.key === 'Home') {
        nextIdx = 0;
      } else if (event.key === 'End') {
        nextIdx = subTabButtons.length - 1;
      }

      if (nextIdx !== -1) {
        event.preventDefault();
        const nextBtn = subTabButtons[nextIdx];
        const nextId = nextBtn.getAttribute('data-es-subtab');
        if (nextId) selectSubTab(nextId);
        nextBtn.focus?.();
      }
    });
  }

  // ── Section 1: CVE Verification Labs ────────────────────────────────────
  function renderLabsList(labs) {
    if (labsLoadedPillEl) {
      labsLoadedPillEl.textContent = `${labs.length} Labs Loaded`;
    }
    if (kpiLabsCountEl) {
      kpiLabsCountEl.textContent = `${labs.length || 11} Tri-State Labs`;
    }
    if (!labsListTbodyEl) return;
    if (labs.length === 0) {
      labsListTbodyEl.innerHTML = '<tr><td colspan="6">No CVE labs returned from server.</td></tr>';
      return;
    }
    labsListTbodyEl.innerHTML = labs.map(lab => {
      const postureFlags = [
        lab.loopbackBound ? '127.0.0.1' : '',
        lab.capDropAll ? 'cap_drop:ALL' : '',
        lab.nonRootUser ? 'non-root' : ''
      ].filter(Boolean).join(' · ') || 'hardened';
      return `
        <tr>
          <td><code class="es-code">${escapeHtml(lab.cveId)}</code></td>
          <td><span class="es-pill es-pill--info">${escapeHtml(lab.ecosystem || 'general')}</span></td>
          <td><code class="es-code">${escapeHtml(lab.checkId || '')}</code></td>
          <td>${escapeHtml(lab.cvssScore ?? 'N/A')} · ${escapeHtml(lab.cwe || '')}</td>
          <td><span class="es-pill es-pill--success">${escapeHtml(postureFlags)}</span></td>
          <td>${escapeHtml(lab.title || '')}</td>
        </tr>
      `;
    }).join('');
  }

  async function loadCveLabs() {
    hideAlert(labsFeedbackEl);
    if (!hasPermission('scans:read')) {
      renderLabsList([]);
      return;
    }
    try {
      const data = await apiFetchJson('/api/cves/labs');
      const labs = Array.isArray(data?.labs) ? data.labs : [];
      const serverChecks = data?.kpis?.totalChecks ?? data?.marketComparison?.kpis?.totalChecks;
      if (kpiChecksCountEl && serverChecks) {
        kpiChecksCountEl.textContent = `${serverChecks} Checks`;
      }
      renderLabsList(labs);
    } catch (err) {
      renderLabsList([]);
      const msg = err?.status === 403 ? formatPermissionDeniedMessage(err) : `Could not load /api/cves/labs: ${err.message}`;
      showAlert(labsFeedbackEl, msg, 'warning');
    }
  }

  async function runTriStateBenchmark(btnEl) {
    hideAlert(labsFeedbackEl);
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = '⏳ Running Tri-State Benchmark...';
    }
    try {
      const report = await apiFetchJson('/api/cves/labs/run', {
        method: 'POST',
        body: JSON.stringify({ mode: 'emulated' })
      });
      const s = report?.summary || {};
      const precisionPct = Number.isFinite(s.precision) ? `${(s.precision * 100).toFixed(1)}%` : '100.0%';
      const fprPct = Number.isFinite(s.falsePositiveRate) ? `${(s.falsePositiveRate * 100).toFixed(1)}%` : '0.0%';
      const s1Pct = Number.isFinite(s.s1VerificationRate) ? `${(s.s1VerificationRate * 100).toFixed(1)}%` : '100.0%';

      if (labsBenchmarkBadgesEl) {
        labsBenchmarkBadgesEl.innerHTML = `
          <span class="es-pill es-pill--success">Precision: ${escapeHtml(precisionPct)}</span>
          <span class="es-pill es-pill--success">FPR: ${escapeHtml(fprPct)}</span>
          <span class="es-pill es-pill--info">S1 Verified: ${escapeHtml(s.s1VerifiedCount ?? 0)}/${escapeHtml(s.truePositives ?? 0)} (${escapeHtml(s1Pct)})</span>
          <span class="es-pill es-pill--neutral">Passed Variants: ${escapeHtml(s.passedVariants ?? 0)}/${escapeHtml(s.totalVariantsTested ?? 0)}</span>
        `;
      }
      if (labsBenchmarkTbodyEl) {
        const rows = Array.isArray(report?.results) ? report.results : [];
        labsBenchmarkTbodyEl.innerHTML = rows.map(r => {
          const vVuln = r?.variants?.vulnerable || {};
          const vPatch = r?.variants?.patched || {};
          const vTrap = r?.variants?.fp_trap || {};
          return `
            <tr>
              <td><code class="es-code">${escapeHtml(r.cveId)}</code></td>
              <td>${escapeHtml(r.ecosystem)}</td>
              <td><code class="es-code">${escapeHtml(r.checkId)}</code></td>
              <td>${vVuln.passed ? '✅' : '❌'} ${statusPillHtml(vVuln.status)}</td>
              <td>${vPatch.passed ? '✅' : '❌'} ${statusPillHtml(vPatch.status)}</td>
              <td>${vTrap.passed ? '✅' : '❌'} ${statusPillHtml(vTrap.status)}</td>
              <td><span class="es-pill ${r.s1Verified ? 'es-pill--success' : 'es-pill--warning'}">${r.s1Verified ? 'S1 Verified' : 'Unverified'}</span></td>
              <td>${statusPillHtml(r.passed ? 'PASS' : 'FAIL')}</td>
            </tr>
          `;
        }).join('');
      }
      labsBenchmarkCardEl?.classList.remove('es-hidden');
      showAlert(
        labsFeedbackEl,
        `Benchmark complete: Precision ${precisionPct}, FPR ${fprPct}, S1 Verification ${s1Pct}.`,
        'success'
      );
    } catch (err) {
      showAlert(labsFeedbackEl, `Benchmark failed: ${err.message}`, 'danger');
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = '🧪 Run Tri-State CVE Lab Benchmark';
      }
    }
  }

  rootEl.querySelector('[data-es-action="refresh-labs"]')?.addEventListener('click', loadCveLabs);
  rootEl.querySelector('[data-es-action="run-labs"]')?.addEventListener('click', e => runTriStateBenchmark(e.currentTarget));

  // ── Section 2: SPA & OAST Jump + Interactive Local OAST Workbench ──────
  rootEl.querySelector('[data-es-action="configure-p0-scan"]')?.addEventListener('click', () => {
    if (typeof opts.onConfigureNewScan === 'function') {
      opts.onConfigureNewScan();
    }
  });

  function renderOastWorkbenchState(snapshot) {
    const snap = snapshot && typeof snapshot === 'object' ? snapshot : {};
    const running = Boolean(snap.running);
    const mode = snap.mode ? escapeHtml(snap.mode) : 'off';
    const httpUrl = snap.httpBaseUrl ? escapeHtml(snap.httpBaseUrl) : 'Not listening';
    const dnsPort = snap.dnsPort ? escapeHtml(snap.dnsPort) : null;
    const baseDomain = snap.baseDomain ? escapeHtml(snap.baseDomain) : null;
    const probes = Array.isArray(snap.probes) ? snap.probes : [];
    const hits = Array.isArray(snap.interactions) ? snap.interactions : [];
    const issuedCount = Number.isFinite(Number(snap.issuedTokensCount))
      ? Number(snap.issuedTokensCount)
      : probes.length;
    const hitsCount = Number.isFinite(Number(snap.verifiedInteractionsCount))
      ? Number(snap.verifiedInteractionsCount)
      : hits.length;

    if (running && oastModeEl && (snap.mode === 'local-http' || snap.mode === 'local-dns-http')) {
      oastModeEl.value = snap.mode;
    }

    if (oastStatusEl) {
      oastStatusEl.innerHTML = `
        <div class="es-rotation-metrics">
          <div class="es-rotation-metric">
            <span class="es-rotation-label">Listener State</span>
            <span class="es-rotation-value">
              <span class="es-pill ${running ? 'es-pill--success' : 'es-pill--neutral'}">${running ? `Running (${mode})` : 'Stopped'}</span>
            </span>
          </div>
          <div class="es-rotation-metric">
            <span class="es-rotation-label">HTTP Listener</span>
            <code class="es-code">${httpUrl}</code>
          </div>
          ${dnsPort ? `
          <div class="es-rotation-metric">
            <span class="es-rotation-label">UDP DNS Port</span>
            <code class="es-code">127.0.0.1:${dnsPort}${baseDomain ? ` (${baseDomain})` : ''}</code>
          </div>` : ''}
          <div class="es-rotation-metric">
            <span class="es-rotation-label">Issued Probes</span>
            <span class="es-rotation-value">${issuedCount}</span>
          </div>
          <div class="es-rotation-metric">
            <span class="es-rotation-label">Verified Callbacks</span>
            <span class="es-rotation-value">${hitsCount}</span>
          </div>
        </div>
      `;
    }

    if (oastProbesBodyEl) {
      if (probes.length === 0) {
        oastProbesBodyEl.innerHTML = `<tr><td colspan="5">${running ? 'No probes issued yet. Click Generate Callback URL.' : 'Start the local listener and generate a callback URL to issue probes.'}</td></tr>`;
      } else {
        oastProbesBodyEl.innerHTML = [...probes].reverse().map(p => {
          const tokenId = escapeHtml(p?.tokenId || '—');
          const hmacPreview = escapeHtml(p?.hmacPreview || '—');
          const checkLabel = escapeHtml(p?.checkId || 'workbench-manual');
          const paramLabel = p?.parameter ? ` / ${escapeHtml(p.parameter)}` : '';
          const pHits = Number(p?.interactionsCount) || 0;
          const expiry = p?.expiresAt ? escapeHtml(new Date(p.expiresAt).toLocaleTimeString()) : '—';
          return `
            <tr>
              <td><code class="es-code">${tokenId}</code></td>
              <td><code class="es-code">${hmacPreview}</code></td>
              <td>${checkLabel}${paramLabel}</td>
              <td><span class="es-pill ${pHits > 0 ? 'es-pill--warning' : 'es-pill--neutral'}">${pHits}</span></td>
              <td>${expiry}</td>
            </tr>
          `;
        }).join('');
      }
    }

    if (oastHitsBodyEl) {
      if (hits.length === 0) {
        oastHitsBodyEl.innerHTML = '<tr><td colspan="7">No verified incoming callbacks recorded yet.</td></tr>';
      } else {
        oastHitsBodyEl.innerHTML = [...hits].reverse().map(h => {
          const proto = escapeHtml((h?.protocol || (h?.qname ? 'dns' : 'http')).toUpperCase());
          const methodOrType = h?.method
            ? escapeHtml(String(h.method).toUpperCase())
            : (h?.qtype !== undefined && h?.qtype !== null ? escapeHtml(String(h.qtype)) : 'DNS');
          const maskedPath = escapeHtml(h?.path || h?.qname || '—');
          const remoteAddr = escapeHtml(h?.remoteAddress || '—');
          const ua = escapeHtml(h?.userAgent || '—');
          const bodyPrev = escapeHtml(h?.bodyPreview || '—');
          const ts = h?.timestamp ? escapeHtml(new Date(h.timestamp).toLocaleTimeString()) : '—';
          return `
            <tr>
              <td><span class="es-pill es-pill--accent">${proto}</span></td>
              <td><code class="es-code">${methodOrType}</code></td>
              <td><code class="es-code">${maskedPath}</code></td>
              <td><code class="es-code">${remoteAddr}</code></td>
              <td>${ua}</td>
              <td><code class="es-code">${bodyPrev}</code></td>
              <td>${ts}</td>
            </tr>
          `;
        }).join('');
      }
    }
  }

  async function refreshOastWorkbenchStatus() {
    try {
      const data = await apiFetchJson(`/api/oast/workbench/status?tenantId=${encodeURIComponent(currentTenantId)}`);
      renderOastWorkbenchState(data);
    } catch (err) {
      showAlert(oastFeedbackEl, `Failed to load OAST workbench status: ${err.message}`, 'danger');
    }
  }

  async function copyGeneratedCallbackUrl() {
    if (!lastGeneratedCallbackUrl) {
      showAlert(oastFeedbackEl, 'Generate a callback URL first before copying.', 'warning');
      return;
    }
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(lastGeneratedCallbackUrl);
        showAlert(oastFeedbackEl, 'Copied callback URL to clipboard.', 'success');
      } else {
        showAlert(oastFeedbackEl, 'Clipboard API unavailable; copy the callback URL manually from the box below.', 'info');
      }
    } catch (err) {
      showAlert(oastFeedbackEl, `Copy failed (${err.message}); copy the callback URL manually from the box below.`, 'warning');
    }
  }

  rootEl.querySelector('[data-es-action="oast-wb-start"]')?.addEventListener('click', async () => {
    hideAlert(oastFeedbackEl);
    const mode = oastModeEl?.value || 'local-http';
    try {
      const data = await apiFetchJson('/api/oast/workbench/start', {
        method: 'POST',
        body: JSON.stringify({ mode, tenantId: currentTenantId })
      });
      renderOastWorkbenchState(data);
      showAlert(
        oastFeedbackEl,
        `Local OAST listener started (${data?.mode || mode}) at ${data?.httpBaseUrl || '127.0.0.1'}.`,
        'success'
      );
    } catch (err) {
      showAlert(oastFeedbackEl, `Could not start OAST listener: ${err.message}`, 'danger');
    }
  });

  rootEl.querySelector('[data-es-action="oast-wb-stop"]')?.addEventListener('click', async () => {
    hideAlert(oastFeedbackEl);
    try {
      await apiFetchJson('/api/oast/workbench/stop', {
        method: 'POST',
        body: JSON.stringify({ tenantId: currentTenantId })
      });
      lastGeneratedCallbackUrl = '';
      if (oastGeneratedProbeEl) {
        oastGeneratedProbeEl.classList.add('es-hidden');
        oastGeneratedProbeEl.innerHTML = '';
      }
      if (oastSelftestResultEl) {
        oastSelftestResultEl.classList.add('es-hidden');
        oastSelftestResultEl.textContent = '';
      }
      renderOastWorkbenchState({ running: false, probes: [], interactions: [] });
      showAlert(oastFeedbackEl, 'Local OAST listener stopped.', 'info');
    } catch (err) {
      showAlert(oastFeedbackEl, `Could not stop OAST listener: ${err.message}`, 'danger');
    }
  });

  rootEl.querySelector('[data-es-action="oast-wb-probe"]')?.addEventListener('click', async () => {
    hideAlert(oastFeedbackEl);
    const checkId = oastCheckEl?.value?.trim() || 'workbench-manual';
    const parameter = oastParamEl?.value?.trim() || '';
    try {
      const res = await apiFetchJson('/api/oast/workbench/probe', {
        method: 'POST',
        body: JSON.stringify({
          checkId,
          ...(parameter ? { parameter } : {}),
          tenantId: currentTenantId
        })
      });
      lastGeneratedCallbackUrl = String(res?.callbackUrl || '');
      if (oastGeneratedProbeEl) {
        const ttlMins = Number.isFinite(Number(res?.ttlMs))
          ? `${Math.max(1, Math.round(Number(res.ttlMs) / 60000))}m`
          : '15m';
        const expStr = res?.expiresAt
          ? escapeHtml(new Date(res.expiresAt).toLocaleTimeString())
          : '—';
        oastGeneratedProbeEl.innerHTML = `
          <div class="es-oast-probe-header">
            <span class="es-pill es-pill--success">🔑 Fresh HMAC-Bound Callback Ready</span>
            <span class="es-muted">TTL: ${escapeHtml(ttlMins)} · Expires: ${expStr}</span>
          </div>
          <div class="es-oast-probe-url-row">
            <code class="es-code es-oast-probe-url">${escapeHtml(lastGeneratedCallbackUrl)}</code>
            <button type="button" class="es-btn es-btn--secondary es-btn--compact" data-es-action="oast-wb-copy">📋 Copy Callback URL</button>
          </div>
          ${res?.dnsHost ? `<p class="es-help">DNS Hostname: <code class="es-code">${escapeHtml(res.dnsHost)}</code></p>` : ''}
        `;
        oastGeneratedProbeEl.classList.remove('es-hidden');
        oastGeneratedProbeEl.querySelector?.('[data-es-action="oast-wb-copy"]')?.addEventListener('click', copyGeneratedCallbackUrl);
      }
      if (res?.status) {
        renderOastWorkbenchState(res.status);
      } else {
        await refreshOastWorkbenchStatus();
      }
      showAlert(oastFeedbackEl, `Generated HMAC-bound callback token ${res?.tokenId || ''}.`, 'success');
    } catch (err) {
      showAlert(oastFeedbackEl, `Could not generate callback URL: ${err.message}`, 'danger');
    }
  });

  rootEl.querySelector('[data-es-action="oast-wb-selftest"]')?.addEventListener('click', async () => {
    hideAlert(oastFeedbackEl);
    try {
      const res = await apiFetchJson('/api/oast/workbench/self-test', {
        method: 'POST',
        body: JSON.stringify({ tenantId: currentTenantId })
      });
      if (oastSelftestResultEl) {
        const validStatus = escapeHtml(res?.validProbe?.status ?? '—');
        const validBody = escapeHtml(res?.validProbe?.body ?? '');
        const spoofStatus = escapeHtml(res?.spoofCheck?.status ?? '—');
        const spoofRejected = Boolean(res?.spoofCheck?.rejected);
        oastSelftestResultEl.className = `es-alert ${res?.ok ? 'es-alert--success' : 'es-alert--warning'}`;
        oastSelftestResultEl.innerHTML = `
          <div class="es-inline-list">
            <span class="es-pill es-pill--success">✅ Valid HMAC → HTTP ${validStatus} ${validBody}</span>
            <span class="es-pill ${spoofRejected ? 'es-pill--accent' : 'es-pill--danger'}">🛡️ Spoofed HMAC → HTTP ${spoofStatus} ${spoofRejected ? 'Rejected' : 'Unexpected'}</span>
          </div>
        `;
        oastSelftestResultEl.classList.remove('es-hidden');
      }
      if (res?.status) {
        renderOastWorkbenchState(res.status);
      } else {
        await refreshOastWorkbenchStatus();
      }
    } catch (err) {
      if (oastSelftestResultEl) {
        oastSelftestResultEl.classList.add('es-hidden');
      }
      showAlert(oastFeedbackEl, `Loopback self-test failed: ${err.message}`, 'danger');
    }
  });

  rootEl.querySelector('[data-es-action="oast-wb-refresh"]')?.addEventListener('click', refreshOastWorkbenchStatus);

  // ── Section 3: SBOM + DAST & CI Gate ────────────────────────────────────
  rootEl.querySelector('[data-es-action="load-sample-sbom"]')?.addEventListener('click', () => {
    if (sbomJsonEl) {
      sbomJsonEl.value = JSON.stringify(SAMPLE_CYCLONEDX_SBOM, null, 2);
      clearFieldInvalid(sbomJsonEl, sbomErrorEl);
    }
    if (sbomStacksEl && !sbomStacksEl.value.trim()) {
      sbomStacksEl.value = 'django,nextjs';
    }
  });

  sbomFileEl?.addEventListener('change', async () => {
    clearFieldInvalid(sbomJsonEl, sbomErrorEl);
    const file = sbomFileEl.files?.[0];
    if (!file) return;
    if (file.size > MAX_SBOM_CLIENT_BYTES) {
      sbomFileEl.value = '';
      setFieldInvalid(sbomJsonEl, sbomErrorEl, 'Selected CycloneDX SBOM file exceeds the 2 MiB limit.');
      return;
    }
    try {
      const text = await file.text();
      if (new TextEncoder().encode(text).length > MAX_SBOM_CLIENT_BYTES) {
        sbomFileEl.value = '';
        setFieldInvalid(sbomJsonEl, sbomErrorEl, 'Selected CycloneDX SBOM exceeds the 2 MiB limit.');
        return;
      }
      if (sbomJsonEl) sbomJsonEl.value = text;
    } catch (err) {
      setFieldInvalid(sbomJsonEl, sbomErrorEl, `Failed to read SBOM file: ${err.message}`);
    }
  });

  sbomFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    clearFieldInvalid(sbomJsonEl, sbomErrorEl);
    const raw = sbomJsonEl?.value?.trim() || '';
    if (!raw) {
      setFieldInvalid(sbomJsonEl, sbomErrorEl, 'Paste or upload a CycloneDX JSON payload first.');
      return;
    }
    if (new TextEncoder().encode(raw).length > MAX_SBOM_CLIENT_BYTES) {
      setFieldInvalid(sbomJsonEl, sbomErrorEl, 'CycloneDX SBOM payload exceeds the 2 MiB client limit.');
      return;
    }
    let cyclonedx;
    try {
      cyclonedx = JSON.parse(raw);
    } catch (err) {
      setFieldInvalid(sbomJsonEl, sbomErrorEl, `Invalid CycloneDX JSON: ${err.message}`);
      return;
    }

    const detectedStacks = (sbomStacksEl?.value || '')
      .split(',')
      .map(s => s.trim().toLowerCase())
      .filter(Boolean);
    const currentScan = typeof opts.getCurrentResults === 'function' ? opts.getCurrentResults() : null;
    const dastFindings = Array.isArray(currentScan?.results) ? currentScan.results : [];

    try {
      const res = await apiFetchJson('/api/sbom/correlate', {
        method: 'POST',
        body: JSON.stringify({
          cyclonedx,
          dastFindings,
          ...(detectedStacks.length > 0 ? { dastContext: { detectedStacks } } : {})
        })
      });
      const s = res?.summary || {};
      const findings = Array.isArray(res?.findings) ? res.findings : [];
      if (sbomResultsEl) {
        sbomResultsEl.innerHTML = `
          <div class="es-inline-list">
            <span class="es-pill es-pill--neutral">Packages: ${escapeHtml(s.totalPackages ?? 0)}</span>
            <span class="es-pill es-pill--info">Matched CVEs: ${escapeHtml(s.matchedCves ?? findings.length)}</span>
            <span class="es-pill es-pill--danger">Reachable Confirmed: ${escapeHtml(s.reachableConfirmed ?? 0)}</span>
            <span class="es-pill es-pill--warning">Installed Exposed: ${escapeHtml(s.installedExposed ?? 0)}</span>
            <span class="es-pill es-pill--neutral">Unverified Exposure: ${escapeHtml(s.installedUnverifiedExposure ?? 0)}</span>
          </div>
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">CVE ID</th>
                  <th scope="col">Package</th>
                  <th scope="col">Tier</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Reason</th>
                </tr>
              </thead>
              <tbody>
                ${findings.length === 0
                  ? '<tr><td colspan="5">No matching CVE advisories found for this SBOM.</td></tr>'
                  : findings.map(f => `
                    <tr>
                      <td><code class="es-code">${escapeHtml(f.cveId)}</code></td>
                      <td><code class="es-code">${escapeHtml(f.package)}@${escapeHtml(f.installedVersion || '*')}</code></td>
                      <td><span class="es-pill ${f.reachabilityTier === 'REACHABLE_CONFIRMED' ? 'es-pill--danger' : f.reachabilityTier === 'INSTALLED_EXPOSED' ? 'es-pill--warning' : 'es-pill--neutral'}">${escapeHtml(f.reachabilityTier)}</span></td>
                      <td>${severityPillHtml(f.severity)}</td>
                      <td>${escapeHtml(f.reachabilityReason || f.title || '')}</td>
                    </tr>
                  `).join('')}
              </tbody>
            </table>
          </div>
        `;
        sbomResultsEl.classList.remove('es-hidden');
      }
    } catch (err) {
      setFieldInvalid(sbomJsonEl, sbomErrorEl, `SBOM correlation failed: ${err.message}`);
    }
  });

  rootEl.querySelector('[data-es-action="load-sample-diff"]')?.addEventListener('click', () => {
    if (ciBaselineEl) ciBaselineEl.value = JSON.stringify(SAMPLE_CI_BASELINE, null, 2);
    if (ciCurrentEl) ciCurrentEl.value = JSON.stringify(SAMPLE_CI_CURRENT, null, 2);
    clearFieldInvalid(ciBaselineEl, ciErrorEl);
    clearFieldInvalid(ciCurrentEl, ciErrorEl);
  });

  rootEl.querySelector('[data-es-action="ci-load-latest-scan"]')?.addEventListener('click', async e => {
    const btnEl = e.currentTarget;
    clearFieldInvalid(ciBaselineEl, ciErrorEl);
    clearFieldInvalid(ciCurrentEl, ciErrorEl);
    if (btnEl) btnEl.disabled = true;
    try {
      const loaded = await loadLatestScanHistory({ includePrevious: true });
      if (loaded.source === 'none') {
        showAlert(ciErrorEl, 'No saved scans found in history yet. Run a scan first or click Load Sample Diff.', 'warning');
        return;
      }
      if (ciCurrentEl) {
        ciCurrentEl.value = JSON.stringify(loaded.latestFindings || [], null, 2);
      }
      if (loaded.previousFindings !== null) {
        if (ciBaselineEl) {
          ciBaselineEl.value = JSON.stringify(loaded.previousFindings, null, 2);
        }
        showAlert(
          ciErrorEl,
          `Loaded ${loaded.latestFindings.length} finding(s) from latest scan (${loaded.latestLabel}) and ${loaded.previousFindings.length} finding(s) from previous scan (${loaded.previousLabel}).`,
          'success'
        );
      } else {
        if (ciBaselineEl && !ciBaselineEl.value.trim()) {
          ciBaselineEl.value = '[]';
        }
        showAlert(
          ciErrorEl,
          `Loaded ${loaded.latestFindings.length} finding(s) from latest scan (${loaded.latestLabel}). Only 1 scan available; Baseline left empty or unchanged.`,
          'info'
        );
      }
    } catch (err) {
      showAlert(ciErrorEl, `Could not load scan history: ${err.message}`, 'danger');
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  });

  ciFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    clearFieldInvalid(ciBaselineEl, ciErrorEl);
    clearFieldInvalid(ciCurrentEl, ciErrorEl);
    const rawBase = ciBaselineEl?.value?.trim() || '[]';
    const rawCurr = ciCurrentEl?.value?.trim() || '[]';
    let baselineFindings;
    let currentFindings;
    try {
      baselineFindings = JSON.parse(rawBase);
    } catch (err) {
      setFieldInvalid(ciBaselineEl, ciErrorEl, `Invalid Baseline JSON: ${err.message}`);
      return;
    }
    try {
      currentFindings = JSON.parse(rawCurr);
    } catch (err) {
      setFieldInvalid(ciCurrentEl, ciErrorEl, `Invalid Current JSON: ${err.message}`);
      return;
    }

    try {
      const res = await apiFetchJson('/api/ci/diff', {
        method: 'POST',
        body: JSON.stringify({
          baselineFindings,
          currentFindings,
          failOnNew: ciThresholdEl?.value || 'high',
          includeSuspicious: Boolean(ciIncludeSuspEl?.checked)
        })
      });
      const stats = res?.diff?.stats || res?.summary || {};
      const passed = Boolean(res?.passed);
      const suppressedCount = Number(res?.suppressedCount ?? res?.summary?.suppressedCount ?? 0) || 0;
      const expiredExceptionCount = Number(res?.summary?.expiredExceptionCount ?? 0) || 0;
      if (ciResultsEl) {
        ciResultsEl.innerHTML = `
          <div class="es-alert ${passed ? 'es-alert--success' : 'es-alert--danger'}">
            <strong>Verdict: ${passed ? 'PASS' : 'FAIL'}</strong> (Exit ${escapeHtml(res?.exitCode ?? (passed ? 0 : 1))}) — ${escapeHtml(res?.reason || '')}
          </div>
          <div class="es-inline-list">
            <span class="es-pill es-pill--danger">New: ${escapeHtml(stats.newCount ?? 0)}</span>
            <span class="es-pill es-pill--success">Fixed: ${escapeHtml(stats.fixedCount ?? 0)}</span>
            <span class="es-pill es-pill--neutral">Unchanged: ${escapeHtml(stats.persistedCount ?? 0)}</span>
            <span class="es-pill ${suppressedCount > 0 ? 'es-pill--info' : 'es-pill--neutral'}">Suppressed (Triage): ${escapeHtml(suppressedCount)}</span>
            ${expiredExceptionCount > 0 ? `<span class="es-pill es-pill--warning">Expired Exceptions: ${escapeHtml(expiredExceptionCount)}</span>` : ''}
          </div>
          <div class="es-field">
            <span class="es-label">PR Comment Markdown Preview</span>
            <pre class="es-pre"><code>${escapeHtml(res?.prCommentMarkdown || '')}</code></pre>
          </div>
        `;
        ciResultsEl.classList.remove('es-hidden');
      }
    } catch (err) {
      showAlert(ciErrorEl, `CI Gate evaluation failed: ${err.message}`, 'danger');
    }
  });

  // ── Section 4: Nuclei-v3 YAML Templates & Issue Sync ────────────────────
  tplPresetEl?.addEventListener('change', () => {
    const selected = tplPresetEl.value;
    if (tplYamlEl && Object.hasOwn(CURATED_YAML_TEMPLATES, selected)) {
      tplYamlEl.value = CURATED_YAML_TEMPLATES[selected];
    }
  });

  tplFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    clearFieldInvalid(tplTargetEl, tplErrorEl);
    clearFieldInvalid(tplYamlEl, tplErrorEl);
    const targetUrl = tplTargetEl?.value?.trim() || '';
    const template = tplYamlEl?.value?.trim() || '';
    if (!targetUrl || !isSafeExternalOrApiUrl(targetUrl)) {
      setFieldInvalid(tplTargetEl, tplErrorEl, 'Enter a valid http:// or https:// Target URL.');
      return;
    }
    if (!template) {
      setFieldInvalid(tplYamlEl, tplErrorEl, 'Provide a declarative YAML template.');
      return;
    }

    try {
      const res = await apiFetchJson('/api/templates/run', {
        method: 'POST',
        body: JSON.stringify({
          targetUrl,
          allowPrivate: Boolean(tplAllowPrivEl?.checked),
          template
        })
      });
      const findings = Array.isArray(res?.findings)
        ? res.findings
        : (res?.finding ? [res.finding] : []);
      if (tplResultsEl) {
        tplResultsEl.innerHTML = `
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">Template / Check</th>
                  <th scope="col">Status</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Detail &amp; Evidence</th>
                </tr>
              </thead>
              <tbody>
                ${findings.map(f => `
                  <tr>
                    <td><code class="es-code">${escapeHtml(f.checkId || f.name || '')}</code><div>${escapeHtml(f.title || '')}</div></td>
                    <td>${statusPillHtml(f.status)}</td>
                    <td>${severityPillHtml(f.severity)}</td>
                    <td>${escapeHtml(f.detail || f.reason || 'Completed')}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        `;
        tplResultsEl.classList.remove('es-hidden');
      }
    } catch (err) {
      showAlert(tplErrorEl, `Template execution failed: ${err.message}`, 'danger');
    }
  });

  rootEl.querySelector('[data-es-action="load-sample-issues"]')?.addEventListener('click', () => {
    if (issueFindingsEl) {
      issueFindingsEl.value = JSON.stringify(SAMPLE_ISSUE_FINDINGS, null, 2);
      clearFieldInvalid(issueFindingsEl, issueErrorEl);
    }
  });

  rootEl.querySelector('[data-es-action="issues-load-latest-scan"]')?.addEventListener('click', async e => {
    const btnEl = e.currentTarget;
    clearFieldInvalid(issueFindingsEl, issueErrorEl);
    if (btnEl) btnEl.disabled = true;
    try {
      const loaded = await loadLatestScanHistory({ includePrevious: false });
      if (loaded.source === 'none') {
        showAlert(issueErrorEl, 'No saved scans found in history yet. Run a scan first or click Load Sample Findings.', 'warning');
        return;
      }
      const actionable = (loaded.latestFindings || []).filter(f =>
        f && typeof f === 'object' && ['VULNERABLE', 'SUSPICIOUS'].includes(String(f.status || '').toUpperCase())
      );
      if (issueFindingsEl) {
        issueFindingsEl.value = JSON.stringify(actionable, null, 2);
      }
      if (actionable.length > 0) {
        showAlert(
          issueErrorEl,
          `Loaded ${actionable.length} actionable finding(s) from latest scan (${loaded.latestLabel}).`,
          'success'
        );
      } else {
        showAlert(
          issueErrorEl,
          `Latest scan (${loaded.latestLabel}) has 0 VULNERABLE or SUSPICIOUS findings.`,
          'info'
        );
      }
    } catch (err) {
      showAlert(issueErrorEl, `Could not load scan history: ${err.message}`, 'danger');
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  });

  function syncIssueProviderFields() {
    const prov = issueProviderEl?.value || 'github';
    if (issueEmailWrapEl) {
      issueEmailWrapEl.classList.toggle('es-hidden', prov !== 'jira');
    }
    if (issueEndpointEl) {
      issueEndpointEl.placeholder =
        prov === 'jira'
          ? 'https://your-org.atlassian.net'
          : prov === 'linear'
          ? 'https://api.linear.app/graphql'
          : 'https://api.github.com';
    }
    if (issueProjectEl) {
      issueProjectEl.placeholder =
        prov === 'jira' ? 'SEC' : prov === 'linear' ? 'team-uuid-or-id' : 'acme-org/web-app';
    }
  }
  issueProviderEl?.addEventListener('change', syncIssueProviderFields);
  syncIssueProviderFields();

  issueFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    clearFieldInvalid(issueProjectEl, issueErrorEl);
    clearFieldInvalid(issueTokenEl, issueErrorEl);
    clearFieldInvalid(issueFindingsEl, issueErrorEl);

    const provider = issueProviderEl?.value || 'github';
    const projectVal = issueProjectEl?.value?.trim() || '';
    const endpointVal = issueEndpointEl?.value?.trim() || '';
    const emailVal = issueEmailEl?.value?.trim() || '';
    const tokenVal = issueTokenEl?.value || '';
    // Immediately clear password field so token never lingers in DOM
    if (issueTokenEl) issueTokenEl.value = '';

    if (!projectVal) {
      setFieldInvalid(issueProjectEl, issueErrorEl, 'Project / Repository identifier is required.');
      return;
    }
    if (!tokenVal.trim()) {
      setFieldInvalid(issueTokenEl, issueErrorEl, 'Tracker API token is required.');
      return;
    }
    if (endpointVal && !isSafeExternalOrApiUrl(endpointVal)) {
      setFieldInvalid(issueEndpointEl, issueErrorEl, 'API endpoint must be a valid http:// or https:// URL.');
      return;
    }

    let findings;
    try {
      findings = JSON.parse(issueFindingsEl?.value?.trim() || '[]');
    } catch (err) {
      setFieldInvalid(issueFindingsEl, issueErrorEl, `Invalid Findings JSON: ${err.message}`);
      return;
    }

    let config;
    if (provider === 'github') {
      const parts = projectVal.split('/').map(s => s.trim()).filter(Boolean);
      if (parts.length !== 2) {
        setFieldInvalid(issueProjectEl, issueErrorEl, 'GitHub repository must be in "owner/repo" format.');
        return;
      }
      config = {
        owner: parts[0],
        repo: parts[1],
        token: tokenVal,
        ...(endpointVal ? { apiUrl: endpointVal } : {})
      };
    } else if (provider === 'jira') {
      if (!endpointVal || !emailVal) {
        showAlert(issueErrorEl, 'Jira requires both API Base URL and Jira Account Email.', 'danger');
        return;
      }
      config = {
        baseUrl: endpointVal,
        projectKey: projectVal,
        email: emailVal,
        apiToken: tokenVal
      };
    } else {
      config = {
        teamId: projectVal,
        apiKey: tokenVal,
        ...(endpointVal ? { apiUrl: endpointVal } : {})
      };
    }

    try {
      const res = await apiFetchJson('/api/issues/sync', {
        method: 'POST',
        body: JSON.stringify({
          provider,
          config,
          findings,
          dryRun: Boolean(issueDryRunEl?.checked),
          minSeverity: issueMinSevEl?.value || 'MEDIUM'
        })
      });

      const s = res?.summary || {};
      const rows = [
        ...(Array.isArray(res?.created) ? res.created : []),
        ...(Array.isArray(res?.updated) ? res.updated : []),
        ...(Array.isArray(res?.closed) ? res.closed : []),
        ...(Array.isArray(res?.unchanged) ? res.unchanged : [])
      ];

      if (issueResultsEl) {
        issueResultsEl.innerHTML = `
          <div class="es-inline-list">
            <span class="es-pill es-pill--info">Mode: ${res?.dryRun ? 'Dry-Run Preview' : 'Live Sync'}</span>
            <span class="es-pill es-pill--success">Created: ${escapeHtml(s.createdCount ?? 0)}</span>
            <span class="es-pill es-pill--warning">Updated: ${escapeHtml(s.updatedCount ?? 0)}</span>
            <span class="es-pill es-pill--neutral">Closed: ${escapeHtml(s.closedCount ?? 0)}</span>
            <span class="es-pill es-pill--neutral">Unchanged: ${escapeHtml(s.unchangedCount ?? 0)}</span>
            ${Number(s.errorCount) > 0 ? `<span class="es-pill es-pill--danger">Errors: ${escapeHtml(s.errorCount)}</span>` : ''}
          </div>
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">Action</th>
                  <th scope="col">Issue / Key</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Title</th>
                  <th scope="col">Fingerprint</th>
                </tr>
              </thead>
              <tbody>
                ${rows.length === 0
                  ? '<tr><td colspan="5">No actionable issue sync changes for current threshold.</td></tr>'
                  : rows.map(item => `
                    <tr>
                      <td>${statusPillHtml(item.action)}</td>
                      <td>${escapeHtml(item.issueKey || (item.dryRun ? '(dry-run)' : 'pending'))}</td>
                      <td>${severityPillHtml(item.severity)}</td>
                      <td>${escapeHtml(item.title || '')}</td>
                      <td><code class="es-code">${escapeHtml(item.fingerprint || '')}</code></td>
                    </tr>
                  `).join('')}
              </tbody>
            </table>
          </div>
        `;
        issueResultsEl.classList.remove('es-hidden');
      }
    } catch (err) {
      showAlert(issueErrorEl, `Issue tracker sync failed: ${err.message}`, 'danger');
    }
  });

  // ── Section 5: Enterprise Ops (RBAC, Vault Rotation, Triage, VPC, EASM, Board) ──
  async function refreshAuthMe() {
    hideAlert(authErrorEl);
    try {
      const data = await apiFetchJson('/api/auth/me');
      const principal = (data?.principal && typeof data.principal === 'object') ? data.principal : {};
      currentTenantId = principal.tenantId || data?.tenantId || 'default';
      const resolvedRole = principal.role || data?.role || (data?.authEnabled === false ? 'local-admin' : 'member');
      const resolvedIdentity = principal.email || principal.userId || principal.id || data?.userId || data?.keyId || 'local-operator';
      if (headerAuthPill) {
        headerAuthPill.textContent = data?.authenticated
          ? `RBAC: ${resolvedRole} @ ${currentTenantId}`
          : `Mode: ${data?.mode || 'local-single-user'}`;
      }
      if (authStatusBoxEl) {
        authStatusBoxEl.className = `es-alert ${data?.authenticated ? 'es-alert--success' : 'es-alert--info'}`;
        authStatusBoxEl.textContent = data?.authenticated
          ? `Authenticated as ${resolvedIdentity} · Role: ${resolvedRole} · Tenant: ${currentTenantId}`
          : `Auth Mode: ${data?.mode || 'local-single-user'} (Unauthenticated local mode or awaiting RBAC sign-in).`;
      }
    } catch (err) {
      if (headerAuthPill) headerAuthPill.textContent = 'Auth: Offline';
      if (authStatusBoxEl) showAlert(authStatusBoxEl, `Could not check /api/auth/me: ${err.message}`, 'warning');
    }
  }

  authFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    hideAlert(authErrorEl);
    const identity = authEmailEl?.value?.trim() || '';
    const tenantId = authTenantEl?.value?.trim() || '';
    const password = authPasswordEl?.value || '';
    if (authPasswordEl) authPasswordEl.value = '';
    if (!identity || !password) {
      showAlert(authErrorEl, 'Email/User ID and password are required.', 'danger');
      return;
    }

    try {
      const bodyPayload = identity.includes('@')
        ? { email: identity, password, ...(tenantId ? { tenantId } : {}) }
        : { userId: identity, password, ...(tenantId ? { tenantId } : {}) };
      const data = await apiFetchJson('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(bodyPayload)
      });
      activeBearerToken = data?.token || data?.accessToken || '';
      syncAuthSessionFromResponse({ ...data, authenticated: true });
      await refreshAuthPermissions();
      syncSubtabVisibility();
      await refreshAllP3();
    } catch (err) {
      showAlert(authErrorEl, `Login failed: ${err.message}`, 'danger');
    }
  });

  rootEl.querySelector('[data-es-action="auth-logout"]')?.addEventListener('click', async () => {
    clearActiveBearerToken();
    await logoutSession();
    await refreshAllP3();
  });

  function renderVaultRotationStatus(statusData) {
    if (!vaultRotationStatusEl) return;
    const st = normalizeVaultStatusData(statusData);
    const badgeHtml = st.canRetirePreviousKeys
      ? '<span class="es-pill es-pill--success">✅ Ready to Retire Previous Keys</span>'
      : '<span class="es-pill es-pill--warning">⚠️ Stale Keys Need Re-Encryption</span>';

    vaultRotationStatusEl.innerHTML = `
      <div class="es-rotation-metrics">
        <div class="es-rotation-metric">
          <span class="es-rotation-label">Active Key ID</span>
          <span class="es-rotation-value"><code class="es-code">${escapeHtml(st.activeKeyId)}</code></span>
        </div>
        <div class="es-rotation-metric">
          <span class="es-rotation-label">Previous Keys Loaded</span>
          <span class="es-rotation-value">${escapeHtml(st.previousKeysCount)}</span>
        </div>
        <div class="es-rotation-metric">
          <span class="es-rotation-label">Vault Secrets (Current / Stale)</span>
          <span class="es-rotation-value">${escapeHtml(st.vaultCurrent)} / ${escapeHtml(st.vaultStale)}</span>
        </div>
        <div class="es-rotation-metric">
          <span class="es-rotation-label">Encrypted System Variables (Current / Stale)</span>
          <span class="es-rotation-value">${escapeHtml(st.sysCurrent)} / ${escapeHtml(st.sysStale)}</span>
        </div>
      </div>
      ${badgeHtml}
    `;
  }

  async function refreshVaultStatus() {
    if (!vaultRotationStatusEl) return;
    try {
      const data = await apiFetchJson(`/api/vault/status?tenantId=${encodeURIComponent(currentTenantId)}`);
      renderVaultRotationStatus(data);
    } catch (err) {
      vaultRotationStatusEl.innerHTML = `
        <div class="es-rotation-metrics">
          <div class="es-rotation-metric">
            <span class="es-rotation-label">Active Key ID</span>
            <span class="es-rotation-value">Unavailable</span>
          </div>
        </div>
        <span class="es-pill es-pill--neutral">${escapeHtml(err.message)}</span>
      `;
    }
  }

  async function refreshVaultSecrets() {
    hideAlert(vaultFeedbackEl);
    if (!vaultTbodyEl) return;
    try {
      const data = await apiFetchJson(`/api/vault/secrets?tenantId=${encodeURIComponent(currentTenantId)}`);
      const secrets = Array.isArray(data?.secrets) ? data.secrets : [];
      if (secrets.length === 0) {
        vaultTbodyEl.innerHTML = '<tr><td colspan="6">No secrets stored in vault for this tenant.</td></tr>';
        return;
      }
      vaultTbodyEl.innerHTML = secrets.map(sec => {
        const needsRot = Boolean(sec.needsRotation);
        const rotPill = needsRot
          ? '<span class="es-pill es-pill--warning">Needs Rotation</span>'
          : '<span class="es-pill es-pill--success">Current</span>';
        return `
          <tr>
            <td><code class="es-code">${escapeHtml(sec.name)}</code></td>
            <td><code class="es-code">${escapeHtml(sec.maskedPreview || '••••')}</code></td>
            <td><code class="es-code">${escapeHtml(sec.keyId || 'legacy-v1')}</code></td>
            <td>${rotPill}</td>
            <td>${escapeHtml(sec.updatedAt ? new Date(sec.updatedAt).toLocaleString() : '—')}</td>
            <td>
              <button type="button" class="es-btn es-btn--danger es-btn--compact" data-es-vault-delete="${escapeHtml(sec.name)}">🗑️ Delete</button>
            </td>
          </tr>
        `;
      }).join('');

      vaultTbodyEl.querySelectorAll('[data-es-vault-delete]')?.forEach(btn => {
        btn.addEventListener('click', async () => {
          const name = btn.getAttribute('data-es-vault-delete');
          if (!name) return;
          try {
            await apiFetchJson(
              `/api/vault/secrets?name=${encodeURIComponent(name)}&tenantId=${encodeURIComponent(currentTenantId)}`,
              { method: 'DELETE' }
            );
            showAlert(vaultFeedbackEl, `Deleted vault secret "${name}".`, 'success');
            await Promise.allSettled([refreshVaultSecrets(), refreshVaultStatus()]);
          } catch (err) {
            showAlert(vaultFeedbackEl, `Delete failed: ${err.message}`, 'danger');
          }
        });
      });
    } catch (err) {
      vaultTbodyEl.innerHTML = '<tr><td colspan="6">Vault unavailable (enable SECSCAN_VAULT_KEY or sign in).</td></tr>';
      showAlert(vaultFeedbackEl, `Vault status: ${err.message}`, 'warning');
    }
  }

  vaultReencryptBtnEl?.addEventListener('click', async () => {
    hideAlert(vaultFeedbackEl);
    vaultReencryptBtnEl.disabled = true;
    const origText = vaultReencryptBtnEl.textContent;
    vaultReencryptBtnEl.textContent = '⏳ Re-Encrypting...';
    try {
      const res = await apiFetchJson('/api/vault/reencrypt', {
        method: 'POST',
        body: JSON.stringify({ tenantId: currentTenantId })
      });
      const r = normalizeVaultReencryptData(res);
      showAlert(
        vaultFeedbackEl,
        `Re-encryption under key ${r.activeKeyId}: Vault Secrets (${r.vaultRotated} rotated, ${r.vaultCurrent} current, ${r.vaultFailed} failed) · System Variables (${r.sysRotated} rotated, ${r.sysCurrent} current, ${r.sysFailed} failed).`,
        r.totalFailed > 0 ? 'warning' : 'success'
      );
      await Promise.allSettled([refreshVaultStatus(), refreshVaultSecrets()]);
    } catch (err) {
      showAlert(vaultFeedbackEl, `Key rotation re-encryption failed: ${err.message}`, 'danger');
    } finally {
      vaultReencryptBtnEl.disabled = false;
      vaultReencryptBtnEl.textContent = origText;
    }
  });

  vaultFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    hideAlert(vaultFeedbackEl);
    const name = vaultNameEl?.value?.trim() || '';
    const value = vaultValueEl?.value || '';
    if (vaultValueEl) vaultValueEl.value = '';
    if (!name || !value) {
      showAlert(vaultFeedbackEl, 'Secret name and value are required.', 'danger');
      return;
    }
    try {
      await apiFetchJson('/api/vault/secrets', {
        method: 'POST',
        body: JSON.stringify({ name, value, tenantId: currentTenantId })
      });
      if (vaultNameEl) vaultNameEl.value = '';
      showAlert(vaultFeedbackEl, `Encrypted and stored secret "${name}".`, 'success');
      await Promise.allSettled([refreshVaultSecrets(), refreshVaultStatus()]);
    } catch (err) {
      showAlert(vaultFeedbackEl, `Vault save failed: ${err.message}`, 'danger');
    }
  });

  // ── Findings Triage & Risk Acceptance Manager ───────────────────────────
  async function refreshFindingsTriage() {
    hideAlert(triageFeedbackEl);
    if (!triageTbodyEl) return;
    try {
      const data = await apiFetchJson(`/api/findings/triage?tenantId=${encodeURIComponent(currentTenantId)}&includeExpired=1`);
      const records = Array.isArray(data?.records)
        ? data.records
        : Array.isArray(data?.triage)
        ? data.triage
        : Array.isArray(data?.items)
        ? data.items
        : [];
      if (records.length === 0) {
        triageTbodyEl.innerHTML = '<tr><td colspan="7">No triage decisions or risk acceptances recorded for this tenant.</td></tr>';
        return;
      }
      triageTbodyEl.innerHTML = records.map(rec => {
        const expText = rec.expiresAt ? new Date(rec.expiresAt).toLocaleString() : 'Never';
        const suppressionPill = rec.activeSuppression
          ? '<span class="es-pill es-pill--success">Active</span>'
          : rec.expired
          ? '<span class="es-pill es-pill--danger">Expired (Re-activated)</span>'
          : '<span class="es-pill es-pill--neutral">Inactive</span>';
        return `
          <tr>
            <td><code class="es-code">${escapeHtml(rec.fingerprint)}</code></td>
            <td>
              <div><code class="es-code">${escapeHtml(rec.checkId || '—')}</code></div>
              <div class="es-help">${escapeHtml(rec.target || rec.title || '—')}</div>
            </td>
            <td>${triageStatusPillHtml(rec.status)}</td>
            <td>${escapeHtml(rec.reason || '—')}</td>
            <td>${escapeHtml(expText)}</td>
            <td>${suppressionPill}</td>
            <td>
              <button type="button" class="es-btn es-btn--danger es-btn--compact" data-es-triage-delete="${escapeHtml(rec.fingerprint)}">🗑️ Delete</button>
            </td>
          </tr>
        `;
      }).join('');

      triageTbodyEl.querySelectorAll('[data-es-triage-delete]')?.forEach(btn => {
        btn.addEventListener('click', async () => {
          const fp = btn.getAttribute('data-es-triage-delete');
          if (!fp) return;
          try {
            await apiFetchJson(
              `/api/findings/triage?fingerprint=${encodeURIComponent(fp)}&tenantId=${encodeURIComponent(currentTenantId)}`,
              { method: 'DELETE' }
            );
            showAlert(triageFeedbackEl, `Deleted triage rule "${fp}".`, 'success');
            await Promise.allSettled([refreshFindingsTriage(), refreshExecutiveReport()]);
          } catch (err) {
            showAlert(triageFeedbackEl, `Delete triage failed: ${err.message}`, 'danger');
          }
        });
      });
    } catch (err) {
      triageTbodyEl.innerHTML = '<tr><td colspan="7">Findings triage unavailable (sign in or check server status).</td></tr>';
      showAlert(triageFeedbackEl, `Findings triage status: ${err.message}`, 'warning');
    }
  }

  triageFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    clearFieldInvalid(triageFpEl, triageFeedbackEl);
    clearFieldInvalid(triageCheckEl, triageFeedbackEl);
    clearFieldInvalid(triageTargetEl, triageFeedbackEl);
    clearFieldInvalid(triageReasonEl, triageFeedbackEl);
    clearFieldInvalid(triageExpiresEl, triageFeedbackEl);

    const fingerprint = triageFpEl?.value?.trim() || '';
    const checkId = triageCheckEl?.value?.trim() || '';
    const target = triageTargetEl?.value?.trim() || '';
    const status = triageStatusEl?.value || 'accepted_risk';
    const reason = triageReasonEl?.value?.trim() || '';
    const rawExpires = triageExpiresEl?.value?.trim() || '';

    if (!fingerprint && !checkId && !target) {
      setFieldInvalid(triageFpEl, triageFeedbackEl, 'Provide a Finding Fingerprint or a Check ID / Target URL.');
      return;
    }
    if (target && (/[\x00-\x1f\x7f]/.test(target) || /^(?:javascript|data|vbscript|file):/i.test(target))) {
      setFieldInvalid(triageTargetEl, triageFeedbackEl, 'Target URL contains an unsafe scheme or invalid characters.');
      return;
    }
    if ((status === 'accepted_risk' || status === 'false_positive') && reason.length < 3) {
      setFieldInvalid(triageReasonEl, triageFeedbackEl, `Justification reason (min 3 characters) is required for "${status}".`);
      return;
    }

    const parsedExp = normalizeOptionalExpiryIso(rawExpires);
    if (!parsedExp.valid) {
      setFieldInvalid(triageExpiresEl, triageFeedbackEl, parsedExp.error || 'Invalid expiry date.');
      return;
    }

    const payload = {
      tenantId: currentTenantId,
      status,
      reason,
      expiresAt: parsedExp.iso,
      ...(fingerprint ? { fingerprint } : {}),
      ...(checkId ? { checkId } : {}),
      ...(target ? { target } : {}),
      ...(!fingerprint && (checkId || target)
        ? {
            finding: {
              ...(checkId ? { checkId } : {}),
              ...(target ? { target } : {})
            }
          }
        : {})
    };

    try {
      const saved = await apiFetchJson('/api/findings/triage', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      const rec = saved?.record || saved || {};
      if (triageFpEl) triageFpEl.value = '';
      if (triageReasonEl) triageReasonEl.value = '';
      if (triageExpiresEl) triageExpiresEl.value = '';
      showAlert(
        triageFeedbackEl,
        `Saved triage rule "${rec.status || status}" for ${rec.fingerprint || fingerprint || checkId}.`,
        'success'
      );
      await Promise.allSettled([refreshFindingsTriage(), refreshExecutiveReport()]);
    } catch (err) {
      showAlert(triageFeedbackEl, `Save triage rule failed: ${err.message}`, 'danger');
    }
  });

  // ── VPC Runners & Jobs ──────────────────────────────────────────────────
  async function refreshRunnersAndJobs() {
    hideAlert(runnerFeedbackEl);
    try {
      const [runnersRes, jobsRes] = await Promise.all([
        apiFetchJson('/api/runners'),
        apiFetchJson('/api/runners/jobs')
      ]);
      const runners = Array.isArray(runnersRes?.runners) ? runnersRes.runners : [];
      const jobs = Array.isArray(jobsRes?.jobs) ? jobsRes.jobs : [];

      if (runnersTbodyEl) {
        runnersTbodyEl.innerHTML = runners.length === 0
          ? '<tr><td colspan="4">No outbound VPC runners registered yet.</td></tr>'
          : runners.map(r => `
            <tr>
              <td><code class="es-code">${escapeHtml(r.runnerId)}</code></td>
              <td>${escapeHtml(r.name || r.runnerId)}</td>
              <td>${(r.labels || []).map(l => `<span class="es-pill es-pill--neutral">${escapeHtml(l)}</span>`).join(' ') || '—'}</td>
              <td>${escapeHtml(r.lastSeenAt ? new Date(r.lastSeenAt).toLocaleString() : 'Never')}</td>
            </tr>
          `).join('');
      }

      if (runnerJobsTbodyEl) {
        runnerJobsTbodyEl.innerHTML = jobs.length === 0
          ? '<tr><td colspan="4">No VPC runner jobs queued.</td></tr>'
          : jobs.map(j => `
            <tr>
              <td><code class="es-code">${escapeHtml(j.jobId)}</code></td>
              <td>${escapeHtml(j.target)}</td>
              <td>${statusPillHtml(j.status)}</td>
              <td>${escapeHtml(j.leasedBy || 'Unassigned')}</td>
            </tr>
          `).join('');
      }
    } catch (err) {
      showAlert(runnerFeedbackEl, `Could not load VPC runners: ${err.message}`, 'warning');
    }
  }

  runnerFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    hideAlert(runnerFeedbackEl);
    const target = runnerTargetEl?.value?.trim() || '';
    if (!target || !isSafeExternalOrApiUrl(target)) {
      showAlert(runnerFeedbackEl, 'Enter a valid http:// or https:// job target URL.', 'danger');
      return;
    }
    const labels = (runnerLabelsEl?.value || '')
      .split(',')
      .map(s => s.trim())
      .filter(Boolean);
    try {
      const res = await apiFetchJson('/api/runners/jobs', {
        method: 'POST',
        body: JSON.stringify({
          target,
          profile: runnerProfileEl?.value || 'smart',
          labels,
          allowPrivate: Boolean(runnerAllowPrivEl?.checked),
          tenantId: currentTenantId
        })
      });
      showAlert(runnerFeedbackEl, `Enqueued VPC job ${res?.job?.jobId || ''}.`, 'success');
      await refreshRunnersAndJobs();
    } catch (err) {
      showAlert(runnerFeedbackEl, `Enqueue failed: ${err.message}`, 'danger');
    }
  });

  // ── EASM Drift Monitor ──────────────────────────────────────────────────
  rootEl.querySelector('[data-es-action="load-sample-easm"]')?.addEventListener('click', () => {
    if (easmDomainEl) easmDomainEl.value = 'example.com';
    if (easmBaselineEl) easmBaselineEl.value = JSON.stringify(SAMPLE_EASM_BASELINE, null, 2);
    if (easmCurrentEl) easmCurrentEl.value = JSON.stringify(SAMPLE_EASM_CURRENT, null, 2);
    hideAlert(easmErrorEl);
  });

  easmFormEl?.addEventListener('submit', async e => {
    e.preventDefault();
    hideAlert(easmErrorEl);
    const domain = easmDomainEl?.value?.trim() || '';
    const rawBase = easmBaselineEl?.value?.trim() || '';
    const rawCurr = easmCurrentEl?.value?.trim() || '';
    if (!domain) {
      showAlert(easmErrorEl, 'Root public domain is required.', 'danger');
      return;
    }
    let baselineInventory;
    let currentInventory;
    if (rawBase) {
      try {
        baselineInventory = JSON.parse(rawBase);
      } catch (err) {
        showAlert(easmErrorEl, `Invalid Baseline Inventory JSON: ${err.message}`, 'danger');
        return;
      }
    }
    try {
      currentInventory = JSON.parse(rawCurr || '{"assets":[]}');
    } catch (err) {
      showAlert(easmErrorEl, `Invalid Current Inventory JSON: ${err.message}`, 'danger');
      return;
    }

    try {
      const diff = await apiFetchJson('/api/easm/diff', {
        method: 'POST',
        body: JSON.stringify({
          domain,
          ...(baselineInventory !== undefined ? { baselineInventory } : {}),
          currentInventory
        })
      });
      const alerts = Array.isArray(diff?.alerts) ? diff.alerts : [];
      if (easmResultsEl) {
        easmResultsEl.innerHTML = `
          <div class="es-inline-list">
            <span class="es-pill ${diff?.hasDrift ? 'es-pill--warning' : 'es-pill--success'}">${diff?.hasDrift ? 'Drift Detected' : 'No Drift'}</span>
            <span class="es-pill es-pill--info">Added Hosts: ${escapeHtml(diff?.addedAssets?.length ?? 0)}</span>
            <span class="es-pill es-pill--neutral">Removed Hosts: ${escapeHtml(diff?.removedAssets?.length ?? 0)}</span>
            <span class="es-pill es-pill--danger">New Ports: ${escapeHtml(diff?.newExposedPorts?.length ?? 0)}</span>
            <span class="es-pill es-pill--warning">TLS Changes: ${escapeHtml(diff?.tlsChanges?.length ?? 0)}</span>
            <span class="es-pill es-pill--neutral">Risk Delta: ${escapeHtml(diff?.riskScoreDelta ?? 0)}</span>
          </div>
          <div class="es-table-wrap">
            <table class="es-table">
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">Alert Type</th>
                  <th scope="col">Host</th>
                  <th scope="col">Message</th>
                </tr>
              </thead>
              <tbody>
                ${alerts.length === 0
                  ? '<tr><td colspan="4">No surface drift alerts detected.</td></tr>'
                  : alerts.map(a => `
                    <tr>
                      <td>${severityPillHtml(a.severity)}</td>
                      <td><code class="es-code">${escapeHtml(a.type)}</code></td>
                      <td><code class="es-code">${escapeHtml(a.host)}</code></td>
                      <td>${escapeHtml(a.message)}</td>
                    </tr>
                  `).join('')}
              </tbody>
            </table>
          </div>
        `;
        easmResultsEl.classList.remove('es-hidden');
      }
    } catch (err) {
      showAlert(easmErrorEl, `EASM drift check failed: ${err.message}`, 'danger');
    }
  });

  // ── Executive Board & Compliance Report ─────────────────────────────────
  async function refreshExecutiveReport() {
    hideAlert(execErrorEl);
    try {
      const m = await apiFetchJson('/api/reports/executive');
      const trend = String(m?.riskTrend || 'STABLE').toUpperCase();
      const trendCls = trend === 'IMPROVING' ? 'es-pill--success' : trend === 'DEGRADING' ? 'es-pill--danger' : 'es-pill--neutral';
      const mttrText = m?.overallMttrHours !== null && m?.overallMttrHours !== undefined ? `${m.overallMttrHours} hrs` : 'N/A';
      const readinessPct = m?.complianceReadiness?.overallReadinessPct ?? 100;
      const frameworks = Array.isArray(m?.complianceReadiness?.frameworks) ? m.complianceReadiness.frameworks : [];
      const hasAcceptedRisk = m?.acceptedRiskCount !== undefined && m?.acceptedRiskCount !== null;
      const hasFpSuppressed = m?.falsePositiveSuppressedCount !== undefined && m?.falsePositiveSuppressedCount !== null;
      const acceptedRiskCount = Number(m?.acceptedRiskCount ?? 0) || 0;
      const fpSuppressedCount = Number(m?.falsePositiveSuppressedCount ?? 0) || 0;

      if (execResultsEl) {
        execResultsEl.innerHTML = `
          <div class="es-kpi-grid">
            <article class="es-kpi-card">
              <span class="es-kpi-label">Security Grade</span>
              <strong class="es-kpi-value">${escapeHtml(m?.latestGrade || 'A+')}</strong>
              <span class="es-kpi-note">Risk Score: ${escapeHtml(m?.latestRiskScore ?? 0)}</span>
            </article>
            <article class="es-kpi-card">
              <span class="es-kpi-label">Risk Trend</span>
              <strong class="es-kpi-value"><span class="es-pill ${trendCls}">${escapeHtml(trend)}</span></strong>
              <span class="es-kpi-note">${escapeHtml(m?.totalScans ?? 0)} scans · ${escapeHtml(m?.uniqueTargets ?? 0)} targets</span>
            </article>
            <article class="es-kpi-card es-kpi-card--success">
              <span class="es-kpi-label">SLA Compliance</span>
              <strong class="es-kpi-value">${escapeHtml(m?.slaCompliancePct ?? 100)}%</strong>
              <span class="es-kpi-note">${escapeHtml(m?.slaBreaches?.length ?? 0)} SLA breach(es)</span>
            </article>
            <article class="es-kpi-card">
              <span class="es-kpi-label">Mean Time to Resolve</span>
              <strong class="es-kpi-value">${escapeHtml(mttrText)}</strong>
              <span class="es-kpi-note">Resolved: ${escapeHtml(m?.resolvedCount ?? 0)} · Open: ${escapeHtml(m?.openFindingsCount ?? 0)}</span>
            </article>
          </div>
          <div class="es-inline-list">
            <span class="es-pill es-pill--info">Compliance Readiness: ${escapeHtml(readinessPct)}%</span>
            ${hasAcceptedRisk ? `<span class="es-pill ${acceptedRiskCount > 0 ? 'es-pill--warning' : 'es-pill--neutral'}">Accepted Risk: ${escapeHtml(acceptedRiskCount)}</span>` : ''}
            ${hasFpSuppressed ? `<span class="es-pill ${fpSuppressedCount > 0 ? 'es-pill--info' : 'es-pill--neutral'}">False Positive Suppressed: ${escapeHtml(fpSuppressedCount)}</span>` : ''}
            ${frameworks.map(fw => `
              <span class="es-pill ${fw.status === 'READY' ? 'es-pill--success' : fw.status === 'ATTENTION' ? 'es-pill--warning' : 'es-pill--danger'}">${escapeHtml(fw.framework)}: ${escapeHtml(fw.readinessPct)}%</span>
            `).join('')}
          </div>
        `;
      }
    } catch (err) {
      showAlert(execErrorEl, `Executive report failed: ${err.message}`, 'warning');
    }
  }

  execHtmlLinkEl?.addEventListener('click', async e => {
    const href = execHtmlLinkEl.getAttribute('href') || '';
    if (!isSafeExternalOrApiUrl(href)) {
      e.preventDefault();
      showAlert(execErrorEl, 'Blocked unsafe executive report URL.', 'danger');
      return;
    }
    if (activeBearerToken && typeof window !== 'undefined' && typeof Blob !== 'undefined') {
      e.preventDefault();
      try {
        const res = await fetch(href, {
          headers: { Authorization: `Bearer ${activeBearerToken}` }
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const htmlText = await res.text();
        const blobUrl = URL.createObjectURL(new Blob([htmlText], { type: 'text/html;charset=utf-8' }));
        window.open(blobUrl, '_blank', 'noopener,noreferrer');
        setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      } catch (err) {
        showAlert(execErrorEl, `Failed to open HTML Board Report: ${err.message}`, 'danger');
      }
    }
  });

  function syncSubtabVisibility() {
    applyPermissionVisibility(rootEl);
    const activeBtn = typeof rootEl.querySelector === 'function' ? rootEl.querySelector('.es-subnav-btn.is-active') : null;
    if (activeBtn && typeof activeBtn.classList?.contains === 'function' && activeBtn.classList.contains('hidden')) {
      const firstVisible = Array.from(rootEl.querySelectorAll('.es-subnav-btn') || []).find(
        b => !(typeof b.classList?.contains === 'function' && b.classList.contains('hidden'))
      );
      firstVisible?.click?.();
    }
  }

  async function refreshAllP3() {
    await refreshAuthMe();
    const tasks = [];
    if (hasPermission('vault:read')) {
      tasks.push(refreshVaultStatus(), refreshVaultSecrets());
    }
    if (hasPermission('scans:read')) {
      tasks.push(refreshFindingsTriage(), refreshRunnersAndJobs());
    }
    if (hasPermission('reports:read')) {
      tasks.push(refreshExecutiveReport());
    }
    await Promise.allSettled(tasks);
  }

  rootEl.querySelector('[data-es-action="refresh-p3"]')?.addEventListener('click', refreshAllP3);
  rootEl.querySelector('[data-es-action="refresh-vault"]')?.addEventListener('click', async () => {
    await Promise.allSettled([refreshVaultStatus(), refreshVaultSecrets()]);
  });
  rootEl.querySelector('[data-es-action="refresh-triage"]')?.addEventListener('click', refreshFindingsTriage);
  rootEl.querySelector('[data-es-action="refresh-runners"]')?.addEventListener('click', refreshRunnersAndJobs);
  rootEl.querySelector('[data-es-action="refresh-exec"]')?.addEventListener('click', refreshExecutiveReport);

  const adminAccessMountEl = rootEl.querySelector('[data-es-role="admin-access-mount"]');
  if (adminAccessMountEl) {
    mountAdminAccessPanel(adminAccessMountEl);
  }
  syncSubtabVisibility();

  if (unsubscribeEnterpriseAuth) {
    unsubscribeEnterpriseAuth();
    unsubscribeEnterpriseAuth = null;
  }
  unsubscribeEnterpriseAuth = subscribeAuthChange(nextAuth => {
    currentTenantId = nextAuth?.tenantId || 'default';
    if (!nextAuth?.authenticated) {
      activeBearerToken = '';
    }
    void refreshAuthMe();
    syncSubtabVisibility();
    if (adminAccessMountEl) {
      mountAdminAccessPanel(adminAccessMountEl);
    }
  });

  // Initial loads
  await Promise.allSettled([
    loadCveLabs(),
    refreshAuthMe()
  ]);

  void activeSubTab;
}
