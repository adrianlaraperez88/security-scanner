import { URL } from 'node:url';
import { fingerprintFinding } from './ci-gate.js';
import { extractFindingCveIds } from './html-report.js';
import { maskSecretValue } from './notify.js';
import { validateTargetUrl, resolveAndValidateTarget } from './validator.js';
import { dialPinnedSourceIpRequest } from './fetch.js';
import { evaluateAssetGate } from './guard.js';
import { mapCweToCompliance, buildProofBasedArtifact } from './compliance-proof.js';
import { redactSecretsInText } from './ai-advisor.js';
import { getCheckMeta } from './catalog.js';

export const TRACKER_PROVIDERS = Object.freeze(['jira', 'linear', 'github']);

const MAX_RESPONSE_BYTES = 512 * 1024; // 512 KiB
const DEFAULT_TIMEOUT_MS = 15000;

const SEVERITY_RANK = Object.freeze({
  NONE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
});

const STATUS_PRIORITY = Object.freeze({
  VULNERABLE: 2,
  SUSPICIOUS: 1
});

const JIRA_PRIORITY_MAP = Object.freeze({
  CRITICAL: 'Highest',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  NONE: 'Lowest'
});

const LINEAR_PRIORITY_MAP = Object.freeze({
  CRITICAL: 1,
  HIGH: 2,
  MEDIUM: 3,
  LOW: 4,
  NONE: 0
});

const INVISIBLE_RE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180E\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g;
const MULTILINE_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
const SINGLELINE_CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\r\n\t]+/g;
const TOKEN_CONTROL_CHAR_RE = /[\r\n\x00-\x1f\x7f]/;

const GITHUB_SLUG_RE = /^[A-Za-z0-9._-]{1,100}$/;
const JIRA_PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{0,31}$/i;
const JIRA_ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{0,31}-\d+$/i;
const LINEAR_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const FINGERPRINT_RE = /^fp_[0-9a-f]{16}$/i;

// ---------------------------------------------------------------------------
// Static GraphQL Operations for Linear (variables-only, zero interpolation)
// ---------------------------------------------------------------------------

const LINEAR_LIST_ISSUES_QUERY = `
query SecScanListOpenIssues($teamId: String!, $after: String) {
  issues(
    first: 100
    after: $after
    filter: {
      team: { id: { eq: $teamId } }
      state: { type: { nin: ["completed", "canceled"] } }
    }
  ) {
    nodes {
      id
      identifier
      title
      description
      url
      priority
      state {
        id
        name
        type
      }
      labels {
        nodes {
          id
          name
        }
      }
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
`.trim();

const LINEAR_WORKFLOW_STATES_QUERY = `
query SecScanTeamWorkflowStates($teamId: String!) {
  team(id: $teamId) {
    states {
      nodes {
        id
        name
        type
      }
    }
  }
}
`.trim();

const LINEAR_CREATE_ISSUE_MUTATION = `
mutation SecScanIssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      title
      url
      priority
    }
  }
}
`.trim();

const LINEAR_UPDATE_ISSUE_MUTATION = `
mutation SecScanIssueUpdate($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) {
    success
    issue {
      id
      identifier
      title
      url
      priority
    }
  }
}
`.trim();

const LINEAR_CREATE_COMMENT_MUTATION = `
mutation SecScanCommentCreate($input: CommentCreateInput!) {
  commentCreate(input: $input) {
    success
    comment {
      id
    }
  }
}
`.trim();

/**
 * Error thrown by Issue Tracker adapters and reconciliation engine.
 */
export class IssueTrackerError extends Error {
  constructor(message, statusCode = 400) {
    super(String(message ?? 'Issue tracker error'));
    this.name = 'IssueTrackerError';
    if (typeof statusCode === 'number' && Number.isFinite(statusCode)) {
      this.statusCode = statusCode;
    } else if (statusCode && typeof statusCode === 'object' && typeof statusCode.statusCode === 'number') {
      this.statusCode = statusCode.statusCode;
    } else {
      this.statusCode = 400;
    }
  }
}

// ---------------------------------------------------------------------------
// Sanitization, Secret Hygiene & Target Normalization
// ---------------------------------------------------------------------------

function normalizeSeverity(raw) {
  const upper = String(raw || 'NONE').trim().toUpperCase();
  return Object.hasOwn(SEVERITY_RANK, upper) ? upper : 'NONE';
}

function normalizeStatus(raw) {
  return String(raw || 'SAFE').trim().toUpperCase();
}

function stripControlAndBidi(val, { singleLine = false } = {}) {
  const raw = String(val ?? '').replace(INVISIBLE_RE, '');
  if (singleLine) {
    return raw.replace(SINGLELINE_CONTROL_RE, ' ').replace(/\s+/g, ' ').trim();
  }
  return raw
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(MULTILINE_CONTROL_RE, '')
    .trim();
}

function truncateText(val, maxLen) {
  const s = String(val ?? '');
  if (s.length <= maxLen) return s;
  return `${s.slice(0, Math.max(0, maxLen - 3))}...`;
}

function neutralizeCodeContent(val, maxLen = 1500) {
  const cleaned = stripControlAndBidi(val, { singleLine: false })
    .replace(/```/g, '` ` `');
  return truncateText(cleaned, maxLen);
}

function neutralizeInlineMarkdown(val, maxLen = 240) {
  const cleaned = stripControlAndBidi(val, { singleLine: true })
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  return truncateText(cleaned, maxLen);
}

function sanitizeLabelToken(val, maxLen = 64) {
  const cleaned = stripControlAndBidi(val, { singleLine: true })
    .replace(/\s+/g, '-')
    .replace(/[^A-Za-z0-9._:-]/g, '');
  return truncateText(cleaned, maxLen);
}

function redactTrackerSecrets(text, secretValues = []) {
  let out = String(text ?? '');
  for (const secret of secretValues) {
    if (typeof secret === 'string' && secret.length >= 4) {
      out = out.split(secret).join(maskSecretValue(secret));
    }
  }
  return redactSecretsInText(out);
}

function normalizeTargetOrigin(rawTarget) {
  const cleaned = stripControlAndBidi(rawTarget, { singleLine: true });
  if (!cleaned) return '';
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.origin.toLowerCase();
  } catch {
    return '';
  }
}

function validateTrackerSlug(value, label) {
  if (typeof value !== 'string') {
    throw new IssueTrackerError(`${label} must be a non-empty string`, 400);
  }
  const trimmed = value.trim();
  if (!GITHUB_SLUG_RE.test(trimmed) || trimmed === '.' || trimmed === '..' || trimmed.includes('..')) {
    throw new IssueTrackerError(`Invalid ${label} "${trimmed}": must match /^[A-Za-z0-9._-]{1,100}$/`, 400);
  }
  return trimmed;
}

function validateJiraProjectKey(value) {
  if (typeof value !== 'string' || !JIRA_PROJECT_KEY_RE.test(value.trim())) {
    throw new IssueTrackerError('Jira projectKey must be a valid alphanumeric project key (e.g. SEC)', 400);
  }
  return value.trim().toUpperCase();
}

function validateJiraIssueKey(issueKey) {
  const cleaned = String(issueKey ?? '').trim();
  if (!JIRA_ISSUE_KEY_RE.test(cleaned)) {
    throw new IssueTrackerError(`Invalid Jira issue key "${cleaned}"`, 400);
  }
  return cleaned;
}

function validateLinearId(id, label = 'Linear ID') {
  const cleaned = String(id ?? '').trim();
  if (!LINEAR_ID_RE.test(cleaned)) {
    throw new IssueTrackerError(`Invalid ${label}`, 400);
  }
  return cleaned;
}

function validateGitHubIssueNumber(issueNumber) {
  const raw = String(issueNumber ?? '').trim().replace(/^#/, '');
  if (!/^\d+$/.test(raw)) {
    throw new IssueTrackerError(`Invalid GitHub issue number "${raw}"`, 400);
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num <= 0) {
    throw new IssueTrackerError(`Invalid GitHub issue number "${raw}"`, 400);
  }
  return num;
}

// ---------------------------------------------------------------------------
// SSRF-Safe Outbound HTTP Client
// ---------------------------------------------------------------------------

function inferTrackerScopeRuleType(pattern) {
  const pat = String(pattern || '').trim();
  if (/^https?:\/\//i.test(pat)) return 'fuzzy_url';
  if (/\/\d{1,3}$/.test(pat)) return 'cidr';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(pat) || pat.includes(':')) return 'exact_ip';
  if (/^[\d.*]+$/.test(pat) && pat.includes('.')) return 'fuzzy_ip';
  return 'fuzzy_domain';
}

function normalizeTrackerScopeRules(scopeRules) {
  if (!scopeRules) return [];
  const rawList = Array.isArray(scopeRules)
    ? scopeRules
    : String(scopeRules).split(',').map(s => s.trim()).filter(Boolean);

  const normalized = [];
  for (const item of rawList) {
    if (!item) continue;
    if (typeof item === 'object') {
      const pattern = String(item.pattern ?? item.value ?? '').trim();
      if (!pattern) continue;
      const existingType = item.ruleType || item.rule_type || item.kind || item.type;
      const ruleType = existingType ? String(existingType).toLowerCase() : inferTrackerScopeRuleType(pattern);
      let isAllowed = true;
      if (typeof item.isAllowed === 'boolean') isAllowed = item.isAllowed;
      else if (typeof item.is_allowed === 'boolean') isAllowed = item.is_allowed;
      else if (typeof item.is_allowed === 'number') isAllowed = item.is_allowed !== 0;
      else {
        const act = String(item.action || item.effect || item.constraint_type || item.constraintType || '').toLowerCase();
        if (act === 'deny' || act === 'block') isAllowed = false;
      }
      normalized.push({
        ...item,
        ruleType,
        pattern,
        isAllowed,
        action: item.action || (isAllowed ? 'allow' : 'deny')
      });
      continue;
    }

    let raw = String(item).trim();
    if (!raw) continue;

    let isAllowed = true;
    if (raw.startsWith('!')) {
      isAllowed = false;
      raw = raw.slice(1).trim();
    } else if (/^deny:/i.test(raw)) {
      isAllowed = false;
      raw = raw.slice(5).trim();
    } else if (/^allow:/i.test(raw)) {
      isAllowed = true;
      raw = raw.slice(6).trim();
    }

    let ruleType = null;
    const typeMatch = raw.match(/^(exact_domain|fuzzy_domain|domain|exact_ip|fuzzy_ip|ip|cidr|exact_url|fuzzy_url|url):(.+)$/i);
    if (typeMatch) {
      const prefix = typeMatch[1].toLowerCase();
      ruleType = prefix === 'url' ? 'fuzzy_url' : prefix === 'domain' ? 'fuzzy_domain' : prefix;
      raw = typeMatch[2].trim();
    } else {
      ruleType = inferTrackerScopeRuleType(raw);
    }

    if (raw) {
      normalized.push({ ruleType, pattern: raw, isAllowed, action: isAllowed ? 'allow' : 'deny' });
    }
  }
  return normalized;
}

function validateEndpointSyntax(rawUrl, { allowPrivate = false, secretValues = [] } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new IssueTrackerError('Tracker API URL must be a non-empty string', 400);
  }
  const baseCheck = validateTargetUrl(rawUrl.trim(), { allowPrivate: Boolean(allowPrivate) });
  if (!baseCheck.valid) {
    throw new IssueTrackerError(
      redactTrackerSecrets(`Tracker endpoint blocked by SSRF policy: ${baseCheck.error}`, secretValues),
      400
    );
  }
  const parsed = new URL(baseCheck.normalized);
  if (!allowPrivate && parsed.protocol !== 'https:') {
    throw new IssueTrackerError('Tracker endpoint must use https:// unless allowPrivate is enabled', 400);
  }
  return baseCheck.normalized.replace(/\/+$/, '');
}

async function validateEndpointDns(urlString, {
  allowPrivate = false,
  dnsResolver = null,
  scopeRules = null,
  secretValues = []
} = {}) {
  const normalizedBase = validateEndpointSyntax(urlString, { allowPrivate, secretValues });
  const normalizedRules = normalizeTrackerScopeRules(scopeRules);

  if (normalizedRules.length > 0) {
    const preGate = evaluateAssetGate(normalizedBase, { rules: normalizedRules });
    if (preGate && preGate.allowed === false) {
      const hasIpAllowRule = normalizedRules.some(r =>
        r.isAllowed !== false &&
        r.action !== 'deny' &&
        r.action !== 'block' &&
        ['cidr', 'exact_ip', 'ip', 'fuzzy_ip'].includes(String(r.ruleType || '').toLowerCase())
      );
      if (preGate.code !== 'TARGET_OUT_OF_SCOPE' || !hasIpAllowRule) {
        throw new IssueTrackerError(
          redactTrackerSecrets(preGate.reason || 'Tracker endpoint blocked by scope rules', secretValues),
          403
        );
      }
    }
  }

  const resolved = await resolveAndValidateTarget(normalizedBase, {
    resolver: dnsResolver || undefined,
    allowPrivate: Boolean(allowPrivate)
  });
  if (!resolved.valid) {
    throw new IssueTrackerError(
      redactTrackerSecrets(
        `Tracker endpoint blocked by SSRF policy: ${resolved.reason || resolved.error || 'DNS validation failed'}`,
        secretValues
      ),
      400
    );
  }

  if (normalizedRules.length > 0) {
    const postGate = evaluateAssetGate(
      {
        url: resolved.normalized || normalizedBase,
        hostname: resolved.hostname,
        resolvedIps: resolved.resolvedIps
      },
      { rules: normalizedRules }
    );
    if (postGate && postGate.allowed === false) {
      throw new IssueTrackerError(
        redactTrackerSecrets(postGate.reason || 'Tracker endpoint blocked by scope rules', secretValues),
        403
      );
    }
  }

  return resolved;
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return null;
  const target = name.toLowerCase();
  if (typeof headers.get === 'function') {
    return headers.get(name) ?? headers.get(target) ?? null;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (String(k).toLowerCase() === target && v !== undefined && v !== null) {
      return Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return null;
}

async function readBoundedResponseText(res, secretValues = []) {
  const rawLen = getHeaderCaseInsensitive(res?.headers, 'content-length');
  if (rawLen !== null && rawLen !== '') {
    const parsedLen = Number(rawLen);
    if (Number.isFinite(parsedLen) && parsedLen > MAX_RESPONSE_BYTES) {
      throw new IssueTrackerError('Tracker API response exceeded 512 KiB size limit', 502);
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > MAX_RESPONSE_BYTES) {
            await reader.cancel().catch(() => {});
            throw new IssueTrackerError('Tracker API response exceeded 512 KiB size limit', 502);
          }
          chunks.push(Buffer.from(value));
        }
      }
      return Buffer.concat(chunks).toString('utf8');
    } catch (err) {
      if (err instanceof IssueTrackerError) throw err;
      throw new IssueTrackerError(
        redactTrackerSecrets(`Failed reading tracker response: ${err.message}`, secretValues),
        502
      );
    }
  }

  if (typeof res.text === 'function' || typeof res.text === 'string') {
    const text = typeof res.text === 'function' ? await res.text() : res.text;
    if (Buffer.byteLength(String(text ?? ''), 'utf8') > MAX_RESPONSE_BYTES) {
      throw new IssueTrackerError('Tracker API response exceeded 512 KiB size limit', 502);
    }
    return String(text ?? '');
  }

  if (typeof res.json === 'function') {
    const data = await res.json();
    const serialized = JSON.stringify(data ?? null);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_RESPONSE_BYTES) {
      throw new IssueTrackerError('Tracker API response exceeded 512 KiB size limit', 502);
    }
    return serialized;
  }

  return '';
}

async function safeTrackerRequest(url, {
  provider,
  method = 'GET',
  headers = {},
  body = undefined,
  fetcher = null,
  pinnedDialer = null,
  dnsResolver = null,
  allowPrivate = false,
  scopeRules = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  secretValues = []
} = {}) {
  const resolved = await validateEndpointDns(url, { allowPrivate, dnsResolver, scopeRules, secretValues });

  if (fetcher !== undefined && fetcher !== null && typeof fetcher !== 'function') {
    throw new IssueTrackerError('No fetch implementation available for outbound tracker request', 500);
  }
  const hasCustomFetcher = typeof fetcher === 'function' && fetcher !== globalThis.fetch;
  const activePinnedDialer = typeof pinnedDialer === 'function' ? pinnedDialer : dialPinnedSourceIpRequest;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (typeof timer?.unref === 'function') timer.unref();

  let res;
  try {
    if (hasCustomFetcher) {
      res = await fetcher(url, {
        method,
        redirect: 'manual',
        headers,
        ...(body !== undefined ? { body } : {}),
        signal: controller.signal
      });
    } else {
      const resolvedIps = Array.isArray(resolved?.resolvedIps) ? resolved.resolvedIps : [];
      if (resolvedIps.length === 0) {
        throw new IssueTrackerError(
          redactTrackerSecrets(`${provider} endpoint blocked by SSRF policy: no resolved IP addresses`, secretValues),
          400
        );
      }
      res = await activePinnedDialer(url, {
        method,
        headers,
        ...(body !== undefined ? { body } : {}),
        signal: controller.signal,
        timeout: timeoutMs,
        maxBytes: MAX_RESPONSE_BYTES + 1024,
        resolvedIps,
        pinnedIp: resolvedIps[0],
        tlsRejectUnauthorized: true
      });
    }
  } catch (err) {
    if (err instanceof IssueTrackerError) throw err;
    throw new IssueTrackerError(
      redactTrackerSecrets(`${provider} request failed: ${err.message}`, secretValues),
      502
    );
  } finally {
    clearTimeout(timer);
  }

  if (!res) {
    throw new IssueTrackerError(`${provider} returned empty response`, 502);
  }

  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    throw new IssueTrackerError(
      `${provider} outbound request rejected HTTP ${res.status || 'redirect'} redirect by SSRF policy`,
      400
    );
  }

  const rawText = await readBoundedResponseText(res, secretValues);

  if (res.ok === false || (typeof res.status === 'number' && res.status >= 400)) {
    const safeSnippet = redactTrackerSecrets(
      stripControlAndBidi(rawText, { singleLine: true }).slice(0, 300),
      secretValues
    );
    const status = typeof res.status === 'number' ? res.status : 502;
    throw new IssueTrackerError(
      `${provider} API error (HTTP ${status})${safeSnippet ? `: ${safeSnippet}` : ''}`,
      status
    );
  }

  if (!rawText.trim()) {
    return null;
  }

  try {
    return JSON.parse(rawText);
  } catch (err) {
    throw new IssueTrackerError(
      redactTrackerSecrets(`${provider} returned invalid JSON: ${err.message}`, secretValues),
      502
    );
  }
}

// ---------------------------------------------------------------------------
// Structured Finding Payload & Metadata Builders
// ---------------------------------------------------------------------------

function buildFindingIssueContext(finding, options = {}) {
  const f = finding && typeof finding === 'object' ? finding : {};
  const fingerprint = f.fingerprint && FINGERPRINT_RE.test(String(f.fingerprint))
    ? String(f.fingerprint).toLowerCase()
    : fingerprintFinding(f, options);

  const checkId = stripControlAndBidi(f.checkId || f.id || f.name || 'unknown', { singleLine: true });
  const meta = getCheckMeta(checkId);
  const rawTitle = f.subTitle || f.subtitle || f.title || f.name || (meta?.title) || checkId;
  const title = stripControlAndBidi(rawTitle, { singleLine: true }) || 'Security Finding';
  const severity = normalizeSeverity(f.severity);
  const status = normalizeStatus(f.status);

  const targetRaw = stripControlAndBidi(f.url || f.target || '', { singleLine: true });
  const targetOrigin = normalizeTargetOrigin(targetRaw);
  const pathDisplay = stripControlAndBidi(f.path || '', { singleLine: true });

  const cves = extractFindingCveIds(f, meta).sort();
  const rawCwe = stripControlAndBidi(f.cwe || '', { singleLine: true });
  const compliance = f.compliance && typeof f.compliance === 'object'
    ? f.compliance
    : mapCweToCompliance(rawCwe || 'CWE-16', checkId);
  const proofArtifact = f.proofArtifact && typeof f.proofArtifact === 'object'
    ? f.proofArtifact
    : buildProofBasedArtifact(f);

  const quoteSet = new Set();
  if (Array.isArray(f.evidenceQuotes)) {
    for (const q of f.evidenceQuotes) {
      const cleaned = neutralizeCodeContent(q, 1200);
      if (cleaned) quoteSet.add(cleaned);
    }
  }
  if (proofArtifact.extractedProof) {
    const cleaned = neutralizeCodeContent(proofArtifact.extractedProof, 1200);
    if (cleaned) quoteSet.add(cleaned);
  }
  if (f.reproduction?.observedSignal) {
    const cleaned = neutralizeCodeContent(f.reproduction.observedSignal, 1200);
    if (cleaned) quoteSet.add(cleaned);
  }

  const evidenceQuotes = Array.from(quoteSet).slice(0, 5);
  const curlRepro = neutralizeCodeContent(
    f.reproduction?.curl || proofArtifact.verificationCommand || '',
    1500
  );
  const detail = stripControlAndBidi(f.detail || f.description || '', { singleLine: false });
  const remediation = stripControlAndBidi(f.remediation || f.fix || meta?.defaultFix || '', { singleLine: false });

  const summaryTitle = truncateText(
    `[SecScan][${severity}] ${title}${targetOrigin ? ` (${targetOrigin})` : ''}`,
    240
  );

  const labels = Array.from(new Set([
    'secscan',
    `secscan-fp:${fingerprint}`,
    `secscan-sev:${severity.toLowerCase()}`,
    ...cves.map(c => sanitizeLabelToken(c.toLowerCase())).filter(Boolean)
  ]));

  return {
    fingerprint,
    checkId,
    title,
    summaryTitle,
    severity,
    status,
    targetRaw,
    targetOrigin,
    pathDisplay,
    cves,
    cwe: compliance.cwe || rawCwe || 'CWE-16',
    compliance,
    proofArtifact,
    evidenceQuotes,
    curlRepro,
    detail: truncateText(detail, 2000),
    remediation: truncateText(remediation, 1500),
    labels
  };
}

function buildMarkdownBody(ctx) {
  const lines = [
    `## [SecScan] ${neutralizeInlineMarkdown(ctx.title, 200)}`,
    '',
    `- **Severity**: ${ctx.severity}`,
    `- **Status**: ${ctx.status}`,
    `- **Check ID**: \`${neutralizeInlineMarkdown(ctx.checkId, 120)}\``,
    `- **Target**: \`${neutralizeInlineMarkdown(ctx.targetOrigin || ctx.targetRaw || 'N/A', 240)}\``,
    ...(ctx.pathDisplay ? [`- **Path**: \`${neutralizeInlineMarkdown(ctx.pathDisplay, 240)}\``] : []),
    `- **Certainty**: ${neutralizeInlineMarkdown(ctx.proofArtifact.certaintyLabel || `${ctx.proofArtifact.certainty ?? 0}%`, 120)}`,
    `- **Proof Type**: \`${neutralizeInlineMarkdown(ctx.proofArtifact.proofType || 'http_response_receipt', 80)}\``,
    ''
  ];

  if (ctx.detail) {
    lines.push('### Summary', '', neutralizeInlineMarkdown(ctx.detail, 1500), '');
  }

  lines.push(
    '### CVEs & Compliance Mapping',
    '',
    `- **CVEs**: ${ctx.cves.length > 0 ? ctx.cves.join(', ') : 'None'}`,
    `- **CWE**: ${neutralizeInlineMarkdown(ctx.cwe, 64)}`,
    `- **OWASP API Top 10 (2023)**: ${neutralizeInlineMarkdown(ctx.compliance.owaspApi2023 || 'N/A', 200)}`,
    `- **PCI-DSS v4.0**: ${neutralizeInlineMarkdown(ctx.compliance.pciDss4 || 'N/A', 200)}`,
    `- **ISO/IEC 27001:2022**: ${neutralizeInlineMarkdown(ctx.compliance.iso27001 || 'N/A', 200)}`,
    `- **NIST SP 800-53 Rev.5**: ${neutralizeInlineMarkdown(ctx.compliance.nist80053 || 'N/A', 200)}`,
    `- **SOC 2**: ${neutralizeInlineMarkdown(ctx.compliance.soc2 || 'N/A', 200)}`,
    `- **HIPAA**: ${neutralizeInlineMarkdown(ctx.compliance.hipaa || 'N/A', 200)}`,
    ''
  );

  lines.push('### S1 Verbatim Proof Quotes', '');
  if (ctx.evidenceQuotes.length > 0) {
    for (const quote of ctx.evidenceQuotes) {
      lines.push('```text', quote, '```', '');
    }
  } else {
    lines.push('_No verbatim proof snippet attached._', '');
  }

  if (ctx.curlRepro) {
    lines.push('### Reproduction (`curl`)', '', '```bash', ctx.curlRepro, '```', '');
  }

  if (ctx.remediation) {
    lines.push('### Remediation', '', neutralizeInlineMarkdown(ctx.remediation, 1500), '');
  }

  lines.push(
    '### SecScan Sync Metadata',
    '',
    `SecScan-Fingerprint: ${ctx.fingerprint}`,
    `SecScan-Target: ${ctx.targetOrigin || ctx.targetRaw || 'unknown'}`,
    `SecScan-Severity: ${ctx.severity}`,
    `SecScan-CVEs: ${ctx.cves.length > 0 ? ctx.cves.join(',') : 'none'}`
  );

  return lines.join('\n');
}

function buildJiraAdfParagraph(text) {
  return {
    type: 'paragraph',
    content: [{ type: 'text', text: String(text || ' ') }]
  };
}

function buildJiraAdfHeading(text, level = 3) {
  return {
    type: 'heading',
    attrs: { level },
    content: [{ type: 'text', text: String(text) }]
  };
}

function buildJiraAdfCodeBlock(code, language = 'text') {
  return {
    type: 'codeBlock',
    attrs: { language },
    content: [{ type: 'text', text: String(code || '') }]
  };
}

function buildJiraAdfDocument(ctx) {
  const content = [
    buildJiraAdfHeading(`[SecScan] ${ctx.title}`, 2),
    buildJiraAdfParagraph(
      `Severity: ${ctx.severity} | Status: ${ctx.status} | Check: ${ctx.checkId} | Target: ${ctx.targetOrigin || ctx.targetRaw || 'N/A'}`
    )
  ];

  if (ctx.pathDisplay) {
    content.push(buildJiraAdfParagraph(`Path: ${ctx.pathDisplay}`));
  }
  if (ctx.detail) {
    content.push(buildJiraAdfParagraph(ctx.detail));
  }

  content.push(
    buildJiraAdfHeading('CVEs & Compliance Mapping', 3),
    buildJiraAdfParagraph(
      [
        `CVEs: ${ctx.cves.length > 0 ? ctx.cves.join(', ') : 'None'}`,
        `CWE: ${ctx.cwe}`,
        `OWASP API 2023: ${ctx.compliance.owaspApi2023 || 'N/A'}`,
        `PCI-DSS v4.0: ${ctx.compliance.pciDss4 || 'N/A'}`,
        `ISO 27001: ${ctx.compliance.iso27001 || 'N/A'}`,
        `NIST 800-53: ${ctx.compliance.nist80053 || 'N/A'}`,
        `SOC 2: ${ctx.compliance.soc2 || 'N/A'}`,
        `HIPAA: ${ctx.compliance.hipaa || 'N/A'}`
      ].join('\n')
    ),
    buildJiraAdfHeading('S1 Verbatim Proof Quotes', 3)
  );

  if (ctx.evidenceQuotes.length > 0) {
    for (const quote of ctx.evidenceQuotes) {
      content.push(buildJiraAdfCodeBlock(quote, 'text'));
    }
  } else {
    content.push(buildJiraAdfParagraph('No verbatim proof snippet attached.'));
  }

  if (ctx.curlRepro) {
    content.push(
      buildJiraAdfHeading('Reproduction (curl)', 3),
      buildJiraAdfCodeBlock(ctx.curlRepro, 'bash')
    );
  }

  if (ctx.remediation) {
    content.push(
      buildJiraAdfHeading('Remediation', 3),
      buildJiraAdfParagraph(ctx.remediation)
    );
  }

  content.push(
    buildJiraAdfHeading('SecScan Sync Metadata', 3),
    buildJiraAdfParagraph(
      [
        `SecScan-Fingerprint: ${ctx.fingerprint}`,
        `SecScan-Target: ${ctx.targetOrigin || ctx.targetRaw || 'unknown'}`,
        `SecScan-Severity: ${ctx.severity}`,
        `SecScan-CVEs: ${ctx.cves.length > 0 ? ctx.cves.join(',') : 'none'}`
      ].join('\n')
    )
  );

  return {
    type: 'doc',
    version: 1,
    content
  };
}

function extractJiraDescriptionText(desc) {
  if (!desc) return '';
  if (typeof desc === 'string') return desc;
  if (typeof desc !== 'object') return '';
  const parts = [];
  const walk = node => {
    if (!node || typeof node !== 'object') return;
    if (typeof node.text === 'string') {
      parts.push(node.text);
    }
    if (Array.isArray(node.content)) {
      for (const child of node.content) {
        walk(child);
      }
      if (node.type === 'paragraph' || node.type === 'heading' || node.type === 'codeBlock') {
        parts.push('\n');
      }
    }
  };
  walk(desc);
  return parts.join('');
}

function extractSecScanMetaFromIssue({ labels = [], text = '', defaultSeverity = null } = {}) {
  const normLabels = Array.isArray(labels)
    ? labels.map(l => (typeof l === 'string' ? l : (l?.name || ''))).filter(Boolean)
    : [];
  const bodyText = String(text ?? '');

  let fingerprint = '';
  for (const lbl of normLabels) {
    const m = lbl.match(/^secscan-fp:(fp_[0-9a-f]{16})$/i);
    if (m) {
      fingerprint = m[1].toLowerCase();
      break;
    }
  }
  if (!fingerprint) {
    const m = bodyText.match(/SecScan-Fingerprint:\s*(fp_[0-9a-f]{16})/i)
      || bodyText.match(/secscan-fp:(fp_[0-9a-f]{16})/i);
    if (m) fingerprint = m[1].toLowerCase();
  }

  let rawTarget = '';
  const targetMetaMatch = bodyText.match(/SecScan-Target:\s*([^\s\r\n]+)/i);
  if (targetMetaMatch && targetMetaMatch[1] && targetMetaMatch[1].toLowerCase() !== 'unknown') {
    rawTarget = targetMetaMatch[1];
  } else {
    for (const lbl of normLabels) {
      const tm = lbl.match(/^secscan-target:(.+)$/i);
      if (tm) {
        rawTarget = tm[1];
        break;
      }
    }
  }
  const target = normalizeTargetOrigin(rawTarget);

  let severity = null;
  for (const lbl of normLabels) {
    const sm = lbl.match(/^secscan-sev:(critical|high|medium|low|none)$/i);
    if (sm) {
      severity = sm[1].toUpperCase();
      break;
    }
  }
  if (!severity) {
    const sevMetaMatch = bodyText.match(/SecScan-Severity:\s*(CRITICAL|HIGH|MEDIUM|LOW|NONE)/i);
    if (sevMetaMatch) {
      severity = sevMetaMatch[1].toUpperCase();
    } else if (defaultSeverity) {
      severity = normalizeSeverity(defaultSeverity);
    }
  }

  const cveSet = new Set();
  const cveMetaMatch = bodyText.match(/SecScan-CVEs:\s*([^\r\n]+)/i);
  if (cveMetaMatch && cveMetaMatch[1] && cveMetaMatch[1].trim().toLowerCase() !== 'none') {
    const matches = cveMetaMatch[1].match(/CVE-\d{4}-\d{4,}/gi) || [];
    for (const id of matches) cveSet.add(id.toUpperCase());
  }
  for (const lbl of normLabels) {
    if (/^CVE-\d{4}-\d{4,}$/i.test(lbl)) {
      cveSet.add(lbl.toUpperCase());
    }
  }
  const cves = Array.from(cveSet).sort();

  return {
    fingerprint,
    target,
    severity,
    cves,
    labels: normLabels
  };
}

function buildUpdateComment(ctx, previousIssue) {
  const prevSev = previousIssue?.severity || 'UNKNOWN';
  const prevCves = Array.isArray(previousIssue?.cves) && previousIssue.cves.length > 0
    ? previousIssue.cves.join(', ')
    : 'None';
  const nextCves = ctx.cves.length > 0 ? ctx.cves.join(', ') : 'None';

  return [
    `[SecScan] Finding updated during re-scan (${ctx.fingerprint}).`,
    `- Severity: ${prevSev} -> ${ctx.severity}`,
    `- CVEs: ${prevCves} -> ${nextCves}`,
    `- Certainty: ${ctx.proofArtifact.certaintyLabel || `${ctx.proofArtifact.certainty ?? 0}%`}`
  ].join('\n');
}

function buildCloseComment(issue, scannedTargets = []) {
  const targetLabel = issue.target || scannedTargets[0] || 'scanned target';
  return [
    `[SecScan] Auto-closed: re-scan of ${targetLabel} verified finding ${issue.fingerprint} is now SAFE (no longer active).`
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Adapter 1: Jira REST API v3
// ---------------------------------------------------------------------------

/**
 * Creates a bidirectional Jira Cloud/Server REST API v3 issue tracker adapter.
 *
 * @param {object} config
 */
export function createJiraAdapter(config = {}) {
  const {
    baseUrl,
    projectKey,
    email,
    apiToken,
    issueType = 'Bug',
    doneTransitionId = null,
    fetcher = null,
    pinnedDialer = null,
    dnsResolver = null,
    allowPrivate = false,
    scopeRules = null,
    timeoutMs = DEFAULT_TIMEOUT_MS
  } = config || {};

  if (typeof email !== 'string' || !email.trim()) {
    throw new IssueTrackerError('Jira email is required', 400);
  }
  if (TOKEN_CONTROL_CHAR_RE.test(email)) {
    throw new IssueTrackerError('Jira email contains invalid control characters', 400);
  }
  if (typeof apiToken !== 'string' || !apiToken.trim()) {
    throw new IssueTrackerError('Jira apiToken is required', 400);
  }
  if (TOKEN_CONTROL_CHAR_RE.test(apiToken)) {
    throw new IssueTrackerError('Jira apiToken contains invalid control characters', 400);
  }

  const cleanEmail = stripControlAndBidi(email, { singleLine: true });
  const cleanIssueType = stripControlAndBidi(issueType || 'Bug', { singleLine: true }) || 'Bug';
  const cleanProjectKey = validateJiraProjectKey(projectKey);
  const basicAuth = Buffer.from(`${cleanEmail}:${apiToken}`).toString('base64');
  const secretValues = [apiToken, basicAuth];

  const normalizedBaseUrl = validateEndpointSyntax(baseUrl, { allowPrivate, secretValues });
  const normalizedScopeRules = normalizeTrackerScopeRules(scopeRules);

  const commonHeaders = {
    Authorization: `Basic ${basicAuth}`,
    Accept: 'application/json',
    'Content-Type': 'application/json'
  };

  async function jiraRequest(endpointPath, { method = 'GET', bodyObj = undefined } = {}) {
    return safeTrackerRequest(`${normalizedBaseUrl}${endpointPath}`, {
      provider: 'jira',
      method,
      headers: commonHeaders,
      body: bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined,
      fetcher,
      pinnedDialer,
      dnsResolver,
      allowPrivate,
      scopeRules: normalizedScopeRules,
      timeoutMs,
      secretValues
    });
  }

  return {
    provider: 'jira',

    async listOpenIssues() {
      const jql = `project = "${cleanProjectKey}" AND statusCategory != Done AND (labels = "secscan" OR text ~ "secscan-fp:")`;
      const issues = [];
      let startAt = 0;
      const maxResults = 100;

      for (let page = 0; page < 5; page++) {
        const qs = new URLSearchParams({
          jql,
          startAt: String(startAt),
          maxResults: String(maxResults),
          fields: 'summary,description,status,labels,priority'
        });
        const data = await jiraRequest(`/rest/api/3/search?${qs.toString()}`, { method: 'GET' });
        const batch = Array.isArray(data?.issues) ? data.issues : [];

        for (const item of batch) {
          if (!item || typeof item !== 'object') continue;
          const fields = item.fields && typeof item.fields === 'object' ? item.fields : {};
          const descText = extractJiraDescriptionText(fields.description);
          const priorityName = String(fields.priority?.name || '').toUpperCase();
          const defaultSeverity = priorityName === 'HIGHEST'
            ? 'CRITICAL'
            : (Object.hasOwn(SEVERITY_RANK, priorityName) ? priorityName : null);

          const meta = extractSecScanMetaFromIssue({
            labels: fields.labels || [],
            text: descText,
            defaultSeverity
          });
          if (!meta.fingerprint) continue;

          issues.push({
            id: item.key,
            targetRef: item.key,
            issueKey: item.key,
            url: `${normalizedBaseUrl}/browse/${encodeURIComponent(item.key)}`,
            title: String(fields.summary || ''),
            state: String(fields.status?.name || 'open'),
            ...meta
          });
        }

        const total = Number(data?.total ?? batch.length);
        startAt += batch.length;
        if (batch.length === 0 || startAt >= total) break;
      }

      return issues;
    },

    async createIssue(payload) {
      const ctx = payload?.fingerprint ? payload : buildFindingIssueContext(payload);
      const bodyObj = {
        fields: {
          project: { key: cleanProjectKey },
          issuetype: { name: cleanIssueType },
          summary: ctx.summaryTitle,
          description: buildJiraAdfDocument(ctx),
          labels: ctx.labels,
          priority: { name: JIRA_PRIORITY_MAP[ctx.severity] || 'Medium' }
        }
      };

      const created = await jiraRequest('/rest/api/3/issue', { method: 'POST', bodyObj });
      const key = String(created?.key || created?.id || '');
      return {
        id: key,
        issueKey: key,
        url: key ? `${normalizedBaseUrl}/browse/${encodeURIComponent(key)}` : null,
        title: ctx.summaryTitle
      };
    },

    async updateIssue(issueKey, payload, previousIssue = null) {
      const validKey = validateJiraIssueKey(issueKey);
      const ctx = payload?.fingerprint ? payload : buildFindingIssueContext(payload);

      await jiraRequest(`/rest/api/3/issue/${encodeURIComponent(validKey)}`, {
        method: 'PUT',
        bodyObj: {
          fields: {
            summary: ctx.summaryTitle,
            description: buildJiraAdfDocument(ctx),
            labels: ctx.labels,
            priority: { name: JIRA_PRIORITY_MAP[ctx.severity] || 'Medium' }
          }
        }
      });

      const commentText = buildUpdateComment(ctx, previousIssue);
      await jiraRequest(`/rest/api/3/issue/${encodeURIComponent(validKey)}/comment`, {
        method: 'POST',
        bodyObj: {
          body: {
            type: 'doc',
            version: 1,
            content: [buildJiraAdfParagraph(commentText)]
          }
        }
      });

      return {
        id: validKey,
        issueKey: validKey,
        url: `${normalizedBaseUrl}/browse/${encodeURIComponent(validKey)}`,
        title: ctx.summaryTitle
      };
    },

    async closeIssue(issueKey, comment = '') {
      const validKey = validateJiraIssueKey(issueKey);
      let transitionId = doneTransitionId !== null && doneTransitionId !== undefined
        ? String(doneTransitionId).trim()
        : '';

      if (!transitionId) {
        const transRes = await jiraRequest(`/rest/api/3/issue/${encodeURIComponent(validKey)}/transitions`, {
          method: 'GET'
        });
        const list = Array.isArray(transRes?.transitions) ? transRes.transitions : [];
        const matched = list.find(t =>
          t?.to?.statusCategory?.key === 'done' ||
          /^(done|closed?|resolved?)$/i.test(String(t?.name || '').trim())
        );
        if (!matched?.id) {
          throw new IssueTrackerError(`No Done transition available for Jira issue ${validKey}`, 400);
        }
        transitionId = String(matched.id);
      }

      await jiraRequest(`/rest/api/3/issue/${encodeURIComponent(validKey)}/transitions`, {
        method: 'POST',
        bodyObj: { transition: { id: transitionId } }
      });

      if (comment) {
        await jiraRequest(`/rest/api/3/issue/${encodeURIComponent(validKey)}/comment`, {
          method: 'POST',
          bodyObj: {
            body: {
              type: 'doc',
              version: 1,
              content: [buildJiraAdfParagraph(stripControlAndBidi(comment))]
            }
          }
        });
      }

      return {
        id: validKey,
        issueKey: validKey,
        url: `${normalizedBaseUrl}/browse/${encodeURIComponent(validKey)}`,
        closed: true
      };
    }
  };
}

// ---------------------------------------------------------------------------
// Adapter 2: Linear GraphQL API (strictly parameterized variables)
// ---------------------------------------------------------------------------

/**
 * Creates a bidirectional Linear GraphQL issue tracker adapter.
 * All GraphQL queries/mutations are static constants using `variables` exclusively.
 *
 * @param {object} config
 */
export function createLinearAdapter(config = {}) {
  const {
    apiUrl = 'https://api.linear.app/graphql',
    apiKey,
    teamId,
    doneStateId = null,
    fetcher = null,
    pinnedDialer = null,
    dnsResolver = null,
    allowPrivate = false,
    scopeRules = null,
    timeoutMs = DEFAULT_TIMEOUT_MS
  } = config || {};

  if (typeof apiKey !== 'string' || !apiKey.trim()) {
    throw new IssueTrackerError('Linear apiKey is required', 400);
  }
  if (TOKEN_CONTROL_CHAR_RE.test(apiKey)) {
    throw new IssueTrackerError('Linear apiKey contains invalid control characters', 400);
  }

  const cleanTeamId = validateLinearId(teamId, 'Linear teamId');
  const secretValues = [apiKey];
  const normalizedApiUrl = validateEndpointSyntax(apiUrl, { allowPrivate, secretValues });
  const normalizedScopeRules = normalizeTrackerScopeRules(scopeRules);

  const commonHeaders = {
    Authorization: apiKey.trim(),
    Accept: 'application/json',
    'Content-Type': 'application/json'
  };

  async function linearGraphql(query, variables = {}) {
    const payload = await safeTrackerRequest(normalizedApiUrl, {
      provider: 'linear',
      method: 'POST',
      headers: commonHeaders,
      body: JSON.stringify({ query, variables }),
      fetcher,
      pinnedDialer,
      dnsResolver,
      allowPrivate,
      scopeRules: normalizedScopeRules,
      timeoutMs,
      secretValues
    });

    if (Array.isArray(payload?.errors) && payload.errors.length > 0) {
      const msg = payload.errors.map(e => e?.message || 'GraphQL error').join('; ');
      throw new IssueTrackerError(
        redactTrackerSecrets(`Linear GraphQL error: ${msg}`, secretValues),
        400
      );
    }

    return payload?.data || {};
  }

  return {
    provider: 'linear',

    async listOpenIssues() {
      const issues = [];
      let after = null;

      for (let page = 0; page < 5; page++) {
        const data = await linearGraphql(LINEAR_LIST_ISSUES_QUERY, {
          teamId: cleanTeamId,
          after
        });
        const conn = data?.issues || {};
        const nodes = Array.isArray(conn.nodes) ? conn.nodes : [];

        for (const node of nodes) {
          if (!node || typeof node !== 'object') continue;
          const labelNames = Array.isArray(node.labels?.nodes)
            ? node.labels.nodes.map(l => l?.name).filter(Boolean)
            : [];
          const priorityMap = { 1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW' };
          const defaultSeverity = priorityMap[node.priority] || null;
          const meta = extractSecScanMetaFromIssue({
            labels: labelNames,
            text: node.description || '',
            defaultSeverity
          });
          if (!meta.fingerprint) continue;

          issues.push({
            id: node.id,
            targetRef: node.id,
            issueKey: node.identifier || node.id,
            url: node.url || null,
            title: String(node.title || ''),
            state: String(node.state?.name || 'open'),
            ...meta
          });
        }

        if (!conn.pageInfo?.hasNextPage || !conn.pageInfo?.endCursor) break;
        after = conn.pageInfo.endCursor;
      }

      return issues;
    },

    async createIssue(payload) {
      const ctx = payload?.fingerprint ? payload : buildFindingIssueContext(payload);
      const data = await linearGraphql(LINEAR_CREATE_ISSUE_MUTATION, {
        input: {
          teamId: cleanTeamId,
          title: ctx.summaryTitle,
          description: buildMarkdownBody(ctx),
          priority: LINEAR_PRIORITY_MAP[ctx.severity] ?? 3
        }
      });

      const created = data?.issueCreate?.issue || {};
      return {
        id: created.id || '',
        issueKey: created.identifier || created.id || '',
        url: created.url || null,
        title: created.title || ctx.summaryTitle
      };
    },

    async updateIssue(issueId, payload, previousIssue = null) {
      const validId = validateLinearId(issueId, 'Linear issueId');
      const ctx = payload?.fingerprint ? payload : buildFindingIssueContext(payload);

      const data = await linearGraphql(LINEAR_UPDATE_ISSUE_MUTATION, {
        id: validId,
        input: {
          title: ctx.summaryTitle,
          description: buildMarkdownBody(ctx),
          priority: LINEAR_PRIORITY_MAP[ctx.severity] ?? 3
        }
      });

      await linearGraphql(LINEAR_CREATE_COMMENT_MUTATION, {
        input: {
          issueId: validId,
          body: buildUpdateComment(ctx, previousIssue)
        }
      });

      const updated = data?.issueUpdate?.issue || {};
      return {
        id: updated.id || validId,
        issueKey: updated.identifier || validId,
        url: updated.url || null,
        title: updated.title || ctx.summaryTitle
      };
    },

    async closeIssue(issueId, comment = '') {
      const validId = validateLinearId(issueId, 'Linear issueId');
      let targetStateId = doneStateId !== null && doneStateId !== undefined
        ? validateLinearId(doneStateId, 'Linear doneStateId')
        : '';

      if (!targetStateId) {
        const statesData = await linearGraphql(LINEAR_WORKFLOW_STATES_QUERY, {
          teamId: cleanTeamId
        });
        const nodes = Array.isArray(statesData?.team?.states?.nodes)
          ? statesData.team.states.nodes
          : [];
        const completed = nodes.find(s =>
          String(s?.type || '').toLowerCase() === 'completed' ||
          /^(done|completed|closed)$/i.test(String(s?.name || '').trim())
        );
        if (!completed?.id) {
          throw new IssueTrackerError('No completed workflow state found for Linear team', 400);
        }
        targetStateId = completed.id;
      }

      const data = await linearGraphql(LINEAR_UPDATE_ISSUE_MUTATION, {
        id: validId,
        input: { stateId: targetStateId }
      });

      if (comment) {
        await linearGraphql(LINEAR_CREATE_COMMENT_MUTATION, {
          input: {
            issueId: validId,
            body: stripControlAndBidi(comment)
          }
        });
      }

      const updated = data?.issueUpdate?.issue || {};
      return {
        id: updated.id || validId,
        issueKey: updated.identifier || validId,
        url: updated.url || null,
        closed: true
      };
    }
  };
}

// ---------------------------------------------------------------------------
// Adapter 3: GitHub Issues REST API
// ---------------------------------------------------------------------------

/**
 * Creates a bidirectional GitHub Issues REST API adapter.
 *
 * @param {object} config
 */
export function createGitHubIssuesAdapter(config = {}) {
  const {
    apiUrl = 'https://api.github.com',
    owner,
    repo,
    token,
    fetcher = null,
    pinnedDialer = null,
    dnsResolver = null,
    allowPrivate = false,
    scopeRules = null,
    timeoutMs = DEFAULT_TIMEOUT_MS
  } = config || {};

  if (typeof token !== 'string' || !token.trim()) {
    throw new IssueTrackerError('GitHub token is required', 400);
  }
  if (TOKEN_CONTROL_CHAR_RE.test(token)) {
    throw new IssueTrackerError('GitHub token contains invalid control characters', 400);
  }

  const cleanOwner = validateTrackerSlug(owner, 'owner');
  const cleanRepo = validateTrackerSlug(repo, 'repo');
  const secretValues = [token];
  const normalizedApiUrl = validateEndpointSyntax(apiUrl, { allowPrivate, secretValues });
  const normalizedScopeRules = normalizeTrackerScopeRules(scopeRules);
  const repoBasePath = `/repos/${cleanOwner}/${cleanRepo}`;

  const commonHeaders = {
    Authorization: `Bearer ${token.trim()}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': 'security-scanner/2.2',
    'X-GitHub-Api-Version': '2022-11-28'
  };

  async function githubRequest(endpointPath, { method = 'GET', bodyObj = undefined } = {}) {
    return safeTrackerRequest(`${normalizedApiUrl}${endpointPath}`, {
      provider: 'github',
      method,
      headers: commonHeaders,
      body: bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined,
      fetcher,
      pinnedDialer,
      dnsResolver,
      allowPrivate,
      scopeRules: normalizedScopeRules,
      timeoutMs,
      secretValues
    });
  }

  return {
    provider: 'github',

    async listOpenIssues() {
      const issues = [];
      for (let page = 1; page <= 5; page++) {
        const qs = new URLSearchParams({
          state: 'open',
          labels: 'secscan',
          per_page: '100',
          page: String(page)
        });
        const batch = await githubRequest(`${repoBasePath}/issues?${qs.toString()}`, { method: 'GET' });
        if (!Array.isArray(batch) || batch.length === 0) break;

        for (const item of batch) {
          if (!item || typeof item !== 'object' || item.pull_request) continue;
          const meta = extractSecScanMetaFromIssue({
            labels: item.labels || [],
            text: item.body || ''
          });
          if (!meta.fingerprint) continue;

          issues.push({
            id: String(item.number),
            targetRef: item.number,
            issueKey: `#${item.number}`,
            url: item.html_url || null,
            title: String(item.title || ''),
            state: String(item.state || 'open'),
            ...meta
          });
        }

        if (batch.length < 100) break;
      }

      return issues;
    },

    async createIssue(payload) {
      const ctx = payload?.fingerprint ? payload : buildFindingIssueContext(payload);
      const created = await githubRequest(`${repoBasePath}/issues`, {
        method: 'POST',
        bodyObj: {
          title: ctx.summaryTitle,
          body: buildMarkdownBody(ctx),
          labels: ctx.labels
        }
      });

      return {
        id: String(created?.number ?? ''),
        issueKey: created?.number ? `#${created.number}` : '',
        url: created?.html_url || null,
        title: created?.title || ctx.summaryTitle
      };
    },

    async updateIssue(issueNumber, payload, previousIssue = null) {
      const num = validateGitHubIssueNumber(issueNumber);
      const ctx = payload?.fingerprint ? payload : buildFindingIssueContext(payload);

      const updated = await githubRequest(`${repoBasePath}/issues/${num}`, {
        method: 'PATCH',
        bodyObj: {
          title: ctx.summaryTitle,
          body: buildMarkdownBody(ctx),
          labels: ctx.labels
        }
      });

      await githubRequest(`${repoBasePath}/issues/${num}/comments`, {
        method: 'POST',
        bodyObj: {
          body: buildUpdateComment(ctx, previousIssue)
        }
      });

      return {
        id: String(updated?.number ?? num),
        issueKey: `#${updated?.number ?? num}`,
        url: updated?.html_url || null,
        title: updated?.title || ctx.summaryTitle
      };
    },

    async closeIssue(issueNumber, comment = '') {
      const num = validateGitHubIssueNumber(issueNumber);

      if (comment) {
        await githubRequest(`${repoBasePath}/issues/${num}/comments`, {
          method: 'POST',
          bodyObj: {
            body: stripControlAndBidi(comment)
          }
        });
      }

      const closed = await githubRequest(`${repoBasePath}/issues/${num}`, {
        method: 'PATCH',
        bodyObj: {
          state: 'closed',
          state_reason: 'completed'
        }
      });

      return {
        id: String(closed?.number ?? num),
        issueKey: `#${closed?.number ?? num}`,
        url: closed?.html_url || null,
        closed: true
      };
    }
  };
}

/**
 * Factory helper to instantiate a tracker adapter by provider name.
 *
 * @param {'jira'|'linear'|'github'} provider
 * @param {object} config
 */
export function createIssueTrackerAdapter(provider, config = {}) {
  const key = String(provider || '').trim().toLowerCase();
  if (key === 'jira') return createJiraAdapter(config);
  if (key === 'linear') return createLinearAdapter(config);
  if (key === 'github') return createGitHubIssuesAdapter(config);
  throw new IssueTrackerError(
    `Unsupported issue tracker provider "${provider}". Expected one of: ${TRACKER_PROVIDERS.join(', ')}`,
    400
  );
}

// ---------------------------------------------------------------------------
// Bidirectional Reconciliation Engine
// ---------------------------------------------------------------------------

function extractRawFindingsAndTargets(findingsInput) {
  if (Array.isArray(findingsInput)) {
    return { rawFindings: findingsInput, reportTargets: [] };
  }
  if (findingsInput && typeof findingsInput === 'object') {
    const rawFindings = Array.isArray(findingsInput.results)
      ? findingsInput.results
      : (Array.isArray(findingsInput.findings)
        ? findingsInput.findings
        : (Array.isArray(findingsInput.groupedFindings) ? findingsInput.groupedFindings : []));
    const reportTargets = Array.isArray(findingsInput.targets) ? findingsInput.targets : [];
    return { rawFindings, reportTargets };
  }
  return { rawFindings: [], reportTargets: [] };
}

function collectScannedTargetOrigins(rawFindings, reportTargets, explicitTargets) {
  const origins = new Set();
  const add = val => {
    const origin = normalizeTargetOrigin(val);
    if (origin) origins.add(origin);
  };

  if (Array.isArray(explicitTargets)) {
    for (const t of explicitTargets) add(t);
  } else if (typeof explicitTargets === 'string') {
    add(explicitTargets);
  }

  for (const t of reportTargets) add(t);
  for (const f of rawFindings) {
    if (!f || typeof f !== 'object') continue;
    add(f.url);
    add(f.target);
    if (Array.isArray(f.pages)) {
      for (const p of f.pages) add(p);
    }
  }

  return origins;
}

function areArraysEqual(a = [], b = []) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Reconciles current scan findings with an issue tracker adapter:
 * - Deduplicates active findings by `fingerprintFinding(finding)`
 * - Creates tickets for new active findings >= `minSeverity`
 * - Updates tickets when severity or CVE list changes
 * - Skips duplicates when unchanged
 * - Auto-closes open tickets that are no longer active ONLY when scoped to `scannedTargets`
 *
 * @param {object} adapter
 * @param {Array<object>|object} findings
 * @param {object} [options={}]
 */
export async function reconcileFindingsWithTracker(adapter, findings, options = {}) {
  if (!adapter || typeof adapter.listOpenIssues !== 'function') {
    throw new IssueTrackerError('A valid issue tracker adapter is required', 400);
  }

  const rawMinSeverity = options.minSeverity !== undefined ? String(options.minSeverity).trim().toUpperCase() : 'MEDIUM';
  if (!Object.hasOwn(SEVERITY_RANK, rawMinSeverity)) {
    throw new IssueTrackerError(`Invalid minSeverity "${options.minSeverity}"`, 400);
  }
  const minRank = SEVERITY_RANK[rawMinSeverity];
  const includeSuspicious = Boolean(options.includeSuspicious);
  const dryRun = Boolean(options.dryRun);
  const autoClose = options.autoClose !== false;
  const fingerprintOptions = {
    ignorePort: Boolean(options.ignorePort),
    stripQueryParams: options.stripQueryParams
  };

  const { rawFindings, reportTargets } = extractRawFindingsAndTargets(findings);
  const scannedTargetOrigins = collectScannedTargetOrigins(
    rawFindings,
    reportTargets,
    options.scannedTargets
  );

  // Track ALL still-active fingerprints (including below-threshold VULNERABLE/SUSPICIOUS)
  // so below-threshold active findings are never falsely auto-closed as SAFE.
  const allStillActiveFingerprints = new Set();
  const activeMap = new Map();

  for (const item of rawFindings) {
    if (!item || typeof item !== 'object') continue;
    const status = normalizeStatus(item.status);
    const isVulnerableOrSuspicious = status === 'VULNERABLE' || status === 'SUSPICIOUS';
    if (!isVulnerableOrSuspicious) continue;

    const fp = fingerprintFinding(item, fingerprintOptions);
    allStillActiveFingerprints.add(fp);

    const isActionable = status === 'VULNERABLE' || (includeSuspicious && status === 'SUSPICIOUS');
    if (!isActionable) continue;

    const severity = normalizeSeverity(item.severity);
    if ((SEVERITY_RANK[severity] || 0) < minRank) continue;

    const ctx = buildFindingIssueContext({ ...item, fingerprint: fp, status, severity }, fingerprintOptions);
    const existing = activeMap.get(fp);
    if (!existing) {
      activeMap.set(fp, ctx);
    } else {
      const candStatus = STATUS_PRIORITY[status] || 0;
      const existStatus = STATUS_PRIORITY[existing.status] || 0;
      const candSev = SEVERITY_RANK[severity] || 0;
      const existSev = SEVERITY_RANK[existing.severity] || 0;
      if (candStatus > existStatus || (candStatus === existStatus && candSev > existSev)) {
        activeMap.set(fp, ctx);
      }
    }
  }

  const openIssues = await adapter.listOpenIssues();
  const openByFingerprint = new Map();
  for (const issue of Array.isArray(openIssues) ? openIssues : []) {
    if (issue && issue.fingerprint && !openByFingerprint.has(issue.fingerprint)) {
      openByFingerprint.set(issue.fingerprint, issue);
    }
  }

  const created = [];
  const updated = [];
  const closed = [];
  const unchanged = [];
  const errors = [];

  for (const [fp, ctx] of activeMap.entries()) {
    const existing = openByFingerprint.get(fp);
    if (!existing) {
      try {
        const res = dryRun ? null : await adapter.createIssue(ctx);
        created.push({
          action: 'created',
          dryRun,
          fingerprint: fp,
          issueKey: res?.issueKey || null,
          url: res?.url || null,
          title: ctx.summaryTitle,
          severity: ctx.severity,
          target: ctx.targetOrigin || ctx.targetRaw,
          cves: ctx.cves
        });
      } catch (err) {
        errors.push({
          action: 'create',
          fingerprint: fp,
          issueKey: null,
          error: redactSecretsInText(err.message)
        });
      }
      continue;
    }

    const severityChanged = Boolean(existing.severity && existing.severity !== ctx.severity);
    const existingCves = Array.isArray(existing.cves) ? [...existing.cves].sort() : [];
    const cvesChanged = !areArraysEqual(existingCves, ctx.cves);

    if (severityChanged || cvesChanged) {
      try {
        const targetRef = existing.targetRef ?? existing.id ?? existing.issueKey;
        const res = dryRun ? null : await adapter.updateIssue(targetRef, ctx, existing);
        updated.push({
          action: 'updated',
          dryRun,
          fingerprint: fp,
          issueKey: res?.issueKey || existing.issueKey,
          url: res?.url || existing.url || null,
          title: ctx.summaryTitle,
          severity: ctx.severity,
          previousSeverity: existing.severity,
          target: ctx.targetOrigin || existing.target,
          cves: ctx.cves,
          reason: severityChanged && cvesChanged
            ? 'severity_and_cves_changed'
            : (severityChanged ? 'severity_changed' : 'cves_changed')
        });
      } catch (err) {
        errors.push({
          action: 'update',
          fingerprint: fp,
          issueKey: existing.issueKey,
          error: redactSecretsInText(err.message)
        });
      }
    } else {
      unchanged.push({
        action: 'unchanged',
        dryRun,
        fingerprint: fp,
        issueKey: existing.issueKey,
        url: existing.url || null,
        title: existing.title || ctx.summaryTitle,
        severity: ctx.severity,
        target: ctx.targetOrigin || existing.target,
        cves: ctx.cves,
        reason: 'already_tracked_unchanged'
      });
    }
  }

  if (autoClose && scannedTargetOrigins.size > 0) {
    for (const issue of Array.isArray(openIssues) ? openIssues : []) {
      if (!issue || !issue.fingerprint) continue;
      if (activeMap.has(issue.fingerprint) || allStillActiveFingerprints.has(issue.fingerprint)) {
        continue;
      }

      const issueTargetOrigin = normalizeTargetOrigin(issue.target);
      // Cross-target safety: never close tickets belonging to another target or without a known target
      if (!issueTargetOrigin || !scannedTargetOrigins.has(issueTargetOrigin)) {
        continue;
      }

      try {
        const targetRef = issue.targetRef ?? issue.id ?? issue.issueKey;
        const closeComment = buildCloseComment(issue, Array.from(scannedTargetOrigins));
        const res = dryRun ? null : await adapter.closeIssue(targetRef, closeComment);
        closed.push({
          action: 'closed',
          dryRun,
          fingerprint: issue.fingerprint,
          issueKey: res?.issueKey || issue.issueKey,
          url: res?.url || issue.url || null,
          title: issue.title || '',
          severity: issue.severity || 'NONE',
          target: issueTargetOrigin,
          cves: issue.cves || [],
          reason: 'verified_safe_on_rescan'
        });
      } catch (err) {
        errors.push({
          action: 'close',
          fingerprint: issue.fingerprint,
          issueKey: issue.issueKey,
          error: redactSecretsInText(err.message)
        });
      }
    }
  }

  const provider = adapter.provider || 'unknown';
  return {
    provider,
    dryRun,
    created,
    updated,
    closed,
    unchanged,
    errors,
    summary: {
      provider,
      dryRun,
      minSeverity: rawMinSeverity,
      includeSuspicious,
      autoClose,
      totalInputFindings: rawFindings.length,
      actionableFindings: activeMap.size,
      openIssuesFetched: Array.isArray(openIssues) ? openIssues.length : 0,
      createdCount: created.length,
      updatedCount: updated.length,
      closedCount: closed.length,
      unchangedCount: unchanged.length,
      errorCount: errors.length,
      scannedTargets: Array.from(scannedTargetOrigins)
    }
  };
}

/**
 * Class wrapper around a configured issue tracker adapter for bidirectional sync.
 */
export class IssueTrackerSync {
  constructor(adapterOrConfig, options = {}) {
    if (adapterOrConfig && typeof adapterOrConfig.listOpenIssues === 'function') {
      this.adapter = adapterOrConfig;
      this.provider = adapterOrConfig.provider || options.provider || 'unknown';
    } else if (adapterOrConfig && typeof adapterOrConfig === 'object') {
      const provider = adapterOrConfig.provider || options.provider;
      const mergedConfig =
        adapterOrConfig.scopeRules !== undefined || options?.scopeRules === undefined
          ? adapterOrConfig
          : { ...adapterOrConfig, scopeRules: options.scopeRules };
      this.adapter = createIssueTrackerAdapter(provider, mergedConfig);
      this.provider = this.adapter.provider;
    } else {
      throw new IssueTrackerError('IssueTrackerSync requires a valid adapter or configuration object', 400);
    }
    this.defaultOptions = options && typeof options === 'object' ? { ...options } : {};
  }

  async reconcile(findings, options = {}) {
    return reconcileFindingsWithTracker(this.adapter, findings, {
      ...this.defaultOptions,
      ...options
    });
  }

  async sync(findings, options = {}) {
    return this.reconcile(findings, options);
  }
}
