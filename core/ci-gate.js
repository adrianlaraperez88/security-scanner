import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { URL } from 'node:url';
import { closeUnbalancedFences } from './report.js';
import { extractFindingCveIds } from './html-report.js';
import { getCheckMeta } from './catalog.js';
import { redactSecretsInText } from './ai-advisor.js';
import {
  SUPPRESSING_STATUSES,
  isSuppressionActive,
  normalizeTriageLookupMap,
  matchFindingTriage
} from './findings-triage.js';

const MAX_BASELINE_BYTES = 10 * 1024 * 1024; // 10 MiB

const DEFAULT_VOLATILE_QUERY_PARAMS = new Set([
  'token',
  'sig',
  'signature',
  'ts',
  'timestamp',
  'nonce',
  'cb',
  'cachebuster',
  '_',
  't',
  'rnd',
  'rand',
  'state',
  'expires',
  'exp',
  'auth'
]);

const SEVERITY_RANK = Object.freeze({
  NONE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
});

const THRESHOLD_MIN_RANK = Object.freeze({
  none: Infinity,
  any: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
});

const STATUS_PRIORITY = Object.freeze({
  VULNERABLE: 2,
  SUSPICIOUS: 1
});

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/g;
const SHELL_METACHAR_RE = /[\u0000-\u001f\u007f\s`$|;&><()\\'"!{}*]/;
const CHECK_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/i;
const FINGERPRINT_RE = /^fp_[0-9a-f]{16}$/i;

export class CiGateError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = 'CiGateError';
    if (typeof statusCode === 'number') {
      this.statusCode = statusCode;
    } else if (statusCode && typeof statusCode === 'object' && typeof statusCode.statusCode === 'number') {
      this.statusCode = statusCode.statusCode;
    } else {
      this.statusCode = 400;
    }
  }
}

function normalizeSeverity(raw) {
  const upper = String(raw || 'NONE').trim().toUpperCase();
  return Object.hasOwn(SEVERITY_RANK, upper) ? upper : 'NONE';
}

function normalizeStatus(raw) {
  return String(raw || 'SAFE').trim().toUpperCase();
}

function buildVolatileParamSet(extraParams) {
  if (!extraParams) return DEFAULT_VOLATILE_QUERY_PARAMS;
  const merged = new Set(DEFAULT_VOLATILE_QUERY_PARAMS);
  for (const p of extraParams) {
    if (typeof p === 'string' && p.trim()) {
      merged.add(p.trim().toLowerCase());
    }
  }
  return merged;
}

function stripVolatileQueryFromUrl(parsed, volatileParams) {
  const kept = [];
  for (const [k, v] of parsed.searchParams.entries()) {
    if (!volatileParams.has(k.toLowerCase())) {
      kept.push([k, v]);
    }
  }
  kept.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  if (kept.length === 0) return '';
  const clean = new URLSearchParams();
  for (const [k, v] of kept) {
    clean.append(k, v);
  }
  return `?${clean.toString()}`;
}

function normalizeUrlForFingerprint(rawUrl, rawPath, options = {}) {
  const volatileParams = buildVolatileParamSet(options.stripQueryParams);
  const ignorePort = Boolean(options.ignorePort);

  const primary = typeof rawUrl === 'string' ? rawUrl.replace(CONTROL_CHAR_RE, '').trim() : '';
  const subPath = typeof rawPath === 'string' ? rawPath.replace(CONTROL_CHAR_RE, '').trim() : '';

  if (primary) {
    try {
      const parsed = new URL(primary);
      if (ignorePort) {
        parsed.port = '';
      }
      const origin = `${parsed.protocol}//${parsed.hostname.toLowerCase()}${!ignorePort && parsed.port ? `:${parsed.port}` : ''}`;

      let effectivePath = parsed.pathname || '/';
      let effectiveSearch = stripVolatileQueryFromUrl(parsed, volatileParams);

      if (subPath && subPath.startsWith('/') && effectivePath === '/' && !effectiveSearch) {
        try {
          const resolved = new URL(subPath, origin);
          effectivePath = resolved.pathname || '/';
          effectiveSearch = stripVolatileQueryFromUrl(resolved, volatileParams);
        } catch {
          effectivePath = subPath.split('?')[0] || '/';
        }
      }

      const normPath = effectivePath.length > 1 ? effectivePath.replace(/\/+$/, '') || '/' : effectivePath;
      const normalizedPrimary = `${origin}${normPath}${effectiveSearch}`;

      let normalizedSubPath = '';
      if (subPath && !(subPath.startsWith('/') && parsed.pathname === '/')) {
        normalizedSubPath = normalizeRelativePath(subPath, volatileParams);
      }

      return { url: normalizedPrimary, subPath: normalizedSubPath };
    } catch {
      // Fall through to non-URL normalization
    }
  }

  return {
    url: normalizeRelativePath(primary, volatileParams).toLowerCase(),
    subPath: normalizeRelativePath(subPath, volatileParams)
  };
}

function normalizeRelativePath(raw, volatileParams) {
  if (!raw || typeof raw !== 'string') return '';
  const cleaned = raw.replace(CONTROL_CHAR_RE, '').trim();
  if (!cleaned) return '';
  const qIdx = cleaned.indexOf('?');
  const pathPart = (qIdx === -1 ? cleaned : cleaned.slice(0, qIdx)).replace(/\/+$/, '') || '/';
  if (qIdx === -1) return pathPart;
  const queryPart = cleaned.slice(qIdx + 1);
  const params = new URLSearchParams(queryPart);
  const kept = [];
  for (const [k, v] of params.entries()) {
    if (!volatileParams.has(k.toLowerCase())) {
      kept.push([k, v]);
    }
  }
  kept.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  if (kept.length === 0) return pathPart;
  const out = new URLSearchParams();
  for (const [k, v] of kept) out.append(k, v);
  return `${pathPart}?${out.toString()}`;
}

/**
 * Computes a deterministic finding fingerprint (`fp_<16 hex chars>`) using SHA-256
 * over normalized checkId/name, normalized URL origin+pathname (stripping volatile
 * query params), sorted CVE IDs, and normalized category/sub-title.
 *
 * @param {object} finding
 * @param {object} [options={}]
 * @returns {string}
 */
export function fingerprintFinding(finding = {}, options = {}) {
  const f = finding && typeof finding === 'object' ? finding : {};
  const checkKey = String(f.checkId || f.id || f.name || '')
    .replace(CONTROL_CHAR_RE, '')
    .trim()
    .toLowerCase();

  const { url, subPath } = normalizeUrlForFingerprint(f.url || f.target || '', f.path || '', options);
  const cveIds = extractFindingCveIds(f).sort();
  const category = String(f.category || '')
    .replace(CONTROL_CHAR_RE, ' ')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
  const subTitle = String(f.subTitle || f.subtitle || f.title || f.issue || '')
    .replace(CONTROL_CHAR_RE, ' ')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');

  const canonical = JSON.stringify([checkKey, url, subPath, cveIds, category, subTitle]);
  const digest = crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
  return `fp_${digest}`;
}

function extractFindingsFromParsed(parsed, sourceLabel = 'baseline') {
  if (Array.isArray(parsed)) {
    return parsed.filter(item => item && typeof item === 'object');
  }
  if (parsed && typeof parsed === 'object') {
    if (Array.isArray(parsed.results)) {
      return parsed.results.filter(item => item && typeof item === 'object');
    }
    if (Array.isArray(parsed.findings)) {
      return parsed.findings.filter(item => item && typeof item === 'object');
    }
    if (Array.isArray(parsed.groupedFindings)) {
      return parsed.groupedFindings.filter(item => item && typeof item === 'object');
    }
  }
  throw new CiGateError(
    `Invalid ${sourceLabel} structure: expected an array or an object containing results or findings`,
    400
  );
}

/**
 * Loads a SecScan JSON baseline report from a file path or in-memory report object/array.
 * Enforces a 10 MiB file cap and safe JSON parsing.
 *
 * @param {string|object|Array} filePathOrObj
 * @returns {{ findings: object[], generatedAt: string|null, targets: string[], summary: object|null }}
 */
export function loadBaselineReport(filePathOrObj) {
  if (typeof filePathOrObj === 'string') {
    const rawPath = filePathOrObj.trim();
    if (!rawPath || rawPath.includes('\0')) {
      throw new CiGateError('Baseline file path must be a non-empty valid path', 400);
    }

    const resolvedPath = path.resolve(rawPath);
    let stat;
    try {
      stat = fs.statSync(resolvedPath);
    } catch (err) {
      throw new CiGateError(`Unable to access baseline report "${resolvedPath}": ${err.message}`, 400);
    }

    if (!stat.isFile()) {
      throw new CiGateError(`Baseline path is not a regular file: "${resolvedPath}"`, 400);
    }
    if (stat.size > MAX_BASELINE_BYTES) {
      throw new CiGateError(
        `Baseline report exceeds maximum allowed size of 10 MiB (${stat.size} bytes)`,
        400
      );
    }

    let rawText;
    try {
      rawText = fs.readFileSync(resolvedPath, 'utf8');
    } catch (err) {
      throw new CiGateError(`Failed to read baseline report "${resolvedPath}": ${err.message}`, 400);
    }

    if (Buffer.byteLength(rawText, 'utf8') > MAX_BASELINE_BYTES) {
      throw new CiGateError('Baseline report exceeds maximum allowed size of 10 MiB', 400);
    }

    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new CiGateError(`Malformed JSON in baseline report "${resolvedPath}": ${err.message}`, 400);
    }

    const findings = extractFindingsFromParsed(parsed, 'baseline report');
    return {
      findings,
      generatedAt: !Array.isArray(parsed) && typeof parsed.generatedAt === 'string' ? parsed.generatedAt : null,
      targets: !Array.isArray(parsed) && Array.isArray(parsed.targets) ? parsed.targets : [],
      summary: !Array.isArray(parsed) && (parsed.summary || parsed.risk) ? (parsed.summary || parsed.risk) : null
    };
  }

  if (filePathOrObj && typeof filePathOrObj === 'object') {
    const findings = extractFindingsFromParsed(filePathOrObj, 'baseline report');
    return {
      findings,
      generatedAt: !Array.isArray(filePathOrObj) && typeof filePathOrObj.generatedAt === 'string'
        ? filePathOrObj.generatedAt
        : null,
      targets: !Array.isArray(filePathOrObj) && Array.isArray(filePathOrObj.targets)
        ? filePathOrObj.targets
        : [],
      summary: !Array.isArray(filePathOrObj) && (filePathOrObj.summary || filePathOrObj.risk)
        ? (filePathOrObj.summary || filePathOrObj.risk)
        : null
    };
  }

  throw new CiGateError('Baseline must be a file path, SecScan JSON report object, or findings array', 400);
}

function isActionableStatus(status, includeSuspicious) {
  if (status === 'VULNERABLE') return true;
  if (includeSuspicious && status === 'SUSPICIOUS') return true;
  return false;
}

function buildActiveFingerprintMap(rawFindings, { includeSuspicious = true, fingerprintOptions = {} } = {}) {
  const map = new Map();
  for (const item of rawFindings) {
    if (!item || typeof item !== 'object') continue;
    const status = normalizeStatus(item.status);
    if (!isActionableStatus(status, includeSuspicious)) continue;

    const severity = normalizeSeverity(item.severity);
    const fingerprint = fingerprintFinding(item, fingerprintOptions);
    const candidate = {
      ...item,
      status,
      severity,
      fingerprint
    };

    const existing = map.get(fingerprint);
    if (!existing) {
      map.set(fingerprint, candidate);
    } else {
      const candStatusRank = STATUS_PRIORITY[status] || 0;
      const existStatusRank = STATUS_PRIORITY[existing.status] || 0;
      const candSevRank = SEVERITY_RANK[severity] || 0;
      const existSevRank = SEVERITY_RANK[existing.severity] || 0;
      if (
        candStatusRank > existStatusRank ||
        (candStatusRank === existStatusRank && candSevRank > existSevRank)
      ) {
        map.set(fingerprint, candidate);
      }
    }
  }
  return map;
}

function sortBySeverityDesc(findings) {
  return [...findings].sort((a, b) => {
    const rankDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (rankDiff !== 0) return rankDiff;
    const statusDiff = (STATUS_PRIORITY[b.status] || 0) - (STATUS_PRIORITY[a.status] || 0);
    if (statusDiff !== 0) return statusDiff;
    return String(a.fingerprint || '').localeCompare(String(b.fingerprint || ''));
  });
}

function countBySeverity(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    const sev = normalizeSeverity(f.severity);
    if (Object.hasOwn(counts, sev)) {
      counts[sev] += 1;
    }
  }
  return counts;
}

function resolveGateTriageContext(options = {}) {
  const hasTriage = Boolean(options && options.triageRecords);
  const hasExplicitNow = options && options.nowMs !== undefined && options.nowMs !== null;
  const nowMs = hasExplicitNow && Number.isFinite(Number(options.nowMs))
    ? Number(options.nowMs)
    : Date.now();
  const triageMap = hasTriage
    ? normalizeTriageLookupMap(options.triageRecords, {
        ...(options.tenantId !== undefined && options.tenantId !== null ? { tenantId: options.tenantId } : {}),
        ...(hasExplicitNow ? { nowMs } : {})
      })
    : new Map();
  return { hasTriage, triageMap, nowMs };
}

function isTriageExpiredAt(expiresAt, nowMs) {
  if (!expiresAt) return false;
  const expMs = Date.parse(expiresAt);
  return Number.isFinite(expMs) && expMs <= nowMs;
}

function evaluateFindingTriage(finding, fp, triageMap, nowMs, { preserveExisting = false } = {}) {
  if (triageMap instanceof Map && triageMap.size > 0) {
    const matched = matchFindingTriage(finding, triageMap, {
      nowMs,
      extraFingerprints: fp ? [fp] : []
    });
    if (!matched) {
      return { matched: null, activeSuppressed: false, expiredException: false };
    }
    const activeSuppressed = isSuppressionActive(matched, nowMs);
    const expiredException = SUPPRESSING_STATUSES.includes(matched.status) && !activeSuppressed;
    return { matched, activeSuppressed, expiredException };
  }

  if (preserveExisting && finding && typeof finding.triage === 'object' && finding.triage !== null) {
    const matched = { ...finding.triage };
    const activeSuppressed = isSuppressionActive(matched, nowMs);
    const expired = isTriageExpiredAt(matched.expiresAt, nowMs);
    const expiredException = Boolean(finding.expiredException) ||
      (SUPPRESSING_STATUSES.includes(matched.status) && !activeSuppressed);
    return {
      matched: {
        ...matched,
        activeSuppression: activeSuppressed,
        expired
      },
      activeSuppressed,
      expiredException
    };
  }

  return { matched: null, activeSuppressed: false, expiredException: false };
}

/**
 * Diffs current scan findings against a baseline (file path, report object, or array).
 *
 * @param {Array|object} currentFindings
 * @param {string|Array|object|null|undefined} baselineFindings
 * @param {object} [options={}]
 * @returns {{
 *   newFindings: object[],
 *   persistedFindings: object[],
 *   fixedFindings: object[],
 *   suppressedFindings?: object[],
 *   stats: {
 *     totalCurrent: number,
 *     totalBaseline: number,
 *     newCount: number,
 *     persistedCount: number,
 *     fixedCount: number,
 *     suppressedCount?: number,
 *     newBySeverity: { CRITICAL: number, HIGH: number, MEDIUM: number, LOW: number }
 *   }
 * }}
 */
export function diffScanAgainstBaseline(currentFindings, baselineFindings, options = {}) {
  const includeSuspicious = options.includeSuspicious !== undefined ? Boolean(options.includeSuspicious) : true;
  const fingerprintOptions = {
    ignorePort: Boolean(options.ignorePort),
    stripQueryParams: options.stripQueryParams
  };

  const currentList = currentFindings == null
    ? []
    : extractFindingsFromParsed(currentFindings, 'currentFindings');

  let baselineList = [];
  if (typeof baselineFindings === 'string') {
    baselineList = loadBaselineReport(baselineFindings).findings;
  } else if (baselineFindings != null) {
    baselineList = extractFindingsFromParsed(baselineFindings, 'baselineFindings');
  }

  const currentMap = buildActiveFingerprintMap(currentList, { includeSuspicious, fingerprintOptions });
  const baselineMap = buildActiveFingerprintMap(baselineList, { includeSuspicious, fingerprintOptions });

  const newFindings = [];
  const persistedFindings = [];
  const fixedFindings = [];

  for (const [fp, curr] of currentMap.entries()) {
    if (baselineMap.has(fp)) {
      persistedFindings.push(curr);
    } else {
      newFindings.push(curr);
    }
  }

  for (const [fp, base] of baselineMap.entries()) {
    if (!currentMap.has(fp)) {
      fixedFindings.push(base);
    }
  }

  const sortedNew = sortBySeverityDesc(newFindings);
  const sortedPersisted = sortBySeverityDesc(persistedFindings);
  const sortedFixed = sortBySeverityDesc(fixedFindings);

  const { hasTriage, triageMap, nowMs } = resolveGateTriageContext(options);
  if (!hasTriage) {
    return {
      newFindings: sortedNew,
      persistedFindings: sortedPersisted,
      fixedFindings: sortedFixed,
      stats: {
        totalCurrent: currentMap.size,
        totalBaseline: baselineMap.size,
        newCount: sortedNew.length,
        persistedCount: sortedPersisted.length,
        fixedCount: sortedFixed.length,
        newBySeverity: countBySeverity(sortedNew)
      }
    };
  }

  const activeNew = [];
  const activePersisted = [];
  const suppressedFindings = [];

  const partitionList = (items, activeDest) => {
    for (const item of items) {
      const fp = item.fingerprint || fingerprintFinding(item, fingerprintOptions);
      const { matched, activeSuppressed, expiredException } = evaluateFindingTriage(item, fp, triageMap, nowMs);
      if (activeSuppressed) {
        suppressedFindings.push({ ...item, fingerprint: fp, triage: matched });
      } else if (matched) {
        activeDest.push({
          ...item,
          fingerprint: fp,
          triage: matched,
          ...(expiredException ? { expiredException: true } : {})
        });
      } else {
        activeDest.push(item);
      }
    }
  };

  partitionList(sortedNew, activeNew);
  partitionList(sortedPersisted, activePersisted);
  const sortedSuppressed = sortBySeverityDesc(suppressedFindings);

  return {
    newFindings: activeNew,
    persistedFindings: activePersisted,
    fixedFindings: sortedFixed,
    suppressedFindings: sortedSuppressed,
    stats: {
      totalCurrent: currentMap.size,
      totalBaseline: baselineMap.size,
      newCount: activeNew.length,
      persistedCount: activePersisted.length,
      fixedCount: sortedFixed.length,
      suppressedCount: sortedSuppressed.length,
      newBySeverity: countBySeverity(activeNew)
    }
  };
}

function normalizeThreshold(raw, optionName, { allowNumber = false } = {}) {
  if (raw === undefined || raw === null) return 'none';
  if (allowNumber && typeof raw === 'number' && Number.isInteger(raw) && raw >= 0) {
    return raw;
  }
  const str = String(raw).trim().toLowerCase();
  if (Object.hasOwn(THRESHOLD_MIN_RANK, str)) {
    return str;
  }
  throw new CiGateError(
    `Invalid ${optionName} threshold "${raw}": expected critical, high, medium, low, any, or none`,
    400
  );
}

/**
 * Evaluates a differential scan result against CI policy thresholds.
 * Only `VULNERABLE` findings block CI by default (`includeSuspicious: false`).
 * Active `accepted_risk` / `false_positive` triage records suppress blocking findings
 * into `suppressed`; expired triage exceptions remain blocking (`expiredException: true`).
 *
 * @param {object} diffResult
 * @param {object} [options={}]
 * @returns {{
 *   passed: boolean,
 *   exitCode: 0 | 1,
 *   threshold: string,
 *   failOnNew: string,
 *   failOnTotal: string | number,
 *   includeSuspicious: boolean,
 *   blockingFindings: object[],
 *   suppressed: object[],
 *   suppressedCount: number,
 *   reason: string,
 *   summary: object
 * }}
 */
export function evaluateCiGate(diffResult, options = {}) {
  if (!diffResult || typeof diffResult !== 'object') {
    throw new CiGateError('evaluateCiGate requires a valid diffResult object', 400);
  }

  const failOnNew = normalizeThreshold(options.failOnNew ?? 'high', 'failOnNew');
  const failOnTotal = normalizeThreshold(options.failOnTotal ?? 'none', 'failOnTotal', { allowNumber: true });
  const includeSuspicious = Boolean(options.includeSuspicious);
  const { hasTriage, triageMap, nowMs } = resolveGateTriageContext(options);

  const rawNewFindings = Array.isArray(diffResult.newFindings) ? diffResult.newFindings : [];
  const rawPersistedFindings = Array.isArray(diffResult.persistedFindings) ? diffResult.persistedFindings : [];
  const fixedFindings = Array.isArray(diffResult.fixedFindings) ? diffResult.fixedFindings : [];
  const priorSuppressed = Array.isArray(diffResult.suppressedFindings) ? diffResult.suppressedFindings : [];

  const minNewRank = THRESHOLD_MIN_RANK[failOnNew];
  const blockingMap = new Map();
  const suppressedMap = new Map();
  const effectiveNew = [...rawNewFindings];
  const effectivePersisted = [...rawPersistedFindings];

  const newFpSet = new Set();
  for (const f of rawNewFindings) {
    if (f && typeof f === 'object') {
      newFpSet.add(f.fingerprint || fingerprintFinding(f));
    }
  }
  const persistedFpSet = new Set();
  for (const f of rawPersistedFindings) {
    if (f && typeof f === 'object') {
      persistedFpSet.add(f.fingerprint || fingerprintFinding(f));
    }
  }

  // Handle findings previously partitioned into diffResult.suppressedFindings:
  // Always re-verify whether those suppressions are still active (both with and without
  // triageRecords); expired or missing suppressions reactivate for gate evaluation.
  for (const f of priorSuppressed) {
    if (!f || typeof f !== 'object') continue;
    const status = normalizeStatus(f.status);
    const severity = normalizeSeverity(f.severity);
    const fp = f.fingerprint || fingerprintFinding(f);

    const evalRes = hasTriage
      ? evaluateFindingTriage(f, fp, triageMap, nowMs)
      : evaluateFindingTriage(f, fp, null, nowMs, { preserveExisting: true });
    const { matched, activeSuppressed } = evalRes;
    const expiredException = evalRes.expiredException || (!hasTriage && !matched);

    if (activeSuppressed) {
      if (isActionableStatus(status, includeSuspicious)) {
        suppressedMap.set(fp, { ...f, status, severity, fingerprint: fp, triage: matched });
      }
    } else {
      const reactivated = {
        ...f,
        status,
        severity,
        fingerprint: fp,
        ...(matched ? { triage: matched } : {}),
        ...(expiredException ? { expiredException: true } : {})
      };
      if (!newFpSet.has(fp) && !persistedFpSet.has(fp)) {
        effectiveNew.push(reactivated);
        newFpSet.add(fp);
      }
    }
  }

  const annotateAndCheckSuppression = (finding) => {
    const status = normalizeStatus(finding.status);
    const severity = normalizeSeverity(finding.severity);
    const fp = finding.fingerprint || fingerprintFinding(finding);
    const { matched, activeSuppressed, expiredException } = evaluateFindingTriage(
      finding,
      fp,
      triageMap,
      nowMs,
      { preserveExisting: !hasTriage }
    );
    const annotated = {
      ...finding,
      status,
      severity,
      fingerprint: fp,
      ...(matched ? { triage: matched } : {}),
      ...(expiredException ? { expiredException: true } : {})
    };
    return { annotated, activeSuppressed, status, severity, fp };
  };

  const unsuppressedActionableTotal = [];

  for (const finding of effectiveNew) {
    if (!finding || typeof finding !== 'object') continue;
    const status = normalizeStatus(finding.status);
    if (!isActionableStatus(status, includeSuspicious)) continue;

    const { annotated, activeSuppressed, severity, fp } = annotateAndCheckSuppression(finding);
    if (activeSuppressed) {
      suppressedMap.set(fp, annotated);
      continue;
    }

    unsuppressedActionableTotal.push(annotated);
    const sevRank = SEVERITY_RANK[severity] || 0;
    if (sevRank >= minNewRank) {
      blockingMap.set(fp, annotated);
    }
  }

  for (const finding of effectivePersisted) {
    if (!finding || typeof finding !== 'object') continue;
    const status = normalizeStatus(finding.status);
    if (!isActionableStatus(status, includeSuspicious)) continue;

    const { annotated, activeSuppressed, severity, fp } = annotateAndCheckSuppression(finding);
    if (activeSuppressed) {
      if (!suppressedMap.has(fp)) {
        suppressedMap.set(fp, annotated);
      }
      continue;
    }

    unsuppressedActionableTotal.push(annotated);
    const sevRank = SEVERITY_RANK[severity] || 0;
    if (
      isActionableStatus(annotated.status, includeSuspicious) &&
      annotated.expiredException === true &&
      sevRank >= minNewRank &&
      !blockingMap.has(fp)
    ) {
      blockingMap.set(fp, annotated);
    }
  }

  if (typeof failOnTotal === 'number') {
    const exceeded = failOnTotal === 0
      ? unsuppressedActionableTotal.length > 0
      : unsuppressedActionableTotal.length >= failOnTotal;
    if (exceeded) {
      for (const annotated of unsuppressedActionableTotal) {
        if (!blockingMap.has(annotated.fingerprint)) {
          blockingMap.set(annotated.fingerprint, annotated);
        }
      }
    }
  } else if (failOnTotal !== 'none') {
    const minTotalRank = THRESHOLD_MIN_RANK[failOnTotal];
    for (const annotated of unsuppressedActionableTotal) {
      const sevRank = SEVERITY_RANK[annotated.severity] || 0;
      if (sevRank >= minTotalRank && !blockingMap.has(annotated.fingerprint)) {
        blockingMap.set(annotated.fingerprint, annotated);
      }
    }
  }

  const blockingFindings = sortBySeverityDesc(Array.from(blockingMap.values()));
  const suppressed = sortBySeverityDesc(Array.from(suppressedMap.values()));
  const expiredExceptionCount = blockingFindings.filter(f => f.expiredException === true).length;
  const passed = blockingFindings.length === 0;
  const exitCode = passed ? 0 : 1;

  const policyDesc = `failOnNew=${failOnNew}${failOnTotal !== 'none' ? `, failOnTotal=${failOnTotal}` : ''}, includeSuspicious=${includeSuspicious}`;
  let reason;
  if (passed) {
    reason = suppressed.length > 0
      ? `Passed: no blocking findings exceed CI threshold (${policyDesc}); ${suppressed.length} finding(s) suppressed by active triage.`
      : `Passed: no blocking findings exceed CI threshold (${policyDesc}).`;
  } else {
    reason = expiredExceptionCount > 0
      ? `Failed: ${blockingFindings.length} blocking finding(s) exceed CI threshold (${policyDesc}), including ${expiredExceptionCount} expired triage exception(s).`
      : `Failed: ${blockingFindings.length} blocking finding(s) exceed CI threshold (${policyDesc}).`;
  }

  return {
    passed,
    exitCode,
    threshold: failOnNew,
    failOnNew,
    failOnTotal,
    includeSuspicious,
    blockingFindings,
    suppressed,
    suppressedCount: suppressed.length,
    reason,
    summary: {
      passed,
      exitCode,
      blockingCount: blockingFindings.length,
      suppressedCount: suppressed.length,
      expiredExceptionCount,
      newCount: effectiveNew.length,
      persistedCount: effectivePersisted.length,
      fixedCount: fixedFindings.length,
      failOnNew,
      failOnTotal,
      includeSuspicious
    }
  };
}

function sanitizeMdTableCell(value, maxLen = 220) {
  const redacted = redactSecretsInText(String(value ?? ''));
  const stripped = redacted
    .replace(/[\r\n\t]+/g, ' ')
    .replace(CONTROL_CHAR_RE, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/~{3,}/g, m => m.replace(/~/g, '\\~'))
    .replace(/\s+/g, ' ')
    .trim();

  if (!stripped) return '';
  if (stripped.length > maxLen) {
    return `${stripped.slice(0, maxLen - 1)}…`;
  }
  return stripped;
}

function formatSeverityBadge(severity) {
  const sev = normalizeSeverity(severity);
  switch (sev) {
    case 'CRITICAL': return '🔴 CRITICAL';
    case 'HIGH': return '🟠 HIGH';
    case 'MEDIUM': return '🟡 MEDIUM';
    case 'LOW': return '🟢 LOW';
    default: return '⚪ NONE';
  }
}

function extractS1ProofSnippet(finding) {
  if (Array.isArray(finding.evidenceQuotes) && finding.evidenceQuotes.length > 0) {
    const first = finding.evidenceQuotes.find(q => typeof q === 'string' && q.trim());
    if (first) return first;
  }
  if (finding.proofArtifact && typeof finding.proofArtifact === 'object' && finding.proofArtifact.extractedProof) {
    return finding.proofArtifact.extractedProof;
  }
  if (finding.reproduction && typeof finding.reproduction === 'object' && finding.reproduction.observedSignal) {
    return finding.reproduction.observedSignal;
  }
  return finding.detail || finding.reason || '';
}

function extractCurlRepro(finding) {
  if (finding.reproduction && typeof finding.reproduction === 'object' && typeof finding.reproduction.curl === 'string') {
    return finding.reproduction.curl;
  }
  if (typeof finding.curl === 'string') {
    return finding.curl;
  }
  if (
    finding.proofArtifact &&
    typeof finding.proofArtifact === 'object' &&
    typeof finding.proofArtifact.verificationCommand === 'string'
  ) {
    return finding.proofArtifact.verificationCommand;
  }
  return '';
}

function extractFixGuidance(finding) {
  if (finding.fix) return finding.fix;
  if (finding.remediation) return finding.remediation;
  if (finding.aiSolution && typeof finding.aiSolution === 'object' && finding.aiSolution.plainExplanation) {
    return finding.aiSolution.plainExplanation;
  }
  const meta = getCheckMeta(finding.checkId || finding.name || finding.id);
  return meta?.defaultFix || meta?.remediation || '';
}

function formatCheckCell(f) {
  const checkRaw = f.checkId || f.name || 'unknown';
  const cves = extractFindingCveIds(f);
  const baseLabel = cves.length > 0
    ? `<code>${sanitizeMdTableCell(checkRaw, 80)}</code> (${cves.map(c => sanitizeMdTableCell(c, 32)).join(', ')})`
    : `<code>${sanitizeMdTableCell(checkRaw, 80)}</code>`;
  return f.expiredException
    ? `${baseLabel} <strong>(EXPIRED EXCEPTION)</strong>`
    : baseLabel;
}

function formatTargetCell(f) {
  const rawTarget = f.path
    ? `${f.target || f.url || ''} ${f.path}`.trim()
    : (f.url || f.target || 'N/A');
  return sanitizeMdTableCell(rawTarget, 140) || 'N/A';
}

/**
 * Formats a GitHub/GitLab PR review Markdown comment summarizing the CI differential gate.
 * Neutralizes control characters, Markdown table pipes, HTML tags, and unbalanced code fences.
 *
 * @param {object} diffResult
 * @param {object} gateResult
 * @param {object} [options={}]
 * @returns {string}
 */
export function formatPrCommentMarkdown(diffResult, gateResult, options = {}) {
  const diff = diffResult && typeof diffResult === 'object' ? diffResult : {};
  let gate;
  if (gateResult && typeof gateResult === 'object') {
    if (options.triageRecords && !Array.isArray(gateResult.suppressed)) {
      gate = evaluateCiGate(diff, {
        failOnNew: gateResult.failOnNew ?? options.failOnNew ?? 'high',
        failOnTotal: gateResult.failOnTotal ?? options.failOnTotal ?? 'none',
        includeSuspicious: gateResult.includeSuspicious ?? options.includeSuspicious ?? false,
        ...options
      });
    } else {
      gate = gateResult;
    }
  } else {
    gate = evaluateCiGate(diff, options);
  }

  const suppressed = Array.isArray(gate.suppressed) ? gate.suppressed : [];
  const suppressedFpSet = new Set(
    suppressed.map(f => f.fingerprint || fingerprintFinding(f))
  );

  const blockingByFp = new Map();
  for (const b of (Array.isArray(gate.blockingFindings) ? gate.blockingFindings : [])) {
    if (b && typeof b === 'object') {
      blockingByFp.set(b.fingerprint || fingerprintFinding(b), b);
    }
  }

  const rawNewFindings = Array.isArray(diff.newFindings) ? diff.newFindings : [];
  const rawPersistedFindings = Array.isArray(diff.persistedFindings) ? diff.persistedFindings : [];
  const fixedFindings = Array.isArray(diff.fixedFindings) ? diff.fixedFindings : [];

  const enrichFinding = (f) => {
    const fp = f.fingerprint || fingerprintFinding(f);
    const blockingMatch = blockingByFp.get(fp);
    if (!blockingMatch) return f;
    return {
      ...f,
      ...(blockingMatch.triage && !f.triage ? { triage: blockingMatch.triage } : {}),
      ...(blockingMatch.expiredException ? { expiredException: true } : {})
    };
  };

  const newFindings = rawNewFindings
    .filter(f => f && typeof f === 'object' && !suppressedFpSet.has(f.fingerprint || fingerprintFinding(f)))
    .map(enrichFinding);
  const persistedFindings = rawPersistedFindings
    .filter(f => f && typeof f === 'object' && !suppressedFpSet.has(f.fingerprint || fingerprintFinding(f)))
    .map(enrichFinding);

  const knownFpSet = new Set([
    ...newFindings.map(f => f.fingerprint || fingerprintFinding(f)),
    ...persistedFindings.map(f => f.fingerprint || fingerprintFinding(f))
  ]);
  for (const [fp, b] of blockingByFp.entries()) {
    if (!suppressedFpSet.has(fp) && !knownFpSet.has(fp)) {
      newFindings.push(b);
      knownFpSet.add(fp);
    }
  }

  const activeAll = [...newFindings, ...persistedFindings];

  const newBySev = suppressed.length > 0
    ? countBySeverity(newFindings)
    : (diff.stats?.newBySeverity || countBySeverity(newFindings));
  const persistedBySev = countBySeverity(persistedFindings);
  const fixedBySev = countBySeverity(fixedFindings);
  const activeBySev = countBySeverity(activeAll);
  const suppressedBySev = countBySeverity(suppressed);

  const header = gate.passed
    ? '## ✅ SecScan CI Gate: PASSED'
    : '## 🚨 SecScan CI Gate: FAILED';

  const lines = [
    header,
    '',
    `> ${sanitizeMdTableCell(gate.reason || '', 300)}`,
    '',
    '### Differential Summary',
    '',
    '| Category | Total | CRITICAL | HIGH | MEDIUM | LOW |',
    '| :--- | :---: | :---: | :---: | :---: | :---: |',
    `| **New** | ${newFindings.length} | ${newBySev.CRITICAL ?? 0} | ${newBySev.HIGH ?? 0} | ${newBySev.MEDIUM ?? 0} | ${newBySev.LOW ?? 0} |`,
    `| **Persisted** | ${persistedFindings.length} | ${persistedBySev.CRITICAL} | ${persistedBySev.HIGH} | ${persistedBySev.MEDIUM} | ${persistedBySev.LOW} |`,
    `| **Fixed** | ${fixedFindings.length} | ${fixedBySev.CRITICAL} | ${fixedBySev.HIGH} | ${fixedBySev.MEDIUM} | ${fixedBySev.LOW} |`
  ];

  if (suppressed.length > 0) {
    lines.push(
      `| **Suppressed (Triage)** | ${suppressed.length} | ${suppressedBySev.CRITICAL} | ${suppressedBySev.HIGH} | ${suppressedBySev.MEDIUM} | ${suppressedBySev.LOW} |`
    );
  }

  lines.push(
    `| **Active Total** | ${activeAll.length} | ${activeBySev.CRITICAL} | ${activeBySev.HIGH} | ${activeBySev.MEDIUM} | ${activeBySev.LOW} |`
  );

  if (newFindings.length > 0) {
    lines.push(
      '',
      '<details open>',
      `<summary><strong>New Findings (${newFindings.length})</strong></summary>`,
      '',
      '| Severity | Check / CVE | Path / Target | S1 Proof Snippet | Repro | Fix Guidance |',
      '| :--- | :--- | :--- | :--- | :--- | :--- |'
    );

    const maxRows = Number.isInteger(options.maxNewRows) && options.maxNewRows > 0 ? options.maxNewRows : 50;
    for (const f of newFindings.slice(0, maxRows)) {
      const checkLabel = formatCheckCell(f);
      const pathCell = formatTargetCell(f);

      const s1Raw = extractS1ProofSnippet(f);
      const s1Cell = s1Raw ? sanitizeMdTableCell(s1Raw, 160) : '—';

      const curlRaw = extractCurlRepro(f);
      const curlCell = curlRaw ? `<code>${sanitizeMdTableCell(curlRaw, 160)}</code>` : '—';

      const fixRaw = extractFixGuidance(f);
      const fixCell = fixRaw ? sanitizeMdTableCell(fixRaw, 180) : '—';

      lines.push(
        `| ${formatSeverityBadge(f.severity)} | ${checkLabel} | ${pathCell} | ${s1Cell} | ${curlCell} | ${fixCell} |`
      );
    }

    if (newFindings.length > maxRows) {
      lines.push('', `_Showing first ${maxRows} of ${newFindings.length} new findings._`);
    }

    lines.push('', '</details>');
  } else {
    lines.push('', 'No new actionable findings were introduced in this change.');
  }

  if (suppressed.length > 0) {
    lines.push(
      '',
      '<details>',
      `<summary><strong>Suppressed by Active Triage / Risk Acceptance (${suppressed.length})</strong></summary>`,
      '',
      '| Severity | Check / CVE | Path / Target | Triage Status | Reason | Expires At |',
      '| :--- | :--- | :--- | :--- | :--- | :--- |'
    );

    const maxSuppressedRows = Number.isInteger(options.maxSuppressedRows) && options.maxSuppressedRows > 0
      ? options.maxSuppressedRows
      : 50;
    for (const f of suppressed.slice(0, maxSuppressedRows)) {
      const checkLabel = formatCheckCell({ ...f, expiredException: false });
      const pathCell = formatTargetCell(f);
      const triageStatus = sanitizeMdTableCell(f.triage?.status || 'suppressed', 32) || 'suppressed';
      const triageReason = sanitizeMdTableCell(f.triage?.reason || '—', 180) || '—';
      const triageExpires = sanitizeMdTableCell(f.triage?.expiresAt || 'No expiration', 48) || 'No expiration';

      lines.push(
        `| ${formatSeverityBadge(f.severity)} | ${checkLabel} | ${pathCell} | <code>${triageStatus}</code> | ${triageReason} | ${triageExpires} |`
      );
    }

    if (suppressed.length > maxSuppressedRows) {
      lines.push('', `_Showing first ${maxSuppressedRows} of ${suppressed.length} suppressed findings._`);
    }

    lines.push('', '</details>');
  }

  if (fixedFindings.length > 0) {
    lines.push(
      '',
      '<details>',
      `<summary><strong>🎉 Fixed Findings (${fixedFindings.length})</strong></summary>`,
      ''
    );
    for (const f of fixedFindings.slice(0, 50)) {
      const checkLabel = sanitizeMdTableCell(f.checkId || f.name || 'unknown', 80);
      const targetLabel = sanitizeMdTableCell(f.url || f.target || f.path || 'N/A', 140);
      const sevLabel = sanitizeMdTableCell(normalizeSeverity(f.severity), 16);
      lines.push(`- **${sevLabel}** <code>${checkLabel}</code> on ${targetLabel}`);
    }
    lines.push('', '</details>');
  }

  if (newFindings.length > 0 && options.includeVerifyPlan !== false) {
    try {
      const plan = buildVerifyFixPlan(newFindings, options);
      if (plan.cliCommand) {
        lines.push(
          '',
          '### Verify Fix Command',
          '',
          '```bash',
          plan.cliCommand,
          '```'
        );
      }
    } catch {
      // Omit CLI verify command if untrusted finding metadata fails strict shell-safety validation
    }
  }

  return closeUnbalancedFences(lines.join('\n'));
}

function validateCheckId(rawCheckId) {
  if (typeof rawCheckId !== 'string') {
    throw new CiGateError('Check ID must be a non-empty string', 400);
  }
  const trimmed = rawCheckId.trim();
  if (!trimmed || SHELL_METACHAR_RE.test(trimmed) || !CHECK_ID_RE.test(trimmed)) {
    throw new CiGateError(`Unsafe or invalid checkId rejected: "${trimmed}"`, 400);
  }
  return trimmed.toLowerCase();
}

function resolveSafeCheckId(finding) {
  if (finding.checkId !== undefined && finding.checkId !== null && String(finding.checkId).trim() !== '') {
    return validateCheckId(String(finding.checkId));
  }
  const rawName = String(finding.name || finding.id || '').trim();
  if (!rawName) {
    throw new CiGateError('Finding is missing checkId/name for verify-fix plan', 400);
  }
  if (SHELL_METACHAR_RE.test(rawName)) {
    throw new CiGateError(`Unsafe characters rejected in finding check name: "${rawName}"`, 400);
  }
  if (CHECK_ID_RE.test(rawName)) {
    return rawName.toLowerCase();
  }
  if (/^[a-z0-9 ._-]+$/i.test(rawName)) {
    const meta = getCheckMeta(rawName);
    if (meta && typeof meta.id === 'string' && meta.id !== 'unknown' && CHECK_ID_RE.test(meta.id)) {
      return meta.id.toLowerCase();
    }
  }
  throw new CiGateError(`Invalid checkId/name rejected: "${rawName}"`, 400);
}

function validateTargetUrl(rawUrl) {
  if (typeof rawUrl !== 'string') {
    throw new CiGateError('Target URL must be a non-empty string', 400);
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || SHELL_METACHAR_RE.test(trimmed)) {
    throw new CiGateError(`Unsafe or invalid target URL rejected: "${trimmed}"`, 400);
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new CiGateError(`Malformed target URL rejected: "${trimmed}"`, 400);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new CiGateError(`Unsupported target URL protocol "${parsed.protocol}": only http/https allowed`, 400);
  }
  if (!parsed.hostname) {
    throw new CiGateError(`Target URL missing hostname: "${trimmed}"`, 400);
  }
  if (parsed.username || parsed.password) {
    throw new CiGateError('Target URL must not contain embedded credentials', 400);
  }
  if (SHELL_METACHAR_RE.test(parsed.href)) {
    throw new CiGateError(`Unsafe characters detected in normalized URL: "${parsed.href}"`, 400);
  }

  return parsed.href;
}

function resolveFindingsForVerifyPlan(findingsInput, options = {}) {
  if (typeof findingsInput === 'string') {
    const fp = findingsInput.trim().toLowerCase();
    if (!FINGERPRINT_RE.test(fp)) {
      throw new CiGateError(`Invalid finding fingerprint "${findingsInput}"`, 400);
    }
    const pool = Array.isArray(options.allFindings)
      ? options.allFindings
      : (Array.isArray(options.findings) ? options.findings : []);
    const matches = pool.filter(f => {
      if (!f || typeof f !== 'object') return false;
      const candidateFp = f.fingerprint || fingerprintFinding(f, options);
      return String(candidateFp).toLowerCase() === fp;
    });
    if (matches.length === 0) {
      throw new CiGateError(`No finding matched fingerprint "${fp}"`, 400);
    }
    return matches;
  }

  if (Array.isArray(findingsInput)) {
    return findingsInput.filter(f => f && typeof f === 'object');
  }

  if (findingsInput && typeof findingsInput === 'object') {
    if (Array.isArray(findingsInput.newFindings)) {
      return findingsInput.newFindings.filter(f => f && typeof f === 'object');
    }
    if (Array.isArray(findingsInput.findings)) {
      return findingsInput.findings.filter(f => f && typeof f === 'object');
    }
    return [findingsInput];
  }

  throw new CiGateError('buildVerifyFixPlan requires a finding, array of findings, or fingerprint string', 400);
}

/**
 * Builds a minimal, shell-injection-safe targeted re-scan plan for verifying fixes.
 * Deduplicates target URLs and check IDs and validates both strictly against shell metacharacters.
 *
 * @param {object|object[]|string} findings
 * @param {object} [options={}]
 * @returns {{
 *   targetUrls: string[],
 *   checkIds: string[],
 *   cliCommand: string | null,
 *   findingFingerprints: string[]
 * }}
 */
export function buildVerifyFixPlan(findings, options = {}) {
  const resolvedFindings = resolveFindingsForVerifyPlan(findings, options);
  const targetUrlSet = new Set();
  const checkIdSet = new Set();
  const fingerprintSet = new Set();

  for (const f of resolvedFindings) {
    const checkId = resolveSafeCheckId(f);
    checkIdSet.add(checkId);

    const candidateUrls = [];
    if (typeof f.url === 'string' && f.url.trim()) {
      candidateUrls.push(f.url);
    } else if (typeof f.target === 'string' && f.target.trim()) {
      candidateUrls.push(f.target);
    } else if (Array.isArray(f.pages) && f.pages.length > 0) {
      for (const p of f.pages) {
        if (typeof p === 'string' && p.trim()) candidateUrls.push(p);
      }
    }

    if (candidateUrls.length === 0) {
      throw new CiGateError(`Finding "${checkId}" is missing a valid target URL`, 400);
    }

    for (const rawUrl of candidateUrls) {
      targetUrlSet.add(validateTargetUrl(rawUrl));
    }

    const fp = f.fingerprint || fingerprintFinding(f, options);
    fingerprintSet.add(fp);
  }

  if (Array.isArray(options.targetUrls)) {
    for (const u of options.targetUrls) {
      targetUrlSet.add(validateTargetUrl(u));
    }
  }
  if (Array.isArray(options.checkIds)) {
    for (const id of options.checkIds) {
      checkIdSet.add(validateCheckId(id));
    }
  }

  const targetUrls = Array.from(targetUrlSet);
  const checkIds = Array.from(checkIdSet);
  const findingFingerprints = Array.from(fingerprintSet);

  if (typeof options.cliPrefix === 'string' && /[\u0000-\u001f\u007f]/.test(options.cliPrefix)) {
    throw new CiGateError('Invalid cliPrefix option', 400);
  }
  const rawCliPrefix = typeof options.cliPrefix === 'string' && options.cliPrefix.trim()
    ? options.cliPrefix.trim()
    : 'secscan';
  if (
    /[\u0000-\u001f\u007f]/.test(rawCliPrefix) ||
    !/^[a-z0-9._-]+(?: +[a-z0-9._/-]+)*$/i.test(rawCliPrefix) ||
    SHELL_METACHAR_RE.test(rawCliPrefix.replace(/ +/g, ''))
  ) {
    throw new CiGateError('Invalid cliPrefix option', 400);
  }

  const cliCommand = targetUrls.length > 0 && checkIds.length > 0
    ? `${rawCliPrefix} ${targetUrls.map(u => `'${u}'`).join(' ')} --checks ${checkIds.join(',')}`
    : null;

  return {
    targetUrls,
    checkIds,
    cliCommand,
    findingFingerprints
  };
}

export {
  diffScanAgainstBaseline as diffFindings,
  formatPrCommentMarkdown as renderPrCommentMarkdown
};
