import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { URL } from 'node:url';
import { extractFindingCveIds } from './html-report.js';

export const TRIAGE_STATUSES = Object.freeze([
  'open',
  'in_progress',
  'accepted_risk',
  'false_positive',
  'fixed'
]);

export const SUPPRESSING_STATUSES = Object.freeze([
  'accepted_risk',
  'false_positive'
]);

const TENANT_ID_RE = /^[a-zA-Z0-9._-]{1,128}$/;
const FINGERPRINT_RE = /^[a-zA-Z0-9._:-]{6,128}$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/g;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_STORAGE_BYTES = 10 * 1024 * 1024; // 10 MiB
const MIN_SUPPRESSION_REASON_LEN = 3;
const MAX_REASON_LEN = 1000;

/**
 * Validation and persistence error thrown by findings triage operations.
 */
export class TriageValidationError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=400]
   * @param {string} [code='TRIAGE_VALIDATION_ERROR']
   */
  constructor(message, statusCode = 400, code = 'TRIAGE_VALIDATION_ERROR') {
    super(String(message ?? 'Triage validation error'));
    this.name = 'TriageValidationError';
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 600
        ? statusCode
        : 400;
    this.code = code;
  }
}

function assertNoProtoKeys(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoProtoKeys(value[i], seen);
    }
    return;
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new TriageValidationError(
        `Rejected payload containing forbidden key "${key}"`,
        400,
        'UNSAFE_TRIAGE_PAYLOAD'
      );
    }
    assertNoProtoKeys(value[key], seen);
  }
}

function validateTenantId(tenantId) {
  if (typeof tenantId !== 'string') {
    throw new TriageValidationError('tenantId must be a non-empty string', 400, 'INVALID_TENANT_ID');
  }
  if (
    !TENANT_ID_RE.test(tenantId) ||
    FORBIDDEN_PROTO_KEYS.has(tenantId) ||
    tenantId === '.' ||
    tenantId === '..'
  ) {
    throw new TriageValidationError(
      'Invalid tenantId: expected 1-128 characters matching [a-zA-Z0-9._-]',
      400,
      'INVALID_TENANT_ID'
    );
  }
  return tenantId;
}

function validateFingerprint(fingerprint, label = 'fingerprint') {
  if (typeof fingerprint !== 'string') {
    throw new TriageValidationError(`${label} must be a non-empty string`, 400, 'INVALID_FINGERPRINT');
  }
  const trimmed = fingerprint.trim();
  if (
    !trimmed ||
    !FINGERPRINT_RE.test(trimmed) ||
    FORBIDDEN_PROTO_KEYS.has(trimmed) ||
    trimmed === '.' ||
    trimmed === '..'
  ) {
    throw new TriageValidationError(
      `Invalid ${label}: expected 6-128 characters matching [a-zA-Z0-9._:-]`,
      400,
      'INVALID_FINGERPRINT'
    );
  }
  return trimmed;
}

function validateTriageStatus(status) {
  if (typeof status !== 'string' || !TRIAGE_STATUSES.includes(status)) {
    throw new TriageValidationError(
      `Invalid triage status "${String(status ?? '')}": expected one of ${TRIAGE_STATUSES.join(', ')}`,
      400,
      'INVALID_TRIAGE_STATUS'
    );
  }
  return status;
}

function validateReason(reason, status) {
  if (reason !== null && reason !== undefined && typeof reason !== 'string') {
    throw new TriageValidationError('reason must be a string', 400, 'INVALID_REASON');
  }
  const raw = typeof reason === 'string' ? reason : '';
  if (raw.includes('\u0000')) {
    throw new TriageValidationError('reason must not contain NUL bytes', 400, 'INVALID_REASON');
  }
  const trimmed = raw.replace(CONTROL_CHAR_RE, ' ').trim();
  if (trimmed.length > MAX_REASON_LEN) {
    throw new TriageValidationError(
      `reason exceeds maximum length of ${MAX_REASON_LEN} characters`,
      400,
      'INVALID_REASON'
    );
  }
  if (SUPPRESSING_STATUSES.includes(status) && trimmed.length < MIN_SUPPRESSION_REASON_LEN) {
    throw new TriageValidationError(
      `reason is required (minimum ${MIN_SUPPRESSION_REASON_LEN} characters) when status is "${status}"`,
      400,
      'REASON_REQUIRED'
    );
  }
  return trimmed;
}

function validateExpiresAt(expiresAt) {
  if (expiresAt === null || expiresAt === undefined) {
    return null;
  }
  if (expiresAt instanceof Date) {
    const ms = expiresAt.getTime();
    if (!Number.isFinite(ms)) {
      throw new TriageValidationError('expiresAt must be a valid ISO-8601 date', 400, 'INVALID_EXPIRES_AT');
    }
    return new Date(ms).toISOString();
  }
  if (typeof expiresAt !== 'string') {
    throw new TriageValidationError('expiresAt must be an ISO-8601 date string or null', 400, 'INVALID_EXPIRES_AT');
  }
  const trimmed = expiresAt.trim();
  if (!trimmed) {
    return null;
  }
  if (!ISO_DATE_RE.test(trimmed)) {
    throw new TriageValidationError(
      'expiresAt must be a valid ISO-8601 date string',
      400,
      'INVALID_EXPIRES_AT'
    );
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    throw new TriageValidationError(
      'expiresAt must be a valid ISO-8601 date string',
      400,
      'INVALID_EXPIRES_AT'
    );
  }
  // Guard against calendar rollover such as 2026-02-30 -> 2026-03-02 when date-only or Z-suffixed.
  const datePart = trimmed.slice(0, 10);
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed) || trimmed.toUpperCase().endsWith('Z')) {
    const isoDay = new Date(ms).toISOString().slice(0, 10);
    if (isoDay !== datePart) {
      throw new TriageValidationError(
        `expiresAt "${trimmed}" is not a valid calendar date`,
        400,
        'INVALID_EXPIRES_AT'
      );
    }
  }
  return new Date(ms).toISOString();
}

function sanitizeOptionalMeta(value, maxLen = 512) {
  if (value === null || value === undefined) return null;
  const cleaned = String(value).replace(CONTROL_CHAR_RE, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

function normalizeTargetForTriage(rawTarget) {
  if (typeof rawTarget !== 'string') return '';
  const cleaned = rawTarget.replace(CONTROL_CHAR_RE, '').trim();
  if (!cleaned) return '';

  try {
    const parsed = new URL(cleaned);
    const protocol = parsed.protocol.toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const port = parsed.port ? `:${parsed.port}` : '';
    const rawPathname = parsed.pathname || '/';
    const normPathname = rawPathname.length > 1 ? rawPathname.replace(/\/+$/, '') || '/' : rawPathname;
    return `${protocol}//${hostname}${port}${normPathname}`;
  } catch {
    const withoutQueryOrHash = cleaned.split('#')[0].split('?')[0].trim().toLowerCase();
    if (!withoutQueryOrHash) return '';
    if (withoutQueryOrHash === '/') return '/';
    return withoutQueryOrHash.replace(/\/+$/, '') || '/';
  }
}

function normalizePathField(rawPath) {
  if (typeof rawPath !== 'string') return '';
  const cleaned = rawPath.replace(CONTROL_CHAR_RE, '').trim();
  if (!cleaned) return '';

  try {
    if (/^https?:\/\//i.test(cleaned)) {
      return normalizeTargetForTriage(cleaned);
    }
  } catch {
    // Fall through to relative path normalization
  }

  const withoutQueryOrHash = cleaned.split('#')[0].split('?')[0].trim();
  if (!withoutQueryOrHash) return '';
  if (withoutQueryOrHash === '/') return '/';
  return withoutQueryOrHash.replace(/\/+$/, '') || '/';
}

function extractCanonicalCves(finding) {
  const cves = new Set(extractFindingCveIds(finding));
  if (typeof finding.cveId === 'string' && finding.cveId.trim()) {
    cves.add(finding.cveId.replace(CONTROL_CHAR_RE, '').trim().toUpperCase());
  }
  return Array.from(cves).sort();
}

function computeCanonicalHashFingerprint(finding) {
  const checkKey = String(finding.checkId || finding.name || finding.id || '')
    .replace(CONTROL_CHAR_RE, '')
    .trim()
    .toLowerCase();
  const targetNorm = normalizeTargetForTriage(finding.target || finding.url || '');
  const pathNorm = normalizePathField(finding.path || '');
  const endpointNorm = normalizePathField(finding.endpoint || '');
  const paramNorm = String(finding.parameter || finding.param || '')
    .replace(CONTROL_CHAR_RE, '')
    .trim()
    .toLowerCase();
  const cves = extractCanonicalCves(finding);

  if (!checkKey && !targetNorm && !pathNorm && !endpointNorm && !paramNorm && cves.length === 0) {
    throw new TriageValidationError(
      'Finding must include checkId/name, target/url, path/endpoint, parameter, cveId, or valid fingerprint',
      400,
      'INVALID_FINDING_FOR_FINGERPRINT'
    );
  }

  const canonical = JSON.stringify([
    checkKey,
    targetNorm,
    pathNorm,
    endpointNorm,
    paramNorm,
    cves
  ]);
  const digest = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 24);
  return `trg_${digest}`;
}

/**
 * Computes a deterministic, cross-scan finding fingerprint (`trg_<24 hex chars>`),
 * or accepts a caller-provided `fingerprint` matching `/^[a-zA-Z0-9._:-]{6,128}$/`.
 *
 * @param {object|string} finding
 * @param {object} [options={}]
 * @param {boolean} [options.ignoreProvidedFingerprint=false]
 * @returns {string}
 */
export function computeTriageFingerprint(finding, options = {}) {
  if (typeof finding === 'string') {
    return validateFingerprint(finding, 'fingerprint');
  }
  if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
    throw new TriageValidationError(
      'Finding must be a non-null object or valid fingerprint string',
      400,
      'INVALID_FINDING_FOR_FINGERPRINT'
    );
  }

  if (!options.ignoreProvidedFingerprint && finding.fingerprint !== undefined && finding.fingerprint !== null) {
    const rawFp = typeof finding.fingerprint === 'string' ? finding.fingerprint.trim() : '';
    if (rawFp !== '') {
      return validateFingerprint(rawFp, 'finding.fingerprint');
    }
    if (typeof finding.fingerprint !== 'string') {
      throw new TriageValidationError('finding.fingerprint must be a string', 400, 'INVALID_FINGERPRINT');
    }
  }

  return computeCanonicalHashFingerprint(finding);
}

/**
 * Returns true ONLY when the triage record has a suppressing status (`accepted_risk`
 * or `false_positive`) and is not expired as of `nowMs`.
 *
 * @param {object|null|undefined} record
 * @param {number} [nowMs=Date.now()]
 * @returns {boolean}
 */
export function isSuppressionActive(record, nowMs = Date.now()) {
  if (!record || typeof record !== 'object') return false;
  if (!SUPPRESSING_STATUSES.includes(record.status)) return false;

  const effectiveNow = Number.isFinite(nowMs) ? nowMs : Date.now();
  if (!record.expiresAt) return true;

  const expMs = Date.parse(record.expiresAt);
  if (!Number.isFinite(expMs)) return false;
  return expMs > effectiveNow;
}

function isRecordExpired(record, nowMs = Date.now()) {
  if (!record || typeof record !== 'object' || !record.expiresAt) return false;
  const effectiveNow = Number.isFinite(nowMs) ? nowMs : Date.now();
  const expMs = Date.parse(record.expiresAt);
  if (!Number.isFinite(expMs)) return false;
  return expMs <= effectiveNow;
}

function annotateTriageRecord(record, nowMs = Date.now()) {
  const effectiveNow = Number.isFinite(nowMs) ? nowMs : Date.now();
  return {
    ...record,
    activeSuppression: isSuppressionActive(record, effectiveNow),
    expired: isRecordExpired(record, effectiveNow)
  };
}

function resolveCandidateFingerprints(finding, extraFingerprints = []) {
  const candidates = [];
  const seen = new Set();
  const pushValid = (raw) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (
      trimmed &&
      FINGERPRINT_RE.test(trimmed) &&
      !FORBIDDEN_PROTO_KEYS.has(trimmed) &&
      !seen.has(trimmed)
    ) {
      seen.add(trimmed);
      candidates.push(trimmed);
    }
  };

  if (finding && typeof finding === 'object') {
    pushValid(finding.fingerprint);
    try {
      pushValid(computeTriageFingerprint(finding));
    } catch {
      // Ignore findings missing fingerprintable attributes
    }
    try {
      pushValid(computeTriageFingerprint(finding, { ignoreProvidedFingerprint: true }));
    } catch {
      // Ignore findings missing canonical attributes
    }
  } else if (typeof finding === 'string') {
    pushValid(finding);
  }

  if (Array.isArray(extraFingerprints)) {
    for (const extra of extraFingerprints) {
      pushValid(extra);
    }
  }

  return candidates;
}

/**
 * Validates an array of inline triage records, rejecting prototype-pollution keys,
 * invalid tenantIds/fingerprints, invalid statuses, missing/short (<3-char) reasons
 * on `accepted_risk`/`false_positive`, and invalid or rolled-over ISO-8601 `expiresAt` values.
 *
 * @param {Array<object>|null|undefined} records
 * @returns {Array<object>}
 */
export function validateInlineTriageRecords(records) {
  if (records === null || records === undefined) {
    return [];
  }
  if (!Array.isArray(records)) {
    throw new TriageValidationError('triageRecords must be an array', 400, 'INVALID_TRIAGE_RECORDS');
  }
  assertNoProtoKeys(records);

  const sanitized = [];
  for (const rawRec of records) {
    if (!rawRec || typeof rawRec !== 'object' || Array.isArray(rawRec)) {
      throw new TriageValidationError('Each triage record must be an object', 400, 'INVALID_TRIAGE_RECORD');
    }

    const tenantId = rawRec.tenantId !== undefined && rawRec.tenantId !== null
      ? validateTenantId(rawRec.tenantId)
      : 'default';
    const status = validateTriageStatus(rawRec.status);
    const reason = validateReason(rawRec.reason ?? '', status);
    const expiresAt = validateExpiresAt(rawRec.expiresAt ?? null);

    let fingerprint = null;
    if (rawRec.fingerprint !== undefined && rawRec.fingerprint !== null) {
      fingerprint = validateFingerprint(rawRec.fingerprint, 'fingerprint');
    } else if (rawRec.finding !== undefined && rawRec.finding !== null) {
      fingerprint = computeTriageFingerprint(rawRec.finding);
    } else {
      try {
        fingerprint = computeTriageFingerprint(rawRec);
      } catch {
        fingerprint = null;
      }
    }

    sanitized.push({
      tenantId,
      ...(fingerprint ? { fingerprint } : {}),
      ...(rawRec.finding && typeof rawRec.finding === 'object' ? { finding: rawRec.finding } : {}),
      status,
      reason,
      expiresAt,
      checkId: sanitizeOptionalMeta(rawRec.checkId, 128),
      target: sanitizeOptionalMeta(rawRec.target, 512),
      title: sanitizeOptionalMeta(rawRec.title, 512),
      updatedBy: sanitizeOptionalMeta(rawRec.updatedBy, 128),
      createdAt: sanitizeOptionalMeta(rawRec.createdAt, 64),
      updatedAt: sanitizeOptionalMeta(rawRec.updatedAt, 64)
    });
  }

  return sanitized;
}

/**
 * Normalizes `triageRecords` (Array, Map, or `FindingsTriageStore`) into a lookup
 * `Map<fingerprint, annotatedRecord>` scoped to `tenantId` at `nowMs`.
 *
 * @param {FindingsTriageStore|Map|Array|null|undefined} triageRecords
 * @param {object} [options={}]
 * @returns {Map<string, object>}
 */
export function normalizeTriageLookupMap(triageRecords, options = {}) {
  const map = new Map();
  if (!triageRecords) return map;

  const hasExplicitNow = options.nowMs !== undefined && options.nowMs !== null;
  const effectiveNow = hasExplicitNow && Number.isFinite(Number(options.nowMs))
    ? Number(options.nowMs)
    : Date.now();
  const hasExplicitTenant = options.tenantId !== undefined && options.tenantId !== null;
  const resolvedTenant = hasExplicitTenant ? validateTenantId(options.tenantId) : 'default';

  const insertRecord = (rawRecord, fallbackKey = null) => {
    if (!rawRecord || typeof rawRecord !== 'object') return;
    if (typeof rawRecord.status !== 'string' || !TRIAGE_STATUSES.includes(rawRecord.status)) return;

    if (hasExplicitTenant && rawRecord.tenantId !== undefined && rawRecord.tenantId !== null) {
      if (rawRecord.tenantId !== resolvedTenant) return;
    }

    let fp = null;
    if (typeof rawRecord.fingerprint === 'string' && rawRecord.fingerprint.trim()) {
      try {
        fp = validateFingerprint(rawRecord.fingerprint, 'fingerprint');
      } catch {
        return;
      }
    } else if (typeof fallbackKey === 'string' && fallbackKey.trim()) {
      try {
        fp = validateFingerprint(fallbackKey, 'fingerprint');
      } catch {
        return;
      }
    } else if (rawRecord.finding && typeof rawRecord.finding === 'object') {
      try {
        fp = computeTriageFingerprint(rawRecord.finding);
      } catch {
        return;
      }
    } else {
      try {
        fp = computeTriageFingerprint(rawRecord);
      } catch {
        return;
      }
    }

    const baseRecord = {
      tenantId: rawRecord.tenantId || resolvedTenant,
      fingerprint: fp,
      status: rawRecord.status,
      reason: typeof rawRecord.reason === 'string' ? rawRecord.reason : '',
      expiresAt: rawRecord.expiresAt || null,
      checkId: rawRecord.checkId ?? null,
      target: rawRecord.target ?? null,
      title: rawRecord.title ?? null,
      updatedBy: rawRecord.updatedBy ?? null,
      createdAt: rawRecord.createdAt ?? null,
      updatedAt: rawRecord.updatedAt ?? null
    };

    // Always recompute activeSuppression & expired from status/expiresAt; never trust caller booleans.
    map.set(fp, annotateTriageRecord(baseRecord, effectiveNow));
  };

  if (triageRecords instanceof FindingsTriageStore) {
    const storeMap = triageRecords.buildMap(resolvedTenant);
    for (const [fp, rec] of storeMap.entries()) {
      if (hasExplicitNow) {
        insertRecord(rec, fp);
      } else {
        map.set(fp, { ...rec });
      }
    }
    return map;
  }

  if (typeof triageRecords.buildMap === 'function') {
    const storeMap = triageRecords.buildMap(resolvedTenant);
    if (storeMap instanceof Map) {
      for (const [fp, rec] of storeMap.entries()) {
        insertRecord(rec, fp);
      }
    }
    return map;
  }

  if (triageRecords instanceof Map) {
    for (const [fp, rec] of triageRecords.entries()) {
      insertRecord(rec, fp);
    }
    return map;
  }

  if (Array.isArray(triageRecords)) {
    for (const rec of triageRecords) {
      insertRecord(rec, null);
    }
    return map;
  }

  return map;
}

/**
 * Looks up a matching triage record for `finding` inside a normalized `triageMap`.
 *
 * @param {object} finding
 * @param {Map<string, object>} triageMap
 * @param {object} [options={}]
 * @returns {object|null}
 */
export function matchFindingTriage(finding, triageMap, options = {}) {
  if (!finding || !(triageMap instanceof Map) || triageMap.size === 0) {
    return null;
  }

  const candidates = resolveCandidateFingerprints(finding, options.extraFingerprints);
  for (const fp of candidates) {
    const rec = triageMap.get(fp);
    if (rec) {
      if (options.nowMs !== undefined && options.nowMs !== null && Number.isFinite(Number(options.nowMs))) {
        return annotateTriageRecord(rec, Number(options.nowMs));
      }
      return { ...rec };
    }
  }
  return null;
}

/**
 * Tenant-scoped persistent store for findings triage and time-bounded risk acceptance.
 */
export class FindingsTriageStore {
  #storagePath;
  #now;
  #tenants = new Map();

  /**
   * @param {object} [options={}]
   * @param {string|null} [options.storagePath=null]
   * @param {() => number} [options.now]
   */
  constructor({ storagePath = null, now = () => Date.now() } = {}) {
    if (storagePath !== null && storagePath !== undefined) {
      if (typeof storagePath !== 'string' || storagePath.includes('\u0000')) {
        throw new TriageValidationError('storagePath must be a valid file path string', 400, 'INVALID_STORAGE_PATH');
      }
      const trimmed = storagePath.trim();
      this.#storagePath = trimmed ? path.resolve(trimmed) : null;
    } else {
      this.#storagePath = null;
    }

    this.#now = typeof now === 'function' ? now : () => Date.now();

    if (this.#storagePath) {
      this.#loadFromDisk();
    }
  }

  #getNowMs() {
    const val = Number(this.#now());
    return Number.isFinite(val) ? val : Date.now();
  }

  #getOrCreateTenantMap(tenantId) {
    let tenantMap = this.#tenants.get(tenantId);
    if (!tenantMap) {
      tenantMap = new Map();
      this.#tenants.set(tenantId, tenantMap);
    }
    return tenantMap;
  }

  #loadFromDisk() {
    let stat;
    try {
      stat = fs.lstatSync(this.#storagePath);
    } catch (err) {
      if (err?.code === 'ENOENT') return;
      throw new TriageValidationError(
        `Unable to access triage storage "${this.#storagePath}": ${err?.message || String(err)}`,
        500,
        'TRIAGE_STORAGE_READ_ERROR'
      );
    }

    if (stat.isSymbolicLink()) {
      throw new TriageValidationError(
        'Triage storage path must not be a symbolic link',
        403,
        'SYMLINK_BLOCKED'
      );
    }
    if (!stat.isFile()) {
      throw new TriageValidationError(
        'Triage storage path is not a regular file',
        400,
        'INVALID_STORAGE_PATH'
      );
    }
    if (stat.size > MAX_STORAGE_BYTES) {
      throw new TriageValidationError(
        `Triage storage exceeds maximum size of ${MAX_STORAGE_BYTES} bytes`,
        413,
        'TRIAGE_STORAGE_TOO_LARGE'
      );
    }

    let parsed;
    try {
      const raw = fs.readFileSync(this.#storagePath, 'utf8');
      if (Buffer.byteLength(raw, 'utf8') > MAX_STORAGE_BYTES) {
        throw new TriageValidationError(
          `Triage storage exceeds maximum size of ${MAX_STORAGE_BYTES} bytes`,
          413,
          'TRIAGE_STORAGE_TOO_LARGE'
        );
      }
      parsed = JSON.parse(raw);
    } catch (err) {
      if (err instanceof TriageValidationError) throw err;
      throw new TriageValidationError(
        `Malformed JSON in triage storage "${this.#storagePath}": ${err?.message || String(err)}`,
        500,
        'TRIAGE_STORAGE_CORRUPT'
      );
    }

    assertNoProtoKeys(parsed);

    const records = [];
    if (Array.isArray(parsed)) {
      records.push(...parsed);
    } else if (parsed && typeof parsed === 'object') {
      if (Array.isArray(parsed.records)) {
        records.push(...parsed.records);
      } else if (parsed.tenants && typeof parsed.tenants === 'object' && !Array.isArray(parsed.tenants)) {
        for (const [tKey, entries] of Object.entries(parsed.tenants)) {
          if (entries && typeof entries === 'object' && !Array.isArray(entries)) {
            for (const rec of Object.values(entries)) {
              if (rec && typeof rec === 'object') {
                records.push({ tenantId: rec.tenantId || tKey, ...rec });
              }
            }
          }
        }
      }
    }

    for (const rawRec of records) {
      if (!rawRec || typeof rawRec !== 'object') continue;
      const tenantId = validateTenantId(rawRec.tenantId || 'default');
      const fingerprint = validateFingerprint(rawRec.fingerprint);
      const status = validateTriageStatus(rawRec.status);
      const reason = validateReason(rawRec.reason ?? '', status);
      const expiresAt = validateExpiresAt(rawRec.expiresAt ?? null);
      const nowIso = new Date(this.#getNowMs()).toISOString();

      const stored = {
        tenantId,
        fingerprint,
        status,
        reason,
        expiresAt,
        checkId: sanitizeOptionalMeta(rawRec.checkId, 128),
        target: sanitizeOptionalMeta(rawRec.target, 512),
        title: sanitizeOptionalMeta(rawRec.title, 512),
        updatedBy: sanitizeOptionalMeta(rawRec.updatedBy, 128),
        createdAt: sanitizeOptionalMeta(rawRec.createdAt, 64) || nowIso,
        updatedAt: sanitizeOptionalMeta(rawRec.updatedAt, 64) || nowIso
      };

      this.#getOrCreateTenantMap(tenantId).set(fingerprint, stored);
    }
  }

  #persistToDisk() {
    if (!this.#storagePath) return;

    const dir = path.dirname(this.#storagePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const dirStat = fs.lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new TriageValidationError(
        'Triage storage parent directory must not be a symbolic link',
        403,
        'SYMLINK_BLOCKED'
      );
    }

    try {
      const existingStat = fs.lstatSync(this.#storagePath);
      if (existingStat.isSymbolicLink()) {
        throw new TriageValidationError(
          'Triage storage target file must not be a symbolic link',
          403,
          'SYMLINK_BLOCKED'
        );
      }
    } catch (err) {
      if (err instanceof TriageValidationError) throw err;
      if (err?.code !== 'ENOENT') {
        throw new TriageValidationError(
          `Unable to inspect triage storage path: ${err?.message || String(err)}`,
          500,
          'TRIAGE_STORAGE_WRITE_ERROR'
        );
      }
    }

    const allRecords = [];
    const sortedTenants = Array.from(this.#tenants.keys()).sort();
    for (const tenantId of sortedTenants) {
      const tenantMap = this.#tenants.get(tenantId);
      const sortedFps = Array.from(tenantMap.keys()).sort();
      for (const fp of sortedFps) {
        allRecords.push({ ...tenantMap.get(fp) });
      }
    }

    const payload = JSON.stringify(
      {
        version: 1,
        updatedAt: new Date(this.#getNowMs()).toISOString(),
        records: allRecords
      },
      null,
      2
    );

    if (Buffer.byteLength(payload, 'utf8') > MAX_STORAGE_BYTES) {
      throw new TriageValidationError(
        `Triage storage payload exceeds maximum size of ${MAX_STORAGE_BYTES} bytes`,
        413,
        'TRIAGE_STORAGE_TOO_LARGE'
      );
    }

    const tmpName = `.${path.basename(this.#storagePath)}.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const tmpPath = path.join(dir, tmpName);

    try {
      fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
      try {
        fs.chmodSync(tmpPath, 0o600);
      } catch {
        // Windows ACLs may ignore POSIX chmod
      }
      const tmpStat = fs.lstatSync(tmpPath);
      if (tmpStat.isSymbolicLink()) {
        throw new TriageValidationError(
          'Temporary triage file failed symlink check',
          403,
          'SYMLINK_BLOCKED'
        );
      }
      fs.renameSync(tmpPath, this.#storagePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // Best-effort cleanup
      }
      if (err instanceof TriageValidationError) throw err;
      throw new TriageValidationError(
        `Failed to atomically persist triage storage: ${err?.message || String(err)}`,
        500,
        'TRIAGE_STORAGE_WRITE_ERROR'
      );
    }
  }

  /**
   * Creates or updates a tenant-scoped finding triage decision.
   *
   * @param {object} params
   * @returns {object}
   */
  upsert(params) {
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      throw new TriageValidationError('upsert requires a non-null options object', 400);
    }
    assertNoProtoKeys(params);

    const {
      tenantId = 'default',
      fingerprint = null,
      finding = null,
      status,
      reason = '',
      expiresAt = null,
      updatedBy = null,
      checkId = null,
      target = null,
      title = null
    } = params;

    const cleanTenant = validateTenantId(tenantId);
    const cleanStatus = validateTriageStatus(status);
    const cleanReason = validateReason(reason, cleanStatus);
    const cleanExpiresAt = validateExpiresAt(expiresAt);

    let resolvedFp;
    if (fingerprint !== null && fingerprint !== undefined && String(fingerprint).trim() !== '') {
      resolvedFp = validateFingerprint(fingerprint, 'fingerprint');
    } else if (finding !== null && finding !== undefined) {
      resolvedFp = computeTriageFingerprint(finding);
    } else {
      throw new TriageValidationError(
        'Either fingerprint or finding must be provided to upsert',
        400,
        'MISSING_FINGERPRINT'
      );
    }

    const nowMs = this.#getNowMs();
    const nowIso = new Date(nowMs).toISOString();
    const tenantMap = this.#getOrCreateTenantMap(cleanTenant);
    const existing = tenantMap.get(resolvedFp);

    const findingObj = finding && typeof finding === 'object' ? finding : null;
    const resolvedCheckId = sanitizeOptionalMeta(
      checkId ?? findingObj?.checkId ?? findingObj?.name ?? existing?.checkId ?? null,
      128
    );
    const resolvedTarget = sanitizeOptionalMeta(
      target ?? findingObj?.target ?? findingObj?.url ?? existing?.target ?? null,
      512
    );
    const resolvedTitle = sanitizeOptionalMeta(
      title ?? findingObj?.title ?? findingObj?.name ?? existing?.title ?? null,
      512
    );
    const resolvedUpdatedBy = sanitizeOptionalMeta(updatedBy, 128);

    const record = {
      tenantId: cleanTenant,
      fingerprint: resolvedFp,
      status: cleanStatus,
      reason: cleanReason,
      expiresAt: cleanExpiresAt,
      checkId: resolvedCheckId,
      target: resolvedTarget,
      title: resolvedTitle,
      updatedBy: resolvedUpdatedBy,
      createdAt: existing ? existing.createdAt : nowIso,
      updatedAt: nowIso
    };

    tenantMap.set(resolvedFp, record);
    try {
      this.#persistToDisk();
    } catch (err) {
      if (existing) {
        tenantMap.set(resolvedFp, existing);
      } else {
        tenantMap.delete(resolvedFp);
        if (tenantMap.size === 0) this.#tenants.delete(cleanTenant);
      }
      throw err;
    }

    return annotateTriageRecord(record, nowMs);
  }

  /**
   * Retrieves a tenant-scoped triage record by fingerprint, or `null` if absent.
   *
   * @param {string} tenantId
   * @param {string} fingerprint
   * @returns {object|null}
   */
  get(tenantId, fingerprint) {
    const cleanTenant = validateTenantId(tenantId);
    const cleanFp = validateFingerprint(fingerprint);
    const tenantMap = this.#tenants.get(cleanTenant);
    if (!tenantMap) return null;
    const record = tenantMap.get(cleanFp);
    if (!record) return null;
    return annotateTriageRecord(record, this.#getNowMs());
  }

  /**
   * Deletes a tenant-scoped triage record and persists changes atomically.
   *
   * @param {string} tenantId
   * @param {string} fingerprint
   * @returns {boolean}
   */
  delete(tenantId, fingerprint) {
    const cleanTenant = validateTenantId(tenantId);
    const cleanFp = validateFingerprint(fingerprint);
    const tenantMap = this.#tenants.get(cleanTenant);
    if (!tenantMap || !tenantMap.has(cleanFp)) {
      return false;
    }

    const previous = tenantMap.get(cleanFp);
    tenantMap.delete(cleanFp);
    if (tenantMap.size === 0) {
      this.#tenants.delete(cleanTenant);
    }

    try {
      this.#persistToDisk();
    } catch (err) {
      this.#getOrCreateTenantMap(cleanTenant).set(cleanFp, previous);
      throw err;
    }
    return true;
  }

  /**
   * Lists tenant-scoped triage records sorted by `updatedAt` descending.
   *
   * @param {string} [tenantId='default']
   * @param {object} [options={}]
   * @param {string|null} [options.status=null]
   * @param {boolean} [options.includeExpired=true]
   * @returns {Array<object>}
   */
  list(tenantId = 'default', { status = null, includeExpired = true } = {}) {
    const cleanTenant = validateTenantId(tenantId);
    const filterStatus = status !== null && status !== undefined ? validateTriageStatus(status) : null;
    const tenantMap = this.#tenants.get(cleanTenant);
    if (!tenantMap) return [];

    const nowMs = this.#getNowMs();
    const out = [];
    for (const record of tenantMap.values()) {
      const annotated = annotateTriageRecord(record, nowMs);
      if (filterStatus && annotated.status !== filterStatus) continue;
      if (!includeExpired && annotated.expired) continue;
      out.push(annotated);
    }

    out.sort((a, b) => {
      const uCmp = String(b.updatedAt || '').localeCompare(String(a.updatedAt || ''));
      if (uCmp !== 0) return uCmp;
      const cCmp = String(b.createdAt || '').localeCompare(String(a.createdAt || ''));
      if (cCmp !== 0) return cCmp;
      return String(a.fingerprint || '').localeCompare(String(b.fingerprint || ''));
    });

    return out;
  }

  /**
   * Builds a `Map<fingerprint, annotatedRecord>` for O(1) lookup within a tenant.
   *
   * @param {string} [tenantId='default']
   * @returns {Map<string, object>}
   */
  buildMap(tenantId = 'default') {
    const cleanTenant = validateTenantId(tenantId);
    const map = new Map();
    const tenantMap = this.#tenants.get(cleanTenant);
    if (!tenantMap) return map;

    const nowMs = this.#getNowMs();
    for (const [fp, record] of tenantMap.entries()) {
      map.set(fp, annotateTriageRecord(record, nowMs));
    }
    return map;
  }

  /**
   * Annotates findings with their matching tenant-scoped `triage` record.
   *
   * @param {Array<object>} findings
   * @param {string} [tenantId='default']
   * @returns {Array<object>}
   */
  applyToFindings(findings, tenantId = 'default') {
    const cleanTenant = validateTenantId(tenantId);
    if (!Array.isArray(findings)) return [];
    const triageMap = this.buildMap(cleanTenant);

    return findings.map((finding) => {
      if (!finding || typeof finding !== 'object') return finding;
      const matched = matchFindingTriage(finding, triageMap);
      if (!matched) return { ...finding };
      return {
        ...finding,
        triage: matched
      };
    });
  }
}
