import crypto from 'node:crypto';
import { redactCredentials } from './pool.js';

const ROLES = Object.freeze(['admin', 'analyst', 'viewer', 'runner']);
const TRIAGE_STATUSES = Object.freeze([
  'open',
  'in_progress',
  'accepted_risk',
  'false_positive',
  'fixed'
]);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const GENESIS_HASH = '0'.repeat(64);
const AUDIT_ADVISORY_LOCK_ID = 732189402;
const SCAN_RESERVATION_ADVISORY_LOCK_NS = 732189403;
const USER_ADMIN_ADVISORY_LOCK_NS = 732189404;

function hashTenantLockKey(tenantId) {
  const digest = crypto.createHash('sha256').update(String(tenantId), 'utf8').digest();
  return digest.readInt32BE(0);
}

const TENANT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const RESOURCE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SECRET_NAME_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
const FINGERPRINT_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const METHOD_RE = /^[A-Za-z0-9._-]{1,64}$/;
const STATUS_RE = /^[A-Za-z0-9._-]{1,64}$/;
const DOMAIN_RE = /^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

/**
 * Error thrown by PostgreSQL repository validation or constraint checks.
 */
export class DbRepositoryError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=400]
   * @param {string} [code='DB_REPOSITORY_ERROR']
   */
  constructor(message, statusCode = 400, code = 'DB_REPOSITORY_ERROR') {
    super(String(message ?? 'Database repository error'));
    this.name = 'DbRepositoryError';
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 600
        ? statusCode
        : 400;
    this.code = String(code || 'DB_REPOSITORY_ERROR');
  }
}

function assertSafePayload(value, label = 'payload', seen = new Set()) {
  if (value === null || value === undefined) return;
  if (typeof value !== 'object') return;
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new DbRepositoryError(`Invalid Date in ${label}`, 400, 'INVALID_INPUT');
    }
    return;
  }
  if (Buffer.isBuffer(value) || value instanceof RegExp) return;
  if (seen.has(value)) {
    throw new DbRepositoryError(`Circular reference in ${label}`, 400, 'INVALID_INPUT');
  }
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertSafePayload(value[i], `${label}[${i}]`, seen);
    }
    return;
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new DbRepositoryError(
        `Rejected ${label} containing forbidden key "${key}"`,
        400,
        'UNSAFE_PAYLOAD'
      );
    }
    assertSafePayload(value[key], `${label}.${key}`, seen);
  }
}

function assertPlainObject(value, label = 'input') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new DbRepositoryError(`${label} must be a plain object`, 400, 'INVALID_INPUT');
  }
  assertSafePayload(value, label);
  return value;
}

function validateIdentifier(value, label, pattern = RESOURCE_ID_RE) {
  if (typeof value !== 'string') {
    throw new DbRepositoryError(`${label} must be a non-empty string`, 400, 'INVALID_IDENTIFIER');
  }
  const trimmed = value.trim();
  if (
    !trimmed ||
    trimmed === '.' ||
    trimmed === '..' ||
    FORBIDDEN_KEYS.has(trimmed) ||
    !pattern.test(trimmed)
  ) {
    throw new DbRepositoryError(`Invalid ${label}`, 400, 'INVALID_IDENTIFIER');
  }
  return trimmed;
}

function validateTenantId(tenantId) {
  return validateIdentifier(tenantId, 'tenantId', TENANT_ID_RE);
}

function validateOptionalIdentifier(value, label, pattern = RESOURCE_ID_RE) {
  if (value === null || value === undefined || value === '') {
    return null;
  }
  return validateIdentifier(value, label, pattern);
}

function validateRole(role) {
  if (typeof role !== 'string' || !ROLES.includes(role)) {
    throw new DbRepositoryError(
      `Invalid role "${String(role ?? '')}"; expected one of: ${ROLES.join(', ')}`,
      400,
      'INVALID_ROLE'
    );
  }
  return role;
}

function validateEmail(email, { required = false } = {}) {
  if (email === null || email === undefined || email === '') {
    if (required) {
      throw new DbRepositoryError('email is required', 400, 'INVALID_EMAIL');
    }
    return null;
  }
  if (typeof email !== 'string') {
    throw new DbRepositoryError('email must be a string', 400, 'INVALID_EMAIL');
  }
  const normalized = email.trim().toLowerCase();
  if (!normalized) {
    if (required) {
      throw new DbRepositoryError('email is required', 400, 'INVALID_EMAIL');
    }
    return null;
  }
  if (
    normalized.length > 320 ||
    CONTROL_CHAR_RE.test(normalized) ||
    !EMAIL_RE.test(normalized)
  ) {
    throw new DbRepositoryError('Invalid email format', 400, 'INVALID_EMAIL');
  }
  return normalized;
}

function validateDomain(domain) {
  if (typeof domain !== 'string') {
    throw new DbRepositoryError('domain must be a non-empty string', 400, 'INVALID_DOMAIN');
  }
  const normalized = domain.trim().toLowerCase();
  if (
    !normalized ||
    normalized.length > 253 ||
    normalized.includes('..') ||
    FORBIDDEN_KEYS.has(normalized) ||
    CONTROL_CHAR_RE.test(normalized) ||
    !DOMAIN_RE.test(normalized)
  ) {
    throw new DbRepositoryError('Invalid domain', 400, 'INVALID_DOMAIN');
  }
  return normalized;
}

function validateSafeText(value, label, { maxLen = 512, required = false, defaultValue = null } = {}) {
  if (value === null || value === undefined) {
    if (required) {
      throw new DbRepositoryError(`${label} is required`, 400, 'INVALID_INPUT');
    }
    return defaultValue;
  }
  if (typeof value !== 'string') {
    throw new DbRepositoryError(`${label} must be a string`, 400, 'INVALID_INPUT');
  }
  if (value.includes('\u0000')) {
    throw new DbRepositoryError(`${label} must not contain NUL bytes`, 400, 'INVALID_INPUT');
  }
  const trimmed = value.trim();
  if (required && !trimmed) {
    throw new DbRepositoryError(`${label} must not be empty`, 400, 'INVALID_INPUT');
  }
  if (trimmed.length > maxLen) {
    throw new DbRepositoryError(`${label} exceeds maximum length of ${maxLen}`, 400, 'INVALID_INPUT');
  }
  return trimmed;
}

function validateTimestamp(value, label, { required = false } = {}) {
  if (value === null || value === undefined || value === '') {
    if (required) {
      throw new DbRepositoryError(`${label} is required`, 400, 'INVALID_TIMESTAMP');
    }
    return null;
  }
  let ms;
  if (value instanceof Date) {
    ms = value.getTime();
  } else if (typeof value === 'number') {
    ms = value;
  } else if (typeof value === 'string') {
    ms = Date.parse(value.trim());
  } else {
    throw new DbRepositoryError(`${label} must be a valid Date or ISO string`, 400, 'INVALID_TIMESTAMP');
  }
  if (!Number.isFinite(ms)) {
    throw new DbRepositoryError(`Invalid ${label} timestamp`, 400, 'INVALID_TIMESTAMP');
  }
  return new Date(ms).toISOString();
}

function validateBoundedInt(value, label, { min = 0, max = Number.MAX_SAFE_INTEGER, fallback = null } = {}) {
  if (value === null || value === undefined) {
    if (fallback !== null) return fallback;
    throw new DbRepositoryError(`${label} is required`, 400, 'INVALID_INPUT');
  }
  const num = Number(value);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new DbRepositoryError(
      `${label} must be an integer between ${min} and ${max}`,
      400,
      'INVALID_INPUT'
    );
  }
  return num;
}

function validatePagination({ limit = 100, offset = 0, maxLimit = 1000 } = {}) {
  const cleanLimit = validateBoundedInt(limit, 'limit', { min: 1, max: maxLimit, fallback: 100 });
  const cleanOffset = validateBoundedInt(offset, 'offset', { min: 0, max: 1_000_000, fallback: 0 });
  return { limit: cleanLimit, offset: cleanOffset };
}

function validateTargetUrl(rawUrl) {
  const clean = validateSafeText(rawUrl, 'targetUrl', { maxLen: 2048, required: true });
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    throw new DbRepositoryError('Invalid targetUrl format', 400, 'INVALID_TARGET_URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new DbRepositoryError('targetUrl must use http:// or https://', 400, 'INVALID_TARGET_URL');
  }
  return clean;
}

function validateStringArray(value, label, { maxItems = 500, maxItemLen = 128 } = {}) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new DbRepositoryError(`${label} must be an array`, 400, 'INVALID_INPUT');
  }
  if (value.length > maxItems) {
    throw new DbRepositoryError(`${label} exceeds maximum of ${maxItems} items`, 400, 'INVALID_INPUT');
  }
  return value.map((item, idx) =>
    validateSafeText(item, `${label}[${idx}]`, { maxLen: maxItemLen, required: true })
  );
}

function validatePermissionArrayParam(value, label, { allowNull = false, required = false } = {}) {
  if (value === undefined) {
    if (required) {
      throw new DbRepositoryError(`${label} is required`, 400, 'INVALID_INPUT');
    }
    return allowNull ? null : [];
  }
  if (value === null) {
    if (allowNull) return null;
    throw new DbRepositoryError(`${label} must be an array`, 400, 'INVALID_INPUT');
  }
  const items = validateStringArray(value, label, { maxItems: 500, maxItemLen: 128 });
  const out = [];
  const seen = new Set();
  for (let i = 0; i < items.length; i += 1) {
    const clean = items[i];
    if (FORBIDDEN_KEYS.has(clean)) {
      throw new DbRepositoryError(
        `Rejected ${label} containing forbidden key "${clean}"`,
        400,
        'UNSAFE_PAYLOAD'
      );
    }
    if (CONTROL_CHAR_RE.test(clean)) {
      throw new DbRepositoryError(`${label}[${i}] contains invalid control characters`, 400, 'INVALID_INPUT');
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function normalizeDbPermissionArray(raw, { allowNull = false } = {}) {
  if (raw === null || raw === undefined) {
    return allowNull ? null : [];
  }
  let arr = raw;
  if (typeof arr === 'string') {
    try {
      arr = JSON.parse(arr);
    } catch {
      return allowNull ? null : [];
    }
  }
  if (!Array.isArray(arr)) {
    return allowNull ? null : [];
  }
  const out = [];
  const seen = new Set();
  for (const item of arr) {
    if (typeof item !== 'string') continue;
    const clean = item.trim();
    if (!clean || FORBIDDEN_KEYS.has(clean) || CONTROL_CHAR_RE.test(clean) || clean.length > 128) continue;
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function toIso(value) {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  const ms = Date.parse(String(value));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : String(value);
}

function toJsonParam(value) {
  if (value === null || value === undefined) return null;
  return JSON.stringify(value);
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function translatePgError(err) {
  if (err instanceof DbRepositoryError) {
    return err;
  }
  const code = err && typeof err === 'object' ? String(err.code || '') : '';
  if (code === '23505') {
    return new DbRepositoryError('Record already exists', 409, 'CONFLICT');
  }
  if (code === '23503') {
    return new DbRepositoryError('Referenced parent record not found', 404, 'NOT_FOUND');
  }
  if (code === '22P02') {
    return new DbRepositoryError('Invalid parameter syntax', 400, 'INVALID_INPUT');
  }
  return new DbRepositoryError(redactCredentials(err), 500, code || 'DB_ERROR');
}

async function execQuery(pool, text, params = []) {
  try {
    return await pool.query(text, params);
  } catch (err) {
    throw translatePgError(err);
  }
}

async function withTransaction(pool, fn) {
  const hasConnect = typeof pool.connect === 'function';
  const client = hasConnect ? await pool.connect() : pool;
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback errors
    }
    throw translatePgError(err);
  } finally {
    if (hasConnect && typeof client?.release === 'function') {
      client.release();
    }
  }
}

function mapTenantRow(row) {
  if (!row) return null;
  return {
    tenantId: row.tenant_id,
    name: row.name,
    metadata: row.metadata ?? {},
    maxConcurrentScans: Number(row.max_concurrent_scans),
    dailyScanQuota: Number(row.daily_scan_quota),
    allowedCidrs: Array.isArray(row.allowed_cidrs) ? row.allowed_cidrs : [],
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at)
  };
}

function mapWorkspaceRow(row) {
  if (!row) return null;
  return {
    tenantId: row.tenant_id,
    workspaceId: row.workspace_id,
    name: row.name,
    createdAt: toIso(row.created_at)
  };
}

function mapUserRow(row, { includeSecrets = false } = {}) {
  if (!row) return null;
  const base = {
    tenantId: row.tenant_id,
    userId: row.user_id,
    email: row.email ?? null,
    role: row.role,
    mfaEnabled: Boolean(
      row.mfa_enabled !== undefined ? row.mfa_enabled : row.mfa_secret_enc !== null && row.mfa_secret_enc !== undefined
    ),
    disabled: Boolean(row.disabled),
    allowPermissions: normalizeDbPermissionArray(row.allow_permissions, { allowNull: false }),
    denyPermissions: normalizeDbPermissionArray(row.deny_permissions, { allowNull: false }),
    failedLoginAttempts: Number(row.failed_login_attempts ?? 0),
    lockedUntil: toIso(row.locked_until),
    lastLoginAt: toIso(row.last_login_at),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at)
  };
  if (includeSecrets) {
    base.passwordHash = row.password_hash ?? null;
    base.mfaSecretEnc = row.mfa_secret_enc ?? null;
  }
  return base;
}

function mapRolePolicyRow(row) {
  if (!row) return null;
  return {
    tenantId: row.tenant_id,
    role: row.role,
    permissions: normalizeDbPermissionArray(row.permissions, { allowNull: false }),
    updatedBy: row.updated_by ?? null,
    updatedAt: toIso(row.updated_at)
  };
}

function mapSessionRow(row) {
  if (!row) return null;
  return {
    sessionId: row.session_id,
    tenantId: row.tenant_id,
    userId: row.user_id,
    role: row.role,
    refreshTokenHash: row.refresh_token_hash,
    familyId: row.family_id,
    ipAddress: row.ip_address ?? null,
    userAgent: row.user_agent ?? null,
    expiresAt: toIso(row.expires_at),
    revokedAt: toIso(row.revoked_at),
    createdAt: toIso(row.created_at)
  };
}

function mapRevokedTokenRow(row) {
  if (!row) return null;
  return {
    jti: row.jti,
    tenantId: row.tenant_id ?? null,
    userId: row.user_id ?? null,
    reason: row.reason ?? null,
    expiresAt: toIso(row.expires_at),
    revokedAt: toIso(row.revoked_at)
  };
}

function mapApiKeyRow(row, { includeHash = false } = {}) {
  if (!row) return null;
  const mapped = {
    keyId: row.key_id,
    tenantId: row.tenant_id,
    userId: row.user_id ?? null,
    role: row.role,
    name: row.name,
    prefix: row.prefix,
    permissions: normalizeDbPermissionArray(row.permissions, { allowNull: true }),
    createdAt: toIso(row.created_at),
    expiresAt: toIso(row.expires_at),
    revokedAt: toIso(row.revoked_at),
    lastUsedAt: toIso(row.last_used_at)
  };
  if (includeHash) {
    mapped.keyHash = row.key_hash;
  }
  return mapped;
}

function mapVerifiedTargetRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    tenantId: row.tenant_id,
    domain: row.domain,
    method: row.method,
    challengeToken: row.challenge_token,
    status: row.status,
    verifiedAt: toIso(row.verified_at),
    expiresAt: toIso(row.expires_at),
    createdBy: row.created_by ?? null,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at)
  };
}

function mapScanRow(row, { includeResults = true } = {}) {
  if (!row) return null;
  const mapped = {
    scanId: row.scan_id,
    tenantId: row.tenant_id,
    createdBy: row.created_by ?? null,
    status: row.status,
    targets: Array.isArray(row.targets) ? row.targets : [],
    risk: row.risk ?? null,
    stacks: row.stacks ?? null,
    findingsCount: Number(row.findings_count ?? 0),
    vulnerableCount: Number(row.vulnerable_count ?? 0),
    suspiciousCount: Number(row.suspicious_count ?? 0),
    createdAt: toIso(row.created_at),
    completedAt: toIso(row.completed_at)
  };
  if (includeResults) {
    mapped.results = Array.isArray(row.results) ? row.results : [];
  }
  return mapped;
}

function mapTargetSystemRow(row) {
  if (!row) return null;
  return {
    tenantId: row.tenant_id,
    systemId: row.system_id,
    name: row.name,
    environment: row.environment,
    targetUrl: row.target_url,
    config: row.config ?? {},
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at)
  };
}

function mapTriageRow(row) {
  if (!row) return null;
  return {
    tenantId: row.tenant_id,
    fingerprint: row.fingerprint,
    status: row.status,
    reason: row.reason ?? '',
    expiresAt: toIso(row.expires_at),
    checkId: row.check_id ?? null,
    target: row.target ?? null,
    title: row.title ?? null,
    updatedBy: row.updated_by ?? null,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at)
  };
}

function mapVaultSecretRow(row, { includeEnvelope = true } = {}) {
  if (!row) return null;
  const mapped = {
    tenantId: row.tenant_id,
    name: row.name,
    maskedPreview: row.masked_preview || '****',
    keyId: row.key_id ?? row.envelope?.keyId ?? null,
    updatedAt: toIso(row.updated_at)
  };
  if (includeEnvelope) {
    mapped.envelope = row.envelope;
  }
  return mapped;
}

function mapAuditRow(row) {
  if (!row) return null;
  return {
    seq: Number(row.seq),
    timestamp: toIso(row.timestamp),
    tenantId: row.tenant_id ?? null,
    actorId: row.actor_id ?? null,
    actorRole: row.actor_role ?? null,
    action: row.action,
    resource: row.resource ?? null,
    outcome: row.outcome,
    statusCode: Number(row.status_code),
    details: row.details ?? null,
    prevHash: row.prev_hash,
    entryHash: row.entry_hash
  };
}

function mapRateLimitEventRow(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    tenantId: row.tenant_id ?? null,
    actorKey: row.actor_key,
    endpoint: row.endpoint,
    statusCode: Number(row.status_code),
    reason: row.reason ?? null,
    createdAt: toIso(row.created_at)
  };
}

function countFindingsMetrics(results) {
  if (!Array.isArray(results)) {
    return { findingsCount: 0, vulnerableCount: 0, suspiciousCount: 0 };
  }
  let vulnerableCount = 0;
  let suspiciousCount = 0;
  for (const item of results) {
    const status = String(item?.status || '').trim().toUpperCase();
    if (status === 'VULNERABLE') vulnerableCount += 1;
    else if (status === 'SUSPICIOUS') suspiciousCount += 1;
  }
  return {
    findingsCount: results.length,
    vulnerableCount,
    suspiciousCount
  };
}

function resolveTenantAndIdArgs(firstArg, secondArg, idLabel, idPattern = RESOURCE_ID_RE) {
  if (firstArg && typeof firstArg === 'object' && !Array.isArray(firstArg)) {
    assertSafePayload(firstArg, 'params');
    const tenantId = validateTenantId(firstArg.tenantId);
    const id = validateIdentifier(firstArg[idLabel], idLabel, idPattern);
    return { tenantId, id, extra: firstArg };
  }
  return {
    tenantId: validateTenantId(firstArg),
    id: validateIdentifier(secondArg, idLabel, idPattern),
    extra: null
  };
}

function parseUserUpdatePatch(patch) {
  const hasEmail = Object.hasOwn(patch, 'email') && patch.email !== undefined;
  const email = hasEmail ? validateEmail(patch.email) : null;

  const hasRole = Object.hasOwn(patch, 'role') && patch.role !== undefined;
  const role = hasRole ? validateRole(patch.role) : 'viewer';

  const hasPasswordHash = Object.hasOwn(patch, 'passwordHash') && patch.passwordHash !== undefined;
  const passwordHash = hasPasswordHash && patch.passwordHash !== null
    ? validateSafeText(patch.passwordHash, 'passwordHash', { maxLen: 1024, required: true })
    : null;

  const hasMfaSecretEnc = Object.hasOwn(patch, 'mfaSecretEnc') && patch.mfaSecretEnc !== undefined;
  let mfaSecretEnc = null;
  if (hasMfaSecretEnc && patch.mfaSecretEnc !== null) {
    if (typeof patch.mfaSecretEnc !== 'object' || Array.isArray(patch.mfaSecretEnc)) {
      throw new DbRepositoryError('mfaSecretEnc must be a JSON object or null', 400, 'INVALID_INPUT');
    }
    mfaSecretEnc = patch.mfaSecretEnc;
  }

  const hasDisabled = Object.hasOwn(patch, 'disabled') && patch.disabled !== undefined;
  if (hasDisabled && typeof patch.disabled !== 'boolean') {
    throw new DbRepositoryError('disabled must be a boolean', 400, 'INVALID_DISABLED_FLAG');
  }
  const disabled = hasDisabled ? patch.disabled : false;

  const hasFailedAttempts = Object.hasOwn(patch, 'failedLoginAttempts') && patch.failedLoginAttempts !== undefined;
  const failedLoginAttempts = hasFailedAttempts
    ? validateBoundedInt(patch.failedLoginAttempts, 'failedLoginAttempts', { min: 0, max: 1_000_000 })
    : 0;

  const hasLockedUntil = Object.hasOwn(patch, 'lockedUntil') && patch.lockedUntil !== undefined;
  const lockedUntil = hasLockedUntil ? validateTimestamp(patch.lockedUntil, 'lockedUntil') : null;

  const hasLastLoginAt = Object.hasOwn(patch, 'lastLoginAt') && patch.lastLoginAt !== undefined;
  const lastLoginAt = hasLastLoginAt ? validateTimestamp(patch.lastLoginAt, 'lastLoginAt') : null;

  const hasAllowPermissions = Object.hasOwn(patch, 'allowPermissions') && patch.allowPermissions !== undefined;
  const allowPermissions = hasAllowPermissions
    ? validatePermissionArrayParam(patch.allowPermissions, 'allowPermissions')
    : [];

  const hasDenyPermissions = Object.hasOwn(patch, 'denyPermissions') && patch.denyPermissions !== undefined;
  const denyPermissions = hasDenyPermissions
    ? validatePermissionArrayParam(patch.denyPermissions, 'denyPermissions')
    : [];

  return {
    hasEmail,
    email,
    hasRole,
    role,
    hasPasswordHash,
    passwordHash,
    hasMfaSecretEnc,
    mfaSecretEnc,
    hasDisabled,
    disabled,
    hasFailedAttempts,
    failedLoginAttempts,
    hasLockedUntil,
    lockedUntil,
    hasLastLoginAt,
    lastLoginAt,
    hasAllowPermissions,
    allowPermissions,
    hasDenyPermissions,
    denyPermissions
  };
}

function buildUserUpdateQuery(tenantId, userId, parsed) {
  const sql = `UPDATE users SET
           email = CASE WHEN $3::boolean THEN $4 ELSE email END,
           role = CASE WHEN $5::boolean THEN $6 ELSE role END,
           password_hash = CASE WHEN $7::boolean THEN $8 ELSE password_hash END,
           mfa_secret_enc = CASE WHEN $9::boolean THEN $10::jsonb ELSE mfa_secret_enc END,
           disabled = CASE WHEN $11::boolean THEN $12 ELSE disabled END,
           failed_login_attempts = CASE WHEN $13::boolean THEN $14 ELSE failed_login_attempts END,
           locked_until = CASE WHEN $15::boolean THEN $16::timestamptz ELSE locked_until END,
           last_login_at = CASE WHEN $17::boolean THEN $18::timestamptz ELSE last_login_at END,
           allow_permissions = CASE WHEN $19::boolean THEN $20::jsonb ELSE allow_permissions END,
           deny_permissions = CASE WHEN $21::boolean THEN $22::jsonb ELSE deny_permissions END,
           updated_at = NOW()
         WHERE tenant_id = $1 AND user_id = $2
         RETURNING tenant_id, user_id, email, role, (mfa_secret_enc IS NOT NULL) AS mfa_enabled,
                   disabled, allow_permissions, deny_permissions, failed_login_attempts, locked_until, last_login_at, created_at, updated_at`;
  const params = [
    tenantId,
    userId,
    parsed.hasEmail,
    parsed.email,
    parsed.hasRole,
    parsed.role,
    parsed.hasPasswordHash,
    parsed.passwordHash,
    parsed.hasMfaSecretEnc,
    toJsonParam(parsed.mfaSecretEnc),
    parsed.hasDisabled,
    parsed.disabled,
    parsed.hasFailedAttempts,
    parsed.failedLoginAttempts,
    parsed.hasLockedUntil,
    parsed.lockedUntil,
    parsed.hasLastLoginAt,
    parsed.lastLoginAt,
    parsed.hasAllowPermissions,
    toJsonParam(parsed.allowPermissions),
    parsed.hasDenyPermissions,
    toJsonParam(parsed.denyPermissions)
  ];
  return { sql, params };
}

/**
 * Creates strictly parameterized, tenant-scoped PostgreSQL repositories.
 *
 * @param {object} pool
 * @returns {object}
 */
export function createPostgresRepositories(pool) {
  if (!pool || typeof pool.query !== 'function') {
    throw new DbRepositoryError('createPostgresRepositories requires a valid PostgreSQL pool', 500, 'INVALID_POOL');
  }

  const tenants = {
    async upsertTenant(params = {}) {
      const input = assertPlainObject(params, 'tenant');
      const tenantId = validateTenantId(input.tenantId);
      const hasName = Object.hasOwn(input, 'name') && input.name !== undefined;
      const name = hasName
        ? validateSafeText(input.name, 'name', { maxLen: 256, required: true })
        : tenantId;

      const hasMetadata = Object.hasOwn(input, 'metadata') && input.metadata !== undefined;
      let metadata = {};
      if (hasMetadata) {
        if (!input.metadata || typeof input.metadata !== 'object' || Array.isArray(input.metadata)) {
          throw new DbRepositoryError('metadata must be a plain object', 400, 'INVALID_INPUT');
        }
        metadata = input.metadata;
      }

      const hasMaxConcurrent = Object.hasOwn(input, 'maxConcurrentScans') && input.maxConcurrentScans !== undefined;
      const maxConcurrentScans = hasMaxConcurrent
        ? validateBoundedInt(input.maxConcurrentScans, 'maxConcurrentScans', { min: 1, max: 1000 })
        : 3;

      const hasDailyQuota = Object.hasOwn(input, 'dailyScanQuota') && input.dailyScanQuota !== undefined;
      const dailyScanQuota = hasDailyQuota
        ? validateBoundedInt(input.dailyScanQuota, 'dailyScanQuota', { min: 0, max: 1_000_000 })
        : 50;

      const hasAllowedCidrs = Object.hasOwn(input, 'allowedCidrs') && input.allowedCidrs !== undefined;
      const allowedCidrs = hasAllowedCidrs
        ? validateStringArray(input.allowedCidrs, 'allowedCidrs', { maxItems: 256, maxItemLen: 64 })
        : [];

      const res = await execQuery(
        pool,
        `INSERT INTO tenants (
           tenant_id, name, metadata, max_concurrent_scans, daily_scan_quota, allowed_cidrs
         ) VALUES ($1, $2, $3::jsonb, $4, $5, $6::jsonb)
         ON CONFLICT (tenant_id) DO UPDATE SET
           name = CASE WHEN $7::boolean THEN $2 ELSE tenants.name END,
           metadata = CASE WHEN $8::boolean THEN $3::jsonb ELSE tenants.metadata END,
           max_concurrent_scans = CASE WHEN $9::boolean THEN $4 ELSE tenants.max_concurrent_scans END,
           daily_scan_quota = CASE WHEN $10::boolean THEN $5 ELSE tenants.daily_scan_quota END,
           allowed_cidrs = CASE WHEN $11::boolean THEN $6::jsonb ELSE tenants.allowed_cidrs END,
           updated_at = NOW()
         RETURNING *`,
        [
          tenantId,
          name,
          toJsonParam(metadata),
          maxConcurrentScans,
          dailyScanQuota,
          toJsonParam(allowedCidrs),
          hasName,
          hasMetadata,
          hasMaxConcurrent,
          hasDailyQuota,
          hasAllowedCidrs
        ]
      );
      return mapTenantRow(res.rows[0]);
    },

    async getTenant(tenantId) {
      const cleanTenant = validateTenantId(tenantId);
      const res = await execQuery(
        pool,
        'SELECT * FROM tenants WHERE tenant_id = $1',
        [cleanTenant]
      );
      return mapTenantRow(res.rows[0] || null);
    },

    async listTenants(options = {}) {
      const opts = options ? assertPlainObject(options, 'options') : {};
      const { limit, offset } = validatePagination(opts);
      const res = await execQuery(
        pool,
        'SELECT * FROM tenants ORDER BY created_at ASC, tenant_id ASC LIMIT $1 OFFSET $2',
        [limit, offset]
      );
      return (res.rows || []).map(mapTenantRow);
    },

    async updateTenantQuotas(tenantIdOrParams, maybeQuotas = {}) {
      let tenantId;
      let patch;
      if (tenantIdOrParams && typeof tenantIdOrParams === 'object' && !Array.isArray(tenantIdOrParams)) {
        assertPlainObject(tenantIdOrParams, 'params');
        tenantId = validateTenantId(tenantIdOrParams.tenantId);
        patch = tenantIdOrParams;
      } else {
        tenantId = validateTenantId(tenantIdOrParams);
        patch = assertPlainObject(maybeQuotas || {}, 'quotas');
      }

      const hasMaxConcurrent = Object.hasOwn(patch, 'maxConcurrentScans') && patch.maxConcurrentScans !== undefined;
      const maxConcurrentScans = hasMaxConcurrent
        ? validateBoundedInt(patch.maxConcurrentScans, 'maxConcurrentScans', { min: 1, max: 1000 })
        : 3;

      const hasDailyQuota = Object.hasOwn(patch, 'dailyScanQuota') && patch.dailyScanQuota !== undefined;
      const dailyScanQuota = hasDailyQuota
        ? validateBoundedInt(patch.dailyScanQuota, 'dailyScanQuota', { min: 0, max: 1_000_000 })
        : 50;

      const hasAllowedCidrs = Object.hasOwn(patch, 'allowedCidrs') && patch.allowedCidrs !== undefined;
      const allowedCidrs = hasAllowedCidrs
        ? validateStringArray(patch.allowedCidrs, 'allowedCidrs', { maxItems: 256, maxItemLen: 64 })
        : [];

      const res = await execQuery(
        pool,
        `UPDATE tenants SET
           max_concurrent_scans = CASE WHEN $2::boolean THEN $3 ELSE max_concurrent_scans END,
           daily_scan_quota = CASE WHEN $4::boolean THEN $5 ELSE daily_scan_quota END,
           allowed_cidrs = CASE WHEN $6::boolean THEN $7::jsonb ELSE allowed_cidrs END,
           updated_at = NOW()
         WHERE tenant_id = $1
         RETURNING *`,
        [
          tenantId,
          hasMaxConcurrent,
          maxConcurrentScans,
          hasDailyQuota,
          dailyScanQuota,
          hasAllowedCidrs,
          toJsonParam(allowedCidrs)
        ]
      );
      return mapTenantRow(res.rows[0] || null);
    }
  };

  const workspaces = {
    async createWorkspace(params = {}) {
      const input = assertPlainObject(params, 'workspace');
      const tenantId = validateTenantId(input.tenantId);
      const workspaceId = validateIdentifier(input.workspaceId, 'workspaceId');
      const name = Object.hasOwn(input, 'name') && input.name !== undefined && String(input.name).trim()
        ? validateSafeText(input.name, 'name', { maxLen: 256, required: true })
        : workspaceId;

      const res = await execQuery(
        pool,
        `INSERT INTO workspaces (tenant_id, workspace_id, name)
         VALUES ($1, $2, $3)
         RETURNING *`,
        [tenantId, workspaceId, name]
      );
      return mapWorkspaceRow(res.rows[0]);
    },

    async getWorkspace(tenantId, workspaceId) {
      const { tenantId: cleanTenant, id: cleanWsId } = resolveTenantAndIdArgs(
        tenantId,
        workspaceId,
        'workspaceId'
      );
      const res = await execQuery(
        pool,
        'SELECT * FROM workspaces WHERE tenant_id = $1 AND workspace_id = $2',
        [cleanTenant, cleanWsId]
      );
      return mapWorkspaceRow(res.rows[0] || null);
    },

    async listWorkspaces(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const { limit, offset } = validatePagination(opts);
      const res = await execQuery(
        pool,
        'SELECT * FROM workspaces WHERE tenant_id = $1 ORDER BY created_at ASC, workspace_id ASC LIMIT $2 OFFSET $3',
        [cleanTenant, limit, offset]
      );
      return (res.rows || []).map(mapWorkspaceRow);
    }
  };

  const users = {
    async createUser(params = {}) {
      const input = assertPlainObject(params, 'user');
      const tenantId = validateTenantId(input.tenantId);
      const userId = input.userId !== undefined && input.userId !== null && input.userId !== ''
        ? validateIdentifier(input.userId, 'userId')
        : `usr_${crypto.randomBytes(12).toString('hex')}`;
      const email = validateEmail(input.email);
      const role = validateRole(input.role ?? 'viewer');
      const passwordHash = input.passwordHash !== undefined && input.passwordHash !== null
        ? validateSafeText(input.passwordHash, 'passwordHash', { maxLen: 1024, required: true })
        : null;

      let mfaSecretEnc = null;
      if (input.mfaSecretEnc !== undefined && input.mfaSecretEnc !== null) {
        if (typeof input.mfaSecretEnc !== 'object' || Array.isArray(input.mfaSecretEnc)) {
          throw new DbRepositoryError('mfaSecretEnc must be a JSON object', 400, 'INVALID_INPUT');
        }
        mfaSecretEnc = input.mfaSecretEnc;
      }

      const disabled = Boolean(input.disabled);
      const allowPermissions = validatePermissionArrayParam(input.allowPermissions, 'allowPermissions');
      const denyPermissions = validatePermissionArrayParam(input.denyPermissions, 'denyPermissions');

      const res = await execQuery(
        pool,
        `INSERT INTO users (
           tenant_id, user_id, email, role, password_hash, mfa_secret_enc, disabled, allow_permissions, deny_permissions
         ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8::jsonb, $9::jsonb)
         RETURNING tenant_id, user_id, email, role, (mfa_secret_enc IS NOT NULL) AS mfa_enabled,
                   disabled, allow_permissions, deny_permissions, failed_login_attempts, locked_until, last_login_at, created_at, updated_at`,
        [
          tenantId,
          userId,
          email,
          role,
          passwordHash,
          toJsonParam(mfaSecretEnc),
          disabled,
          toJsonParam(allowPermissions),
          toJsonParam(denyPermissions)
        ]
      );
      return mapUserRow(res.rows[0], { includeSecrets: false });
    },

    async getUser(tenantId, userId) {
      const { tenantId: cleanTenant, id: cleanUserId } = resolveTenantAndIdArgs(
        tenantId,
        userId,
        'userId'
      );
      const res = await execQuery(
        pool,
        'SELECT * FROM users WHERE tenant_id = $1 AND user_id = $2',
        [cleanTenant, cleanUserId]
      );
      return mapUserRow(res.rows[0] || null, { includeSecrets: true });
    },

    async getUserByEmail(tenantId, email) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanEmail = validateEmail(email, { required: true });
      const res = await execQuery(
        pool,
        'SELECT * FROM users WHERE tenant_id = $1 AND LOWER(email) = LOWER($2)',
        [cleanTenant, cleanEmail]
      );
      return mapUserRow(res.rows[0] || null, { includeSecrets: true });
    },

    async listUsers(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const { limit, offset } = validatePagination(opts);
      const res = await execQuery(
        pool,
        `SELECT tenant_id, user_id, email, role, (mfa_secret_enc IS NOT NULL) AS mfa_enabled,
                disabled, allow_permissions, deny_permissions, failed_login_attempts, locked_until, last_login_at, created_at, updated_at
         FROM users
         WHERE tenant_id = $1
         ORDER BY created_at ASC, user_id ASC
         LIMIT $2 OFFSET $3`,
        [cleanTenant, limit, offset]
      );
      return (res.rows || []).map(row => mapUserRow(row, { includeSecrets: false }));
    },

    async updateUser(tenantIdOrParams, maybeUserId, maybePatch = {}) {
      let tenantId;
      let userId;
      let patch;
      if (tenantIdOrParams && typeof tenantIdOrParams === 'object' && !Array.isArray(tenantIdOrParams)) {
        assertPlainObject(tenantIdOrParams, 'params');
        tenantId = validateTenantId(tenantIdOrParams.tenantId);
        userId = validateIdentifier(tenantIdOrParams.userId, 'userId');
        patch = tenantIdOrParams;
      } else {
        tenantId = validateTenantId(tenantIdOrParams);
        userId = validateIdentifier(maybeUserId, 'userId');
        patch = assertPlainObject(maybePatch || {}, 'patch');
      }

      const parsedPatch = parseUserUpdatePatch(patch);
      const { sql, params: queryParams } = buildUserUpdateQuery(tenantId, userId, parsedPatch);
      const res = await execQuery(pool, sql, queryParams);
      return mapUserRow(res.rows[0] || null, { includeSecrets: false });
    },

    async updateUserGuarded(params = {}) {
      const input = assertPlainObject(params, 'updateUserGuarded');
      const tenantId = validateTenantId(input.tenantId);
      const userId = validateIdentifier(input.userId, 'userId');
      const patch = assertPlainObject(input.patch || {}, 'patch');
      const requireRemainingActiveAdmin = Boolean(input.requireRemainingActiveAdmin);
      const parsedPatch = parseUserUpdatePatch(patch);
      const { sql, params: queryParams } = buildUserUpdateQuery(tenantId, userId, parsedPatch);

      const lockKey = hashTenantLockKey(tenantId);
      const hasConnect = typeof pool.connect === 'function';
      let client = null;
      let txActive = false;

      try {
        client = hasConnect ? await pool.connect() : pool;
        await client.query('BEGIN');
        txActive = true;
        await client.query(
          `SELECT pg_advisory_xact_lock(${USER_ADMIN_ADVISORY_LOCK_NS}, $1)`,
          [lockKey]
        );

        const currentRes = await client.query(
          `SELECT role, disabled, deny_permissions
           FROM users
           WHERE tenant_id = $1 AND user_id = $2
           FOR UPDATE`,
          [tenantId, userId]
        );
        const currentRow = currentRes.rows?.[0] || null;
        let wasActiveFullAdmin = false;
        let willBeActiveFullAdmin = false;
        if (currentRow) {
          let rawCurrentDeny = currentRow.deny_permissions;
          if (typeof rawCurrentDeny === 'string') {
            try {
              rawCurrentDeny = JSON.parse(rawCurrentDeny);
            } catch {
              rawCurrentDeny = [];
            }
          }
          const currentDeny = Array.isArray(rawCurrentDeny) ? rawCurrentDeny : [];
          wasActiveFullAdmin =
            currentRow.role === 'admin' &&
            !currentRow.disabled &&
            currentDeny.length === 0;
          const nextRole = parsedPatch.hasRole ? parsedPatch.role : currentRow.role;
          const nextDisabled = parsedPatch.hasDisabled ? parsedPatch.disabled : Boolean(currentRow.disabled);
          const nextDeny = parsedPatch.hasDenyPermissions ? parsedPatch.denyPermissions : currentDeny;
          willBeActiveFullAdmin =
            nextRole === 'admin' &&
            !nextDisabled &&
            nextDeny.length === 0;
        }

        if ((wasActiveFullAdmin && !willBeActiveFullAdmin) || requireRemainingActiveAdmin) {
          const countRes = await client.query(
            `SELECT COUNT(*)::int AS cnt
             FROM users
             WHERE tenant_id = $1
               AND user_id <> $2
               AND role = 'admin'
               AND disabled = FALSE
               AND jsonb_array_length(COALESCE(deny_permissions, '[]'::jsonb)) = 0`,
            [tenantId, userId]
          );
          const otherActiveAdmins = Number(countRes.rows?.[0]?.cnt ?? 0);
          if (otherActiveAdmins < 1) {
            await client.query('ROLLBACK');
            txActive = false;
            throw new DbRepositoryError(
              'Cannot remove users:manage or disable the last active admin in this tenant',
              400,
              'CANNOT_LOCK_OUT_LAST_ADMIN'
            );
          }
        }

        const res = await client.query(sql, queryParams);
        await client.query('COMMIT');
        txActive = false;
        return mapUserRow(res.rows[0] || null, { includeSecrets: false });
      } catch (err) {
        if (txActive && client) {
          try {
            await client.query('ROLLBACK');
          } catch {
            // Ignore rollback errors
          }
        }
        throw translatePgError(err);
      } finally {
        if (hasConnect && client && typeof client.release === 'function') {
          client.release();
        }
      }
    },

    async recordLoginFailure(tenantId, userId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanUserId = validateIdentifier(userId, 'userId');
      const opts = options ? assertPlainObject(options, 'options') : {};
      const maxAttempts = validateBoundedInt(opts.maxAttempts, 'maxAttempts', {
        min: 1,
        max: 1000,
        fallback: 5
      });
      const lockDurationMs = validateBoundedInt(opts.lockDurationMs, 'lockDurationMs', {
        min: 0,
        max: 30 * 24 * 60 * 60 * 1000,
        fallback: 15 * 60 * 1000
      });
      const nowIso = validateTimestamp(opts.now ?? new Date(), 'now', { required: true });
      const lockUntilIso = new Date(Date.parse(nowIso) + lockDurationMs).toISOString();

      const res = await execQuery(
        pool,
        `UPDATE users
         SET
           failed_login_attempts = CASE
             WHEN locked_until IS NOT NULL AND locked_until <= $3::timestamptz THEN 1
             ELSE failed_login_attempts + 1
           END,
           locked_until = CASE
             WHEN (
               CASE
                 WHEN locked_until IS NOT NULL AND locked_until <= $3::timestamptz THEN 1
                 ELSE failed_login_attempts + 1
               END
             ) >= $4::int THEN $5::timestamptz
             WHEN locked_until IS NOT NULL AND locked_until <= $3::timestamptz THEN NULL
             ELSE locked_until
           END,
           updated_at = $3::timestamptz
         WHERE tenant_id = $1 AND user_id = $2
         RETURNING tenant_id, user_id, email, role, (mfa_secret_enc IS NOT NULL) AS mfa_enabled,
                   disabled, allow_permissions, deny_permissions, failed_login_attempts, locked_until, last_login_at, created_at, updated_at`,
        [cleanTenant, cleanUserId, nowIso, maxAttempts, lockUntilIso]
      );
      return mapUserRow(res.rows[0] || null, { includeSecrets: false });
    },

    async resetLoginFailures(tenantId, userId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanUserId = validateIdentifier(userId, 'userId');
      const opts = options ? assertPlainObject(options, 'options') : {};
      const lastLoginAt = validateTimestamp(opts.lastLoginAt ?? new Date(), 'lastLoginAt', { required: true });

      const res = await execQuery(
        pool,
        `UPDATE users
         SET
           failed_login_attempts = 0,
           locked_until = NULL,
           last_login_at = $3::timestamptz,
           updated_at = NOW()
         WHERE tenant_id = $1 AND user_id = $2
         RETURNING tenant_id, user_id, email, role, (mfa_secret_enc IS NOT NULL) AS mfa_enabled,
                   disabled, allow_permissions, deny_permissions, failed_login_attempts, locked_until, last_login_at, created_at, updated_at`,
        [cleanTenant, cleanUserId, lastLoginAt]
      );
      return mapUserRow(res.rows[0] || null, { includeSecrets: false });
    },

    async findTenantsForIdentity(identityOrParams) {
      let email = null;
      let userId = null;

      if (typeof identityOrParams === 'string') {
        const trimmed = identityOrParams.trim();
        if (!trimmed) {
          throw new DbRepositoryError('Identity must be a non-empty string', 400, 'INVALID_INPUT');
        }
        if (trimmed.includes('@')) {
          email = validateEmail(trimmed, { required: true });
        } else {
          userId = validateIdentifier(trimmed, 'userId');
        }
      } else {
        const input = assertPlainObject(identityOrParams || {}, 'identity');
        email = input.email !== undefined && input.email !== null && input.email !== ''
          ? validateEmail(input.email, { required: true })
          : null;
        userId = input.userId !== undefined && input.userId !== null && input.userId !== ''
          ? validateIdentifier(input.userId, 'userId')
          : null;
      }

      if (!email && !userId) {
        throw new DbRepositoryError('email or userId is required', 400, 'INVALID_INPUT');
      }

      const res = await execQuery(
        pool,
        `SELECT u.tenant_id, t.name AS tenant_name, u.user_id, u.email, u.role
         FROM users u
         INNER JOIN tenants t ON t.tenant_id = u.tenant_id
         WHERE u.disabled = FALSE
           AND (
             ($1::text IS NOT NULL AND LOWER(u.email) = LOWER($1))
             OR ($2::text IS NOT NULL AND u.user_id = $2)
           )
         ORDER BY t.created_at ASC, u.tenant_id ASC`,
        [email, userId]
      );

      return (res.rows || []).map(row => ({
        tenantId: row.tenant_id,
        tenantName: row.tenant_name,
        userId: row.user_id,
        email: row.email ?? null,
        role: row.role
      }));
    }
  };

  const sessions = {
    async createSession(params = {}) {
      const input = assertPlainObject(params, 'session');
      const sessionId = input.sessionId !== undefined && input.sessionId !== null && input.sessionId !== ''
        ? validateIdentifier(input.sessionId, 'sessionId')
        : `ses_${crypto.randomBytes(16).toString('hex')}`;
      const tenantId = validateTenantId(input.tenantId);
      const userId = validateIdentifier(input.userId, 'userId');
      const role = validateRole(input.role);
      const refreshTokenHash = validateSafeText(input.refreshTokenHash, 'refreshTokenHash', {
        maxLen: 256,
        required: true
      });
      const familyId = input.familyId !== undefined && input.familyId !== null && input.familyId !== ''
        ? validateIdentifier(input.familyId, 'familyId')
        : `fam_${crypto.randomBytes(12).toString('hex')}`;
      const ipAddress = validateSafeText(input.ipAddress, 'ipAddress', { maxLen: 128 });
      const userAgent = validateSafeText(input.userAgent, 'userAgent', { maxLen: 512 });
      const expiresAt = validateTimestamp(input.expiresAt, 'expiresAt', { required: true });

      const res = await execQuery(
        pool,
        `INSERT INTO sessions (
           session_id, tenant_id, user_id, role, refresh_token_hash, family_id, ip_address, user_agent, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz)
         RETURNING *`,
        [sessionId, tenantId, userId, role, refreshTokenHash, familyId, ipAddress, userAgent, expiresAt]
      );
      return mapSessionRow(res.rows[0]);
    },

    async getSessionByRefreshHash(refreshTokenHash) {
      const cleanHash = validateSafeText(refreshTokenHash, 'refreshTokenHash', {
        maxLen: 256,
        required: true
      });
      const res = await execQuery(
        pool,
        'SELECT * FROM sessions WHERE refresh_token_hash = $1',
        [cleanHash]
      );
      return mapSessionRow(res.rows[0] || null);
    },

    async consumeSession(tenantId, sessionId) {
      const { tenantId: cleanTenant, id: cleanSessionId } = resolveTenantAndIdArgs(
        tenantId,
        sessionId,
        'sessionId'
      );
      const res = await execQuery(
        pool,
        `UPDATE sessions
         SET revoked_at = NOW()
         WHERE tenant_id = $1 AND session_id = $2 AND revoked_at IS NULL
         RETURNING *`,
        [cleanTenant, cleanSessionId]
      );
      return mapSessionRow(res.rows[0] || null);
    },

    async revokeSession(tenantId, sessionId) {
      const { tenantId: cleanTenant, id: cleanSessionId } = resolveTenantAndIdArgs(
        tenantId,
        sessionId,
        'sessionId'
      );
      const res = await execQuery(
        pool,
        `UPDATE sessions
         SET revoked_at = COALESCE(revoked_at, NOW())
         WHERE tenant_id = $1 AND session_id = $2
         RETURNING *`,
        [cleanTenant, cleanSessionId]
      );
      return mapSessionRow(res.rows[0] || null);
    },

    async revokeSessionFamily(tenantId, familyId) {
      const { tenantId: cleanTenant, id: cleanFamilyId } = resolveTenantAndIdArgs(
        tenantId,
        familyId,
        'familyId'
      );
      const res = await execQuery(
        pool,
        `UPDATE sessions
         SET revoked_at = NOW()
         WHERE tenant_id = $1 AND family_id = $2 AND revoked_at IS NULL`,
        [cleanTenant, cleanFamilyId]
      );
      return res.rowCount ?? 0;
    },

    async revokeUserSessions(tenantId, userId) {
      const { tenantId: cleanTenant, id: cleanUserId } = resolveTenantAndIdArgs(
        tenantId,
        userId,
        'userId'
      );
      const res = await execQuery(
        pool,
        `UPDATE sessions
         SET revoked_at = NOW()
         WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
        [cleanTenant, cleanUserId]
      );
      return res.rowCount ?? 0;
    },

    async revokeTokenJti(jtiOrParams, maybeOptions = {}) {
      let params;
      if (typeof jtiOrParams === 'string') {
        params = { ...(maybeOptions ? assertPlainObject(maybeOptions, 'options') : {}), jti: jtiOrParams };
      } else {
        params = assertPlainObject(jtiOrParams, 'revocation');
      }

      const jti = validateIdentifier(params.jti, 'jti');
      const tenantId = validateOptionalIdentifier(params.tenantId, 'tenantId', TENANT_ID_RE);
      const userId = validateOptionalIdentifier(params.userId, 'userId');
      const reason = validateSafeText(params.reason, 'reason', { maxLen: 256 });
      const expiresAt = validateTimestamp(params.expiresAt, 'expiresAt', { required: true });

      const res = await execQuery(
        pool,
        `INSERT INTO revoked_tokens (jti, tenant_id, user_id, reason, expires_at)
         VALUES ($1, $2, $3, $4, $5::timestamptz)
         ON CONFLICT (jti) DO UPDATE SET
           reason = COALESCE(EXCLUDED.reason, revoked_tokens.reason)
         RETURNING *`,
        [jti, tenantId, userId, reason, expiresAt]
      );
      return mapRevokedTokenRow(res.rows[0]);
    },

    async isTokenJtiRevoked(jti) {
      const cleanJti = validateIdentifier(jti, 'jti');
      const res = await execQuery(
        pool,
        'SELECT 1 FROM revoked_tokens WHERE jti = $1 LIMIT 1',
        [cleanJti]
      );
      return (res.rows?.length ?? 0) > 0;
    },

    async pruneExpiredRevocations(options = {}) {
      const opts = options ? assertPlainObject(options, 'options') : {};
      const before = validateTimestamp(opts.before ?? new Date(), 'before', { required: true });
      const res = await execQuery(
        pool,
        'DELETE FROM revoked_tokens WHERE expires_at <= $1::timestamptz',
        [before]
      );
      return res.rowCount ?? 0;
    }
  };

  const apiKeys = {
    async createApiKey(params = {}) {
      const input = assertPlainObject(params, 'apiKey');
      const tenantId = validateTenantId(input.tenantId);
      const keyId = input.keyId !== undefined && input.keyId !== null && input.keyId !== ''
        ? validateIdentifier(input.keyId, 'keyId')
        : `key_${crypto.randomBytes(12).toString('hex')}`;
      const userId = validateOptionalIdentifier(input.userId, 'userId');
      const role = validateRole(input.role ?? 'viewer');
      const name = validateSafeText(input.name ?? 'api-key', 'name', { maxLen: 128, required: true });
      const prefix = validateSafeText(input.prefix, 'prefix', { maxLen: 32, required: true });
      const keyHash = validateSafeText(input.keyHash, 'keyHash', { maxLen: 256, required: true });
      const expiresAt = validateTimestamp(input.expiresAt, 'expiresAt');
      const permissions = validatePermissionArrayParam(input.permissions, 'permissions', { allowNull: true });

      const res = await execQuery(
        pool,
        `INSERT INTO api_keys (
           key_id, tenant_id, user_id, role, name, prefix, key_hash, expires_at, permissions
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $9::jsonb)
         RETURNING key_id, tenant_id, user_id, role, name, prefix, permissions, created_at, expires_at, revoked_at, last_used_at`,
        [keyId, tenantId, userId, role, name, prefix, keyHash, expiresAt, toJsonParam(permissions)]
      );
      return mapApiKeyRow(res.rows[0], { includeHash: false });
    },

    async getApiKeyByHash(keyHash) {
      const cleanHash = validateSafeText(keyHash, 'keyHash', { maxLen: 256, required: true });
      const res = await execQuery(
        pool,
        'SELECT * FROM api_keys WHERE key_hash = $1',
        [cleanHash]
      );
      return mapApiKeyRow(res.rows[0] || null, { includeHash: true });
    },

    async getApiKeyById(tenantId, keyId) {
      const { tenantId: cleanTenant, id: cleanKeyId } = resolveTenantAndIdArgs(
        tenantId,
        keyId,
        'keyId'
      );
      const res = await execQuery(
        pool,
        `SELECT key_id, tenant_id, user_id, role, name, prefix, permissions, created_at, expires_at, revoked_at, last_used_at
         FROM api_keys
         WHERE tenant_id = $1 AND key_id = $2`,
        [cleanTenant, cleanKeyId]
      );
      return mapApiKeyRow(res.rows[0] || null, { includeHash: false });
    },

    async listApiKeys(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const { limit, offset } = validatePagination(opts);
      const res = await execQuery(
        pool,
        `SELECT key_id, tenant_id, user_id, role, name, prefix, permissions, created_at, expires_at, revoked_at, last_used_at
         FROM api_keys
         WHERE tenant_id = $1
         ORDER BY created_at DESC, key_id ASC
         LIMIT $2 OFFSET $3`,
        [cleanTenant, limit, offset]
      );
      return (res.rows || []).map(row => mapApiKeyRow(row, { includeHash: false }));
    },

    async revokeApiKey(tenantId, keyId) {
      const { tenantId: cleanTenant, id: cleanKeyId } = resolveTenantAndIdArgs(
        tenantId,
        keyId,
        'keyId'
      );
      const res = await execQuery(
        pool,
        `UPDATE api_keys
         SET revoked_at = COALESCE(revoked_at, NOW())
         WHERE tenant_id = $1 AND key_id = $2
         RETURNING key_id, tenant_id, user_id, role, name, prefix, permissions, created_at, expires_at, revoked_at, last_used_at`,
        [cleanTenant, cleanKeyId]
      );
      return mapApiKeyRow(res.rows[0] || null, { includeHash: false });
    },

    async touchApiKeyLastUsed(tenantId, keyId, options = {}) {
      const { tenantId: cleanTenant, id: cleanKeyId, extra } = resolveTenantAndIdArgs(
        tenantId,
        keyId,
        'keyId'
      );
      const opts = extra || (options ? assertPlainObject(options, 'options') : {});
      const at = validateTimestamp(opts.at ?? new Date(), 'at', { required: true });
      const res = await execQuery(
        pool,
        `UPDATE api_keys
         SET last_used_at = $3::timestamptz
         WHERE tenant_id = $1 AND key_id = $2
         RETURNING key_id, tenant_id, last_used_at`,
        [cleanTenant, cleanKeyId, at]
      );
      if (!res.rows[0]) return null;
      return {
        keyId: res.rows[0].key_id,
        tenantId: res.rows[0].tenant_id,
        lastUsedAt: toIso(res.rows[0].last_used_at)
      };
    }
  };

  const verifiedTargets = {
    async upsertChallenge(params = {}) {
      const input = assertPlainObject(params, 'challenge');
      const id = input.id !== undefined && input.id !== null && input.id !== ''
        ? validateIdentifier(input.id, 'id')
        : `vt_${crypto.randomBytes(12).toString('hex')}`;
      const tenantId = validateTenantId(input.tenantId);
      const domain = validateDomain(input.domain);
      const method = validateIdentifier(input.method, 'method', METHOD_RE);
      const challengeToken = validateSafeText(input.challengeToken, 'challengeToken', {
        maxLen: 256,
        required: true
      });
      const expiresAt = validateTimestamp(input.expiresAt, 'expiresAt');
      const createdBy = validateOptionalIdentifier(input.createdBy, 'createdBy');

      const res = await execQuery(
        pool,
        `INSERT INTO verified_targets (
           id, tenant_id, domain, method, challenge_token, status, verified_at, expires_at, created_by
         ) VALUES ($1, $2, $3, $4, $5, 'pending', NULL, $6::timestamptz, $7)
         ON CONFLICT (tenant_id, domain) DO UPDATE SET
           method = EXCLUDED.method,
           challenge_token = EXCLUDED.challenge_token,
           status = 'pending',
           verified_at = NULL,
           expires_at = EXCLUDED.expires_at,
           created_by = COALESCE(EXCLUDED.created_by, verified_targets.created_by),
           updated_at = NOW()
         RETURNING *`,
        [id, tenantId, domain, method, challengeToken, expiresAt, createdBy]
      );
      return mapVerifiedTargetRow(res.rows[0]);
    },

    async markVerified(tenantIdOrParams, maybeDomain, maybeOptions = {}) {
      let tenantId;
      let domain;
      let opts;
      if (tenantIdOrParams && typeof tenantIdOrParams === 'object' && !Array.isArray(tenantIdOrParams)) {
        assertPlainObject(tenantIdOrParams, 'params');
        tenantId = validateTenantId(tenantIdOrParams.tenantId);
        domain = validateDomain(tenantIdOrParams.domain);
        opts = tenantIdOrParams;
      } else {
        tenantId = validateTenantId(tenantIdOrParams);
        domain = validateDomain(maybeDomain);
        opts = maybeOptions ? assertPlainObject(maybeOptions, 'options') : {};
      }

      const verifiedAt = validateTimestamp(opts.verifiedAt ?? new Date(), 'verifiedAt', { required: true });
      const hasExpiresAt = Object.hasOwn(opts, 'expiresAt') && opts.expiresAt !== undefined;
      const expiresAt = hasExpiresAt ? validateTimestamp(opts.expiresAt, 'expiresAt') : null;

      const res = await execQuery(
        pool,
        `UPDATE verified_targets
         SET
           status = 'verified',
           verified_at = $3::timestamptz,
           expires_at = CASE WHEN $4::boolean THEN $5::timestamptz ELSE expires_at END,
           updated_at = NOW()
         WHERE tenant_id = $1 AND domain = $2
         RETURNING *`,
        [tenantId, domain, verifiedAt, hasExpiresAt, expiresAt]
      );
      return mapVerifiedTargetRow(res.rows[0] || null);
    },

    async getVerifiedTarget(tenantId, domain) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanDomain = validateDomain(domain);
      const res = await execQuery(
        pool,
        'SELECT * FROM verified_targets WHERE tenant_id = $1 AND domain = $2',
        [cleanTenant, cleanDomain]
      );
      return mapVerifiedTargetRow(res.rows[0] || null);
    },

    async listVerifiedTargets(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const status = opts.status ? validateIdentifier(opts.status, 'status', STATUS_RE) : null;
      const { limit, offset } = validatePagination(opts);
      const res = await execQuery(
        pool,
        `SELECT * FROM verified_targets
         WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)
         ORDER BY updated_at DESC, domain ASC
         LIMIT $3 OFFSET $4`,
        [cleanTenant, status, limit, offset]
      );
      return (res.rows || []).map(mapVerifiedTargetRow);
    },

    async deleteVerifiedTarget(tenantId, domain) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanDomain = validateDomain(domain);
      const res = await execQuery(
        pool,
        'DELETE FROM verified_targets WHERE tenant_id = $1 AND domain = $2',
        [cleanTenant, cleanDomain]
      );
      return (res.rowCount ?? 0) > 0;
    },

    async isDomainVerified(tenantId, domain, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanDomain = validateDomain(domain);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const nowIso = validateTimestamp(opts.now ?? new Date(), 'now', { required: true });
      const res = await execQuery(
        pool,
        `SELECT 1 FROM verified_targets
         WHERE tenant_id = $1
           AND domain = $2
           AND status = 'verified'
           AND (expires_at IS NULL OR expires_at > $3::timestamptz)
         LIMIT 1`,
        [cleanTenant, cleanDomain, nowIso]
      );
      return (res.rows?.length ?? 0) > 0;
    }
  };

  const scans = {
    async saveScan(params = {}) {
      const input = assertPlainObject(params, 'scan');
      const scanId = input.scanId !== undefined && input.scanId !== null && input.scanId !== ''
        ? validateIdentifier(input.scanId, 'scanId')
        : `scan_${crypto.randomBytes(12).toString('hex')}`;
      const tenantId = validateTenantId(input.tenantId ?? 'default');
      const createdBy = validateOptionalIdentifier(input.createdBy, 'createdBy');
      const status = validateIdentifier(input.status ?? 'completed', 'status', STATUS_RE);

      const targets = Array.isArray(input.targets) ? input.targets : [];
      const risk = input.risk !== undefined && input.risk !== null ? input.risk : null;
      const stacks = input.stacks !== undefined && input.stacks !== null ? input.stacks : null;
      const results = Array.isArray(input.results) ? input.results : [];

      const computed = countFindingsMetrics(results);
      const findingsCount = input.findingsCount !== undefined
        ? validateBoundedInt(input.findingsCount, 'findingsCount', { min: 0 })
        : computed.findingsCount;
      const vulnerableCount = input.vulnerableCount !== undefined
        ? validateBoundedInt(input.vulnerableCount, 'vulnerableCount', { min: 0 })
        : computed.vulnerableCount;
      const suspiciousCount = input.suspiciousCount !== undefined
        ? validateBoundedInt(input.suspiciousCount, 'suspiciousCount', { min: 0 })
        : computed.suspiciousCount;

      const createdAt = validateTimestamp(input.createdAt ?? new Date(), 'createdAt', { required: true });
      const defaultCompletedAt = status === 'completed' || status === 'failed' || status === 'cancelled'
        ? createdAt
        : null;
      const completedAt = input.completedAt !== undefined
        ? validateTimestamp(input.completedAt, 'completedAt')
        : defaultCompletedAt;

      const res = await execQuery(
        pool,
        `INSERT INTO scans (
           scan_id, tenant_id, created_by, status, targets, risk, stacks, results,
           findings_count, vulnerable_count, suspicious_count, created_at, completed_at
         ) VALUES (
           $1, $2, $3, $4, $5::jsonb, $6::jsonb, $7::jsonb, $8::jsonb,
           $9, $10, $11, $12::timestamptz, $13::timestamptz
         )
         ON CONFLICT (scan_id) DO UPDATE SET
           status = EXCLUDED.status,
           targets = EXCLUDED.targets,
           risk = EXCLUDED.risk,
           stacks = EXCLUDED.stacks,
           results = EXCLUDED.results,
           findings_count = EXCLUDED.findings_count,
           vulnerable_count = EXCLUDED.vulnerable_count,
           suspicious_count = EXCLUDED.suspicious_count,
           completed_at = EXCLUDED.completed_at
         WHERE scans.tenant_id = EXCLUDED.tenant_id
         RETURNING *`,
        [
          scanId,
          tenantId,
          createdBy,
          status,
          toJsonParam(targets),
          toJsonParam(risk),
          toJsonParam(stacks),
          toJsonParam(results),
          findingsCount,
          vulnerableCount,
          suspiciousCount,
          createdAt,
          completedAt
        ]
      );

      if (!res.rows || res.rows.length === 0) {
        throw new DbRepositoryError('Cross-tenant scan conflict', 403, 'CROSS_TENANT_CONFLICT');
      }
      return mapScanRow(res.rows[0], { includeResults: true });
    },

    async listScans(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const status = opts.status ? validateIdentifier(opts.status, 'status', STATUS_RE) : null;
      const includeResults = Boolean(opts.includeResults);
      const { limit, offset } = validatePagination({ ...opts, limit: opts.limit ?? 50 });

      const res = await execQuery(
        pool,
        `SELECT scan_id, tenant_id, created_by, status, targets, risk, stacks,
                CASE WHEN $5::boolean THEN results ELSE NULL END AS results,
                findings_count, vulnerable_count, suspicious_count, created_at, completed_at
         FROM scans
         WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)
         ORDER BY created_at DESC, scan_id DESC
         LIMIT $3 OFFSET $4`,
        [cleanTenant, status, limit, offset, includeResults]
      );
      return (res.rows || []).map(row => mapScanRow(row, { includeResults }));
    },

    async getScanById(tenantId, scanId) {
      const { tenantId: cleanTenant, id: cleanScanId } = resolveTenantAndIdArgs(
        tenantId,
        scanId,
        'scanId'
      );
      const res = await execQuery(
        pool,
        'SELECT * FROM scans WHERE tenant_id = $1 AND scan_id = $2',
        [cleanTenant, cleanScanId]
      );
      return mapScanRow(res.rows[0] || null, { includeResults: true });
    },

    async countTenantScansSince(tenantId, sinceDate) {
      const cleanTenant = validateTenantId(tenantId);
      const sinceIso = validateTimestamp(sinceDate, 'sinceDate', { required: true });
      const res = await execQuery(
        pool,
        'SELECT COUNT(*)::int AS cnt FROM scans WHERE tenant_id = $1 AND created_at >= $2::timestamptz',
        [cleanTenant, sinceIso]
      );
      return Number(res.rows[0]?.cnt ?? 0);
    },

    async countActiveTenantScans(tenantId) {
      const cleanTenant = validateTenantId(tenantId);
      const res = await execQuery(
        pool,
        `SELECT COUNT(*)::int AS cnt
         FROM scans
         WHERE tenant_id = $1 AND status IN ('queued', 'pending', 'running')`,
        [cleanTenant]
      );
      return Number(res.rows[0]?.cnt ?? 0);
    },

    async updateScanStatus(tenantId, scanId, statusOrPatch, maybeExtra = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanScanId = validateIdentifier(scanId, 'scanId');

      let patch;
      if (typeof statusOrPatch === 'string') {
        const extra = maybeExtra ? assertPlainObject(maybeExtra, 'extra') : {};
        patch = { ...extra, status: statusOrPatch };
      } else {
        patch = assertPlainObject(statusOrPatch || {}, 'patch');
      }

      const status = validateIdentifier(patch.status, 'status', STATUS_RE);
      const hasRisk = Object.hasOwn(patch, 'risk') && patch.risk !== undefined;
      const risk = hasRisk ? patch.risk : null;

      const hasStacks = Object.hasOwn(patch, 'stacks') && patch.stacks !== undefined;
      const stacks = hasStacks ? patch.stacks : null;

      const hasResults = Object.hasOwn(patch, 'results') && patch.results !== undefined;
      const results = hasResults ? (Array.isArray(patch.results) ? patch.results : []) : [];
      const computed = hasResults ? countFindingsMetrics(results) : null;

      const hasFindingsCount = (Object.hasOwn(patch, 'findingsCount') && patch.findingsCount !== undefined) || hasResults;
      const findingsCount = Object.hasOwn(patch, 'findingsCount') && patch.findingsCount !== undefined
        ? validateBoundedInt(patch.findingsCount, 'findingsCount', { min: 0 })
        : (computed?.findingsCount ?? 0);

      const hasVulnerableCount = (Object.hasOwn(patch, 'vulnerableCount') && patch.vulnerableCount !== undefined) || hasResults;
      const vulnerableCount = Object.hasOwn(patch, 'vulnerableCount') && patch.vulnerableCount !== undefined
        ? validateBoundedInt(patch.vulnerableCount, 'vulnerableCount', { min: 0 })
        : (computed?.vulnerableCount ?? 0);

      const hasSuspiciousCount = (Object.hasOwn(patch, 'suspiciousCount') && patch.suspiciousCount !== undefined) || hasResults;
      const suspiciousCount = Object.hasOwn(patch, 'suspiciousCount') && patch.suspiciousCount !== undefined
        ? validateBoundedInt(patch.suspiciousCount, 'suspiciousCount', { min: 0 })
        : (computed?.suspiciousCount ?? 0);

      const hasCompletedAt = Object.hasOwn(patch, 'completedAt') && patch.completedAt !== undefined;
      const completedAt = hasCompletedAt
        ? validateTimestamp(patch.completedAt, 'completedAt')
        : (status === 'completed' || status === 'failed' || status === 'cancelled'
          ? new Date().toISOString()
          : null);
      const shouldSetCompletedAt = hasCompletedAt || (completedAt !== null);

      const res = await execQuery(
        pool,
        `UPDATE scans SET
           status = $3,
           risk = CASE WHEN $4::boolean THEN $5::jsonb ELSE risk END,
           stacks = CASE WHEN $6::boolean THEN $7::jsonb ELSE stacks END,
           results = CASE WHEN $8::boolean THEN $9::jsonb ELSE results END,
           findings_count = CASE WHEN $10::boolean THEN $11 ELSE findings_count END,
           vulnerable_count = CASE WHEN $12::boolean THEN $13 ELSE vulnerable_count END,
           suspicious_count = CASE WHEN $14::boolean THEN $15 ELSE suspicious_count END,
           completed_at = CASE WHEN $16::boolean THEN $17::timestamptz ELSE completed_at END
         WHERE tenant_id = $1 AND scan_id = $2
         RETURNING *`,
        [
          cleanTenant,
          cleanScanId,
          status,
          hasRisk,
          toJsonParam(risk),
          hasStacks,
          toJsonParam(stacks),
          hasResults,
          toJsonParam(results),
          hasFindingsCount,
          findingsCount,
          hasVulnerableCount,
          vulnerableCount,
          hasSuspiciousCount,
          suspiciousCount,
          shouldSetCompletedAt,
          completedAt
        ]
      );
      return mapScanRow(res.rows[0] || null, { includeResults: true });
    },

    async reserveTenantScanSlot(params = {}) {
      const input = assertPlainObject(params, 'scanReservation');
      const cleanTenant = validateTenantId(input.tenantId ?? 'default');
      const cleanScanId = input.scanId !== undefined && input.scanId !== null && input.scanId !== ''
        ? validateIdentifier(input.scanId, 'scanId')
        : `scan_${crypto.randomBytes(12).toString('hex')}`;
      const createdBy = validateOptionalIdentifier(input.createdBy, 'createdBy');
      const targets = Array.isArray(input.targets) ? input.targets : [];

      let maxConcurrentScans = null;
      if (input.maxConcurrentScans !== undefined && input.maxConcurrentScans !== null) {
        const num = Number(input.maxConcurrentScans);
        if (Number.isNaN(num) || num < 0) {
          throw new DbRepositoryError('maxConcurrentScans must be a non-negative number', 400, 'INVALID_INPUT');
        }
        maxConcurrentScans = Number.isFinite(num) ? Math.floor(num) : null;
      }

      let dailyScanQuota = null;
      if (input.dailyScanQuota !== undefined && input.dailyScanQuota !== null) {
        const num = Number(input.dailyScanQuota);
        if (Number.isNaN(num) || num < 0) {
          throw new DbRepositoryError('dailyScanQuota must be a non-negative number', 400, 'INVALID_INPUT');
        }
        dailyScanQuota = Number.isFinite(num) ? Math.floor(num) : null;
      }

      const defaultSince = new Date();
      defaultSince.setUTCHours(0, 0, 0, 0);
      const sinceIso = input.sinceIso !== undefined && input.sinceIso !== null && input.sinceIso !== ''
        ? validateTimestamp(input.sinceIso, 'sinceIso', { required: true })
        : defaultSince.toISOString();

      const lockKey = hashTenantLockKey(cleanTenant);
      const hasConnect = typeof pool.connect === 'function';
      let client = null;
      let txActive = false;

      try {
        client = hasConnect ? await pool.connect() : pool;
        await client.query('BEGIN');
        txActive = true;
        await client.query(
          `SELECT pg_advisory_xact_lock(${SCAN_RESERVATION_ADVISORY_LOCK_NS}, $1)`,
          [lockKey]
        );

        const activeRes = await client.query(
          `SELECT COUNT(*)::int AS cnt
           FROM scans
           WHERE tenant_id = $1 AND status IN ('queued', 'running')`,
          [cleanTenant]
        );
        const activeCount = Number(activeRes.rows?.[0]?.cnt ?? 0);

        const dailyRes = await client.query(
          `SELECT COUNT(*)::int AS cnt
           FROM scans
           WHERE tenant_id = $1 AND created_at >= $2`,
          [cleanTenant, sinceIso]
        );
        const dailyCount = Number(dailyRes.rows?.[0]?.cnt ?? 0);

        if (Number.isFinite(maxConcurrentScans) && activeCount >= maxConcurrentScans) {
          await client.query('ROLLBACK');
          txActive = false;
          return {
            allowed: false,
            code: 'CONCURRENT_SCAN_LIMIT',
            activeCount,
            dailyCount
          };
        }

        if (Number.isFinite(dailyScanQuota) && dailyCount >= dailyScanQuota) {
          await client.query('ROLLBACK');
          txActive = false;
          return {
            allowed: false,
            code: 'DAILY_SCAN_QUOTA_EXCEEDED',
            activeCount,
            dailyCount
          };
        }

        const insertRes = await client.query(
          `INSERT INTO scans (scan_id, tenant_id, created_by, status, targets, created_at)
           VALUES ($1, $2, $3, 'queued', $4::jsonb, NOW())
           RETURNING scan_id`,
          [cleanScanId, cleanTenant, createdBy, toJsonParam(targets)]
        );
        await client.query('COMMIT');
        txActive = false;

        return {
          allowed: true,
          scanId: insertRes.rows?.[0]?.scan_id || cleanScanId,
          activeCount: activeCount + 1,
          dailyCount: dailyCount + 1
        };
      } catch (err) {
        if (txActive && client) {
          try {
            await client.query('ROLLBACK');
          } catch {
            // Ignore rollback errors
          }
        }
        throw translatePgError(err);
      } finally {
        if (hasConnect && client && typeof client.release === 'function') {
          client.release();
        }
      }
    },

    async releaseScanReservation(tenantId, scanId) {
      const { tenantId: cleanTenant, id: cleanScanId } = resolveTenantAndIdArgs(
        tenantId,
        scanId,
        'scanId'
      );
      const res = await execQuery(
        pool,
        `DELETE FROM scans
         WHERE tenant_id = $1 AND scan_id = $2 AND status = 'queued'
         RETURNING scan_id`,
        [cleanTenant, cleanScanId]
      );
      return Boolean(res.rows?.[0]);
    }
  };

  const targetSystems = {
    async upsertTargetSystem(params = {}) {
      const input = assertPlainObject(params, 'targetSystem');
      const tenantId = validateTenantId(input.tenantId ?? 'default');
      const systemId = validateIdentifier(input.systemId ?? input.id, 'systemId');
      const name = validateSafeText(input.name, 'name', { maxLen: 256, required: true });
      const environment = validateIdentifier(input.environment ?? 'production', 'environment', METHOD_RE);
      const targetUrl = validateTargetUrl(input.targetUrl);

      if (!input.config || typeof input.config !== 'object' || Array.isArray(input.config)) {
        throw new DbRepositoryError('config must be a plain object', 400, 'INVALID_INPUT');
      }

      const res = await execQuery(
        pool,
        `INSERT INTO target_systems (tenant_id, system_id, name, environment, target_url, config)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb)
         ON CONFLICT (tenant_id, system_id) DO UPDATE SET
           name = EXCLUDED.name,
           environment = EXCLUDED.environment,
           target_url = EXCLUDED.target_url,
           config = EXCLUDED.config,
           updated_at = NOW()
         RETURNING *`,
        [tenantId, systemId, name, environment, targetUrl, toJsonParam(input.config)]
      );
      return mapTargetSystemRow(res.rows[0]);
    },

    async getTargetSystem(tenantId, systemId) {
      const { tenantId: cleanTenant, id: cleanSystemId } = resolveTenantAndIdArgs(
        tenantId,
        systemId,
        'systemId'
      );
      const res = await execQuery(
        pool,
        'SELECT * FROM target_systems WHERE tenant_id = $1 AND system_id = $2',
        [cleanTenant, cleanSystemId]
      );
      return mapTargetSystemRow(res.rows[0] || null);
    },

    async listTargetSystems(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const { limit, offset } = validatePagination(opts);
      const res = await execQuery(
        pool,
        `SELECT * FROM target_systems
         WHERE tenant_id = $1
         ORDER BY updated_at DESC, system_id ASC
         LIMIT $2 OFFSET $3`,
        [cleanTenant, limit, offset]
      );
      return (res.rows || []).map(mapTargetSystemRow);
    },

    async deleteTargetSystem(tenantId, systemId) {
      const { tenantId: cleanTenant, id: cleanSystemId } = resolveTenantAndIdArgs(
        tenantId,
        systemId,
        'systemId'
      );
      const res = await execQuery(
        pool,
        'DELETE FROM target_systems WHERE tenant_id = $1 AND system_id = $2',
        [cleanTenant, cleanSystemId]
      );
      return (res.rowCount ?? 0) > 0;
    }
  };

  const triage = {
    async upsertTriage(params = {}) {
      const input = assertPlainObject(params, 'triage');
      const tenantId = validateTenantId(input.tenantId ?? 'default');
      const fingerprint = validateIdentifier(input.fingerprint, 'fingerprint', FINGERPRINT_RE);
      const status = typeof input.status === 'string' && TRIAGE_STATUSES.includes(input.status)
        ? input.status
        : (() => {
            throw new DbRepositoryError(
              `Invalid triage status; expected one of: ${TRIAGE_STATUSES.join(', ')}`,
              400,
              'INVALID_TRIAGE_STATUS'
            );
          })();
      const reason = validateSafeText(input.reason ?? '', 'reason', { maxLen: 1000, defaultValue: '' });
      const expiresAt = validateTimestamp(input.expiresAt, 'expiresAt');
      const checkId = validateSafeText(input.checkId, 'checkId', { maxLen: 256 });
      const target = validateSafeText(input.target, 'target', { maxLen: 1024 });
      const title = validateSafeText(input.title, 'title', { maxLen: 512 });
      const updatedBy = validateSafeText(input.updatedBy, 'updatedBy', { maxLen: 256 });

      const res = await execQuery(
        pool,
        `INSERT INTO findings_triage (
           tenant_id, fingerprint, status, reason, expires_at, check_id, target, title, updated_by
         ) VALUES ($1, $2, $3, $4, $5::timestamptz, $6, $7, $8, $9)
         ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET
           status = EXCLUDED.status,
           reason = EXCLUDED.reason,
           expires_at = EXCLUDED.expires_at,
           check_id = COALESCE(EXCLUDED.check_id, findings_triage.check_id),
           target = COALESCE(EXCLUDED.target, findings_triage.target),
           title = COALESCE(EXCLUDED.title, findings_triage.title),
           updated_by = EXCLUDED.updated_by,
           updated_at = NOW()
         RETURNING *`,
        [tenantId, fingerprint, status, reason, expiresAt, checkId, target, title, updatedBy]
      );
      return mapTriageRow(res.rows[0]);
    },

    async getTriage(tenantId, fingerprint) {
      const { tenantId: cleanTenant, id: cleanFingerprint } = resolveTenantAndIdArgs(
        tenantId,
        fingerprint,
        'fingerprint',
        FINGERPRINT_RE
      );
      const res = await execQuery(
        pool,
        'SELECT * FROM findings_triage WHERE tenant_id = $1 AND fingerprint = $2',
        [cleanTenant, cleanFingerprint]
      );
      return mapTriageRow(res.rows[0] || null);
    },

    async listTriage(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      let status = null;
      if (opts.status !== undefined && opts.status !== null && opts.status !== '') {
        if (typeof opts.status !== 'string' || !TRIAGE_STATUSES.includes(opts.status)) {
          throw new DbRepositoryError('Invalid triage status filter', 400, 'INVALID_TRIAGE_STATUS');
        }
        status = opts.status;
      }
      const { limit, offset } = validatePagination({ ...opts, limit: opts.limit ?? 500 });
      const res = await execQuery(
        pool,
        `SELECT * FROM findings_triage
         WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2)
         ORDER BY updated_at DESC, fingerprint ASC
         LIMIT $3 OFFSET $4`,
        [cleanTenant, status, limit, offset]
      );
      return (res.rows || []).map(mapTriageRow);
    },

    async deleteTriage(tenantId, fingerprint) {
      const { tenantId: cleanTenant, id: cleanFingerprint } = resolveTenantAndIdArgs(
        tenantId,
        fingerprint,
        'fingerprint',
        FINGERPRINT_RE
      );
      const res = await execQuery(
        pool,
        'DELETE FROM findings_triage WHERE tenant_id = $1 AND fingerprint = $2',
        [cleanTenant, cleanFingerprint]
      );
      return (res.rowCount ?? 0) > 0;
    }
  };

  const vault = {
    async upsertSecret(paramsOrTenantId, maybeName, maybeEnvelope, maybeMaskedPreview) {
      let input;
      if (typeof paramsOrTenantId === 'string') {
        input = {
          tenantId: paramsOrTenantId,
          name: maybeName,
          envelope: maybeEnvelope,
          maskedPreview: maybeMaskedPreview
        };
      } else {
        input = paramsOrTenantId;
      }
      const clean = assertPlainObject(input, 'secret');
      const tenantId = validateTenantId(clean.tenantId ?? 'default');
      const name = validateIdentifier(clean.name, 'name', SECRET_NAME_RE);
      if (!clean.envelope || typeof clean.envelope !== 'object' || Array.isArray(clean.envelope)) {
        throw new DbRepositoryError('envelope must be a plain object', 400, 'INVALID_INPUT');
      }
      const maskedPreview = validateSafeText(clean.maskedPreview ?? '****', 'maskedPreview', {
        maxLen: 64,
        defaultValue: '****'
      }) || '****';

      const res = await execQuery(
        pool,
        `INSERT INTO vault_secrets (tenant_id, name, envelope, masked_preview, updated_at)
         VALUES ($1, $2, $3::jsonb, $4, NOW())
         ON CONFLICT (tenant_id, name) DO UPDATE SET
           envelope = EXCLUDED.envelope,
           masked_preview = EXCLUDED.masked_preview,
           updated_at = NOW()
         RETURNING *`,
        [tenantId, name, toJsonParam(clean.envelope), maskedPreview]
      );
      return mapVaultSecretRow(res.rows[0], { includeEnvelope: true });
    },

    async getSecret(tenantId, name) {
      const { tenantId: cleanTenant, id: cleanName } = resolveTenantAndIdArgs(
        tenantId,
        name,
        'name',
        SECRET_NAME_RE
      );
      const res = await execQuery(
        pool,
        'SELECT * FROM vault_secrets WHERE tenant_id = $1 AND name = $2',
        [cleanTenant, cleanName]
      );
      return mapVaultSecretRow(res.rows[0] || null, { includeEnvelope: true });
    },

    async listSecrets(tenantId, options = {}) {
      const cleanTenant = validateTenantId(tenantId);
      const opts = options ? assertPlainObject(options, 'options') : {};
      const includeEnvelope = Boolean(opts.includeEnvelope);
      const { limit, offset } = validatePagination({ ...opts, limit: opts.limit ?? 500 });

      const sql = includeEnvelope
        ? `SELECT tenant_id, name, envelope, masked_preview, (envelope->>'keyId') AS key_id, updated_at
           FROM vault_secrets
           WHERE tenant_id = $1
           ORDER BY name ASC
           LIMIT $2 OFFSET $3`
        : `SELECT tenant_id, name, masked_preview, (envelope->>'keyId') AS key_id, updated_at
           FROM vault_secrets
           WHERE tenant_id = $1
           ORDER BY name ASC
           LIMIT $2 OFFSET $3`;

      const res = await execQuery(pool, sql, [cleanTenant, limit, offset]);
      return (res.rows || []).map(row => mapVaultSecretRow(row, { includeEnvelope }));
    },

    async deleteSecret(tenantId, name) {
      const { tenantId: cleanTenant, id: cleanName } = resolveTenantAndIdArgs(
        tenantId,
        name,
        'name',
        SECRET_NAME_RE
      );
      const res = await execQuery(
        pool,
        'DELETE FROM vault_secrets WHERE tenant_id = $1 AND name = $2',
        [cleanTenant, cleanName]
      );
      return (res.rowCount ?? 0) > 0;
    }
  };

  const audit = {
    async appendAudit(params = {}) {
      const input = assertPlainObject(params, 'auditEvent');
      const cleanAction = typeof input.action === 'string' && input.action.trim()
        ? validateSafeText(input.action, 'action', { maxLen: 256, required: true })
        : 'unknown';
      const cleanTimestamp = validateTimestamp(input.timestamp ?? new Date(), 'timestamp', {
        required: true
      });
      const cleanTenantId = input.tenantId !== undefined && input.tenantId !== null && input.tenantId !== ''
        ? validateSafeText(String(input.tenantId), 'tenantId', { maxLen: 256 })
        : null;
      const cleanActorId = input.actorId !== undefined && input.actorId !== null && input.actorId !== ''
        ? validateSafeText(String(input.actorId), 'actorId', { maxLen: 256 })
        : null;
      const cleanActorRole = input.actorRole !== undefined && input.actorRole !== null && input.actorRole !== ''
        ? validateSafeText(String(input.actorRole), 'actorRole', { maxLen: 64 })
        : null;
      const cleanResource = input.resource !== undefined && input.resource !== null && input.resource !== ''
        ? validateSafeText(String(input.resource), 'resource', { maxLen: 512 })
        : null;
      const cleanOutcome = validateSafeText(String(input.outcome || 'allowed'), 'outcome', {
        maxLen: 64,
        required: true
      });
      const cleanStatusCode = Number.isInteger(input.statusCode) ? input.statusCode : 200;
      const cleanDetails = input.details && typeof input.details === 'object'
        ? JSON.parse(JSON.stringify(input.details))
        : (input.details ?? null);

      return withTransaction(pool, async (client) => {
        await client.query(`SELECT pg_advisory_xact_lock(${AUDIT_ADVISORY_LOCK_ID})`);

        const lastRes = await client.query(
          'SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1'
        );
        const lastRow = lastRes.rows?.[0] || null;
        const seq = lastRow ? Number(lastRow.seq) + 1 : 1;
        const prevHash = lastRow ? String(lastRow.entry_hash) : GENESIS_HASH;

        const body = {
          seq,
          timestamp: cleanTimestamp,
          tenantId: cleanTenantId,
          actorId: cleanActorId,
          actorRole: cleanActorRole,
          action: cleanAction,
          resource: cleanResource,
          outcome: cleanOutcome,
          statusCode: cleanStatusCode,
          details: cleanDetails,
          prevHash
        };

        const entryHash = crypto
          .createHash('sha256')
          .update(canonicalJson(body), 'utf8')
          .digest('hex');

        const insertRes = await client.query(
          `INSERT INTO audit_logs (
             seq, timestamp, tenant_id, actor_id, actor_role, action, resource,
             outcome, status_code, details, prev_hash, entry_hash
           ) VALUES (
             $1, $2::timestamptz, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12
           )
           RETURNING *`,
          [
            seq,
            cleanTimestamp,
            cleanTenantId,
            cleanActorId,
            cleanActorRole,
            cleanAction,
            cleanResource,
            cleanOutcome,
            cleanStatusCode,
            toJsonParam(cleanDetails),
            prevHash,
            entryHash
          ]
        );

        return insertRes.rows?.[0] ? mapAuditRow(insertRes.rows[0]) : { ...body, entryHash };
      });
    },

    async listAudit(options = {}) {
      const opts = options ? assertPlainObject(options, 'options') : {};
      const tenantId = opts.tenantId !== undefined && opts.tenantId !== null && opts.tenantId !== ''
        ? validateTenantId(opts.tenantId)
        : null;
      const { limit, offset } = validatePagination(opts);

      const res = tenantId
        ? await execQuery(
            pool,
            `SELECT * FROM audit_logs
             WHERE tenant_id = $1
             ORDER BY seq DESC
             LIMIT $2 OFFSET $3`,
            [tenantId, limit, offset]
          )
        : await execQuery(
            pool,
            `SELECT * FROM audit_logs
             ORDER BY seq DESC
             LIMIT $1 OFFSET $2`,
            [limit, offset]
          );

      return (res.rows || []).map(mapAuditRow);
    },

    async verifyAuditChain() {
      const res = await execQuery(
        pool,
        `SELECT seq, timestamp, tenant_id, actor_id, actor_role, action, resource,
                outcome, status_code, details, prev_hash, entry_hash
         FROM audit_logs
         ORDER BY seq ASC`
      );
      const rows = res.rows || [];
      let expectedPrevHash = GENESIS_HASH;

      for (let i = 0; i < rows.length; i += 1) {
        const entry = mapAuditRow(rows[i]);
        if (entry.seq !== i + 1) {
          return {
            valid: false,
            entriesChecked: i,
            brokenAtIndex: i,
            brokenAtSeq: entry.seq,
            reason: 'Sequence mismatch'
          };
        }
        if (entry.prevHash !== expectedPrevHash) {
          return {
            valid: false,
            entriesChecked: i,
            brokenAtIndex: i,
            brokenAtSeq: entry.seq,
            reason: 'prevHash mismatch'
          };
        }
        if (typeof entry.entryHash !== 'string' || !/^[0-9a-f]{64}$/i.test(entry.entryHash)) {
          return {
            valid: false,
            entriesChecked: i,
            brokenAtIndex: i,
            brokenAtSeq: entry.seq,
            reason: 'Invalid entryHash format'
          };
        }

        const { entryHash, ...body } = entry;
        const recomputed = crypto
          .createHash('sha256')
          .update(canonicalJson(body), 'utf8')
          .digest();
        const storedBuf = Buffer.from(entryHash, 'hex');

        if (recomputed.length !== storedBuf.length || !crypto.timingSafeEqual(recomputed, storedBuf)) {
          return {
            valid: false,
            entriesChecked: i,
            brokenAtIndex: i,
            brokenAtSeq: entry.seq,
            reason: 'entryHash tamper detected'
          };
        }
        expectedPrevHash = entryHash;
      }

      return { valid: true, entriesChecked: rows.length };
    }
  };

  const rateLimitEvents = {
    async recordEvent(params = {}) {
      const input = assertPlainObject(params, 'rateLimitEvent');
      const tenantId = validateOptionalIdentifier(input.tenantId, 'tenantId', TENANT_ID_RE);
      const actorKey = validateSafeText(input.actorKey, 'actorKey', { maxLen: 256, required: true });
      const endpoint = validateSafeText(input.endpoint, 'endpoint', { maxLen: 512, required: true });
      const statusCode = validateBoundedInt(input.statusCode ?? 429, 'statusCode', {
        min: 100,
        max: 599
      });
      const reason = validateSafeText(input.reason, 'reason', { maxLen: 512 });

      const res = await execQuery(
        pool,
        `INSERT INTO rate_limit_events (tenant_id, actor_key, endpoint, status_code, reason)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [tenantId, actorKey, endpoint, statusCode, reason]
      );
      return mapRateLimitEventRow(res.rows[0]);
    },

    async listRecentEvents(options = {}) {
      const opts = options ? assertPlainObject(options, 'options') : {};
      const tenantId = opts.tenantId !== undefined && opts.tenantId !== null && opts.tenantId !== ''
        ? validateTenantId(opts.tenantId)
        : null;
      const actorKey = opts.actorKey !== undefined && opts.actorKey !== null && opts.actorKey !== ''
        ? validateSafeText(opts.actorKey, 'actorKey', { maxLen: 256, required: true })
        : null;
      const since = opts.since !== undefined && opts.since !== null && opts.since !== ''
        ? validateTimestamp(opts.since, 'since', { required: true })
        : null;
      const { limit, offset } = validatePagination(opts);

      const res = await execQuery(
        pool,
        `SELECT id, tenant_id, actor_key, endpoint, status_code, reason, created_at
         FROM rate_limit_events
         WHERE ($1::text IS NULL OR tenant_id = $1)
           AND ($2::text IS NULL OR actor_key = $2)
           AND ($3::timestamptz IS NULL OR created_at >= $3::timestamptz)
         ORDER BY created_at DESC, id DESC
         LIMIT $4 OFFSET $5`,
        [tenantId, actorKey, since, limit, offset]
      );
      return (res.rows || []).map(mapRateLimitEventRow);
    }
  };

  const rolePolicies = {
    async getRolePolicy(tenantId, role) {
      const cleanTenant = validateTenantId(tenantId);
      const cleanRole = validateRole(role);
      const res = await execQuery(
        pool,
        `SELECT tenant_id, role, permissions, updated_by, updated_at
         FROM tenant_role_policies
         WHERE tenant_id = $1 AND role = $2`,
        [cleanTenant, cleanRole]
      );
      return mapRolePolicyRow(res.rows[0] || null);
    },

    async listRolePolicies(tenantId) {
      const cleanTenant = validateTenantId(tenantId);
      const res = await execQuery(
        pool,
        `SELECT tenant_id, role, permissions, updated_by, updated_at
         FROM tenant_role_policies
         WHERE tenant_id = $1
         ORDER BY role ASC`,
        [cleanTenant]
      );
      return (res.rows || []).map(mapRolePolicyRow);
    },

    async upsertRolePolicy(params = {}) {
      const input = assertPlainObject(params, 'rolePolicy');
      const tenantId = validateTenantId(input.tenantId);
      const role = validateRole(input.role);
      const permissions = validatePermissionArrayParam(input.permissions, 'permissions', {
        allowNull: false,
        required: true
      });
      const updatedBy = validateSafeText(input.updatedBy, 'updatedBy', { maxLen: 256 });

      const res = await execQuery(
        pool,
        `INSERT INTO tenant_role_policies (tenant_id, role, permissions, updated_by, updated_at)
         VALUES ($1, $2, $3::jsonb, $4, NOW())
         ON CONFLICT (tenant_id, role) DO UPDATE SET
           permissions = EXCLUDED.permissions,
           updated_by = EXCLUDED.updated_by,
           updated_at = NOW()
         RETURNING tenant_id, role, permissions, updated_by, updated_at`,
        [tenantId, role, toJsonParam(permissions), updatedBy]
      );
      return mapRolePolicyRow(res.rows[0]);
    },

    async deleteRolePolicy(tenantIdOrParams, maybeRole) {
      let tenantId;
      let role;
      if (tenantIdOrParams && typeof tenantIdOrParams === 'object' && !Array.isArray(tenantIdOrParams)) {
        assertPlainObject(tenantIdOrParams, 'rolePolicy');
        tenantId = validateTenantId(tenantIdOrParams.tenantId);
        role = validateRole(tenantIdOrParams.role);
      } else {
        tenantId = validateTenantId(tenantIdOrParams);
        role = validateRole(maybeRole);
      }
      const res = await execQuery(
        pool,
        `DELETE FROM tenant_role_policies
         WHERE tenant_id = $1 AND role = $2
         RETURNING tenant_id, role`,
        [tenantId, role]
      );
      return (res.rowCount ?? res.rows?.length ?? 0) > 0;
    }
  };

  const revokedTokens = {
    isRevoked: sessions.isTokenJtiRevoked,
    revoke: sessions.revokeTokenJti,
    prune: sessions.pruneExpiredRevocations
  };

  return {
    tenants,
    workspaces,
    users,
    sessions,
    revokedTokens,
    apiKeys,
    rolePolicies,
    verifiedTargets,
    scans,
    targetSystems,
    triage,
    vault,
    audit,
    rateLimitEvents
  };
}
