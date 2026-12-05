import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { URL } from 'node:url';

/**
 * Error thrown by authentication, RBAC, and secret vault operations.
 */
export class AuthRbacError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=403]
   * @param {string|null} [code=null]
   */
  constructor(message, statusCode = 403, code = null) {
    super(String(message ?? 'Authorization error'));
    this.name = 'AuthRbacError';
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 600
        ? statusCode
        : 403;
    if (code) {
      this.code = String(code);
    }
  }
}

export const ROLES = Object.freeze(['admin', 'analyst', 'viewer', 'runner']);

export const EDITABLE_ROLES = Object.freeze(['analyst', 'viewer', 'runner']);

export const PERMISSION_CATALOG = Object.freeze([
  // Diagnostics
  Object.freeze({
    id: 'system:doctor',
    category: 'Diagnostics',
    label: 'Read System Doctor',
    description: 'Run non-mutating system diagnostics and health checks.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'system:doctor:probe',
    category: 'Diagnostics',
    label: 'Run Doctor Write Probes',
    description: 'Perform active filesystem write/unlink probes via System Doctor.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),
  Object.freeze({
    id: 'system:pc-audit',
    category: 'Diagnostics',
    label: 'Run Local PC Audit',
    description: 'Inspect local host OS, listening ports, and workstation security posture.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),

  // Scanning & Targets
  Object.freeze({
    id: 'scans:read',
    category: 'Scanning & Targets',
    label: 'Read Scans & Findings',
    description: 'View scan status, history, findings, traffic, and advisor insights.',
    defaultRoles: Object.freeze(['admin', 'analyst', 'viewer'])
  }),
  Object.freeze({
    id: 'scans:write',
    category: 'Scanning & Targets',
    label: 'Run & Manage Scans',
    description: 'Start, pause, stop, delete, and triage security scans and target systems.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'targets:verify',
    category: 'Scanning & Targets',
    label: 'Verify Target Domains',
    description: 'Create, verify, and delete domain ownership verification challenges.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'reports:read',
    category: 'Scanning & Targets',
    label: 'Read & Export Reports',
    description: 'Generate and export executive, HTML, SARIF, and compliance reports.',
    defaultRoles: Object.freeze(['admin', 'analyst', 'viewer'])
  }),
  Object.freeze({
    id: 'issues:sync',
    category: 'Scanning & Targets',
    label: 'Sync Issue Trackers',
    description: 'Synchronize vulnerability findings to external issue trackers.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'easm:read',
    category: 'Scanning & Targets',
    label: 'Read EASM Inventory',
    description: 'View External Attack Surface Management asset discovery and diffs.',
    defaultRoles: Object.freeze(['admin', 'analyst', 'viewer'])
  }),
  Object.freeze({
    id: 'easm:write',
    category: 'Scanning & Targets',
    label: 'Manage EASM Assets',
    description: 'Trigger and modify External Attack Surface Management asset scans.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'repo:audit',
    category: 'Scanning & Targets',
    label: 'Audit Local Repositories',
    description: 'Scan server-accessible local repositories for IaC issues and secrets.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),

  // Secrets & LSR
  Object.freeze({
    id: 'vault:read',
    category: 'Secrets & LSR',
    label: 'Read Vault & LSR Metadata',
    description: 'View vault secret metadata, system variables, and login sequences.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'vault:write',
    category: 'Secrets & LSR',
    label: 'Manage Vault Secrets & LSR',
    description: 'Create, update, rotate, and delete vault secrets and login macros.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),

  // Enterprise & Admin
  Object.freeze({
    id: 'users:manage',
    category: 'Enterprise & Admin',
    label: 'Manage Users & Role Policies',
    description: 'Create users, update roles, assign per-user overrides, and edit tenant role policies.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),
  Object.freeze({
    id: 'audit:read',
    category: 'Enterprise & Admin',
    label: 'Read Audit Logs',
    description: 'Inspect tenant tamper-evident audit logs and verify hash-chain integrity.',
    defaultRoles: Object.freeze(['admin'])
  }),
  Object.freeze({
    id: 'apikeys:manage',
    category: 'Enterprise & Admin',
    label: 'Manage API Keys',
    description: 'Create, list, and revoke scoped API keys.',
    defaultRoles: Object.freeze(['admin', 'analyst'])
  }),
  Object.freeze({
    id: 'guard:manage',
    category: 'Enterprise & Admin',
    label: 'Manage Guardrails & Noise',
    description: 'Configure scope allow/deny rules, intercept rules, and noise governor settings.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),
  Object.freeze({
    id: 'llm:manage',
    category: 'Enterprise & Admin',
    label: 'Manage LLM Pool & Posture',
    description: 'Configure LLM provider profiles, reset circuit breakers, and run LLM posture checks.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),
  Object.freeze({
    id: 'cves:sync',
    category: 'Enterprise & Admin',
    label: 'Sync CVE Databases',
    description: 'Configure CVE feed sync schedules and fetch custom advisory feeds.',
    defaultRoles: Object.freeze(['admin'])
  }),
  Object.freeze({
    id: 'scaffold:write',
    category: 'Enterprise & Admin',
    label: 'Scaffold Checks & CVE Labs',
    description: 'Generate new scanner check modules and CVE lab templates on disk.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),
  Object.freeze({
    id: 'runners:manage',
    category: 'Enterprise & Admin',
    label: 'Manage VPC Runners',
    description: 'Register and administer private VPC scan runner agents.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),
  Object.freeze({
    id: 'admin:manage',
    category: 'Enterprise & Admin',
    label: 'Legacy Admin Super-Permission',
    description: 'Legacy administrative permission retained for backwards compatibility.',
    defaultRoles: Object.freeze(['admin']),
    dangerous: true
  }),

  // VPC Runners
  Object.freeze({
    id: 'runners:poll',
    category: 'VPC Runners',
    label: 'Poll Runner Jobs',
    description: 'Claim queued VPC scan jobs from the runner broker.',
    defaultRoles: Object.freeze(['admin', 'runner'])
  }),
  Object.freeze({
    id: 'runners:heartbeat',
    category: 'VPC Runners',
    label: 'Send Runner Heartbeats',
    description: 'Extend active job leases for running VPC runner tasks.',
    defaultRoles: Object.freeze(['admin', 'runner'])
  }),
  Object.freeze({
    id: 'runners:complete',
    category: 'VPC Runners',
    label: 'Complete Runner Jobs',
    description: 'Submit completed or failed scan results from VPC runners.',
    defaultRoles: Object.freeze(['admin', 'runner'])
  })
]);

export const VALID_PERMISSIONS = new Set(PERMISSION_CATALOG.map(p => p.id));

export const ROLE_PERMISSIONS = Object.freeze({
  admin: Object.freeze(['*']),
  analyst: Object.freeze([
    'scans:read',
    'scans:write',
    'reports:read',
    'vault:read',
    'issues:sync',
    'easm:read',
    'easm:write',
    'targets:verify',
    'system:doctor',
    'apikeys:manage'
  ]),
  viewer: Object.freeze(['scans:read', 'reports:read', 'easm:read']),
  runner: Object.freeze(['runners:poll', 'runners:heartbeat', 'runners:complete'])
});

const SCRYPT_PARAMS = Object.freeze({
  N: 16384,
  r: 8,
  p: 1,
  maxmem: 32 * 1024 * 1024
});

const SCRYPT_KEY_LEN = 64;
const SCRYPT_SALT_BYTES = 16;
const VAULT_KEY_BYTES = 32;
const VAULT_IV_BYTES = 12;
const VAULT_TAG_BYTES = 16;
const VAULT_KEY_ID_DOMAIN = 'secscan-vault-key-id:v1:';
const VAULT_FILE_FORMAT = 'secscan-vault';
const VAULT_FILE_VERSION = 2;
const MAX_DERIVED_KEY_CACHE = 1024;
const KDF_SALT_HEX_RE = /^[0-9a-f]{32,}$/i;
const SECRET_VAR_CATEGORIES = new Set(['password', 'token', 'otp_seed']);
const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_PASSWORD_LENGTH = 1024;
const MAX_STORAGE_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB
const GENESIS_HASH = '0'.repeat(64);

// Disallow ':' in tenantId so `${tenantId}:${secretName}` AAD cannot collide across boundaries.
const TENANT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const RESOURCE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SECRET_NAME_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const DUMMY_SCRYPT_HASH =
  `scrypt$${'00'.repeat(16)}$${'00'.repeat(64)}`;

export const ALLOWED_DELEGATED_ROLES = Object.freeze({
  admin: Object.freeze(['admin', 'analyst', 'viewer', 'runner']),
  analyst: Object.freeze(['analyst', 'viewer']),
  viewer: Object.freeze(['viewer']),
  runner: Object.freeze(['runner'])
});

function validateIdentifier(value, pattern, label) {
  if (typeof value !== 'string') {
    throw new AuthRbacError(`${label} must be a non-empty string`, 400);
  }
  const trimmed = value.trim();
  if (!trimmed || !pattern.test(trimmed) || trimmed === '.' || trimmed === '..' || FORBIDDEN_OBJECT_KEYS.has(trimmed)) {
    throw new AuthRbacError(`Invalid ${label}`, 400);
  }
  return trimmed;
}

function validateRole(role) {
  if (typeof role !== 'string' || !ROLES.includes(role)) {
    throw new AuthRbacError(`Invalid role "${String(role ?? '')}"; expected one of: ${ROLES.join(', ')}`, 400);
  }
  return role;
}

/**
 * Strictly validates an array of permission identifiers against `VALID_PERMISSIONS`.
 * Rejects non-arrays, unknown permissions, prototype-pollution keys, and `'*'` unless `allowWildcard: true`.
 *
 * @param {unknown} list
 * @param {{ allowWildcard?: boolean }} [options={}]
 * @returns {string[]}
 */
export function validatePermissionList(list, { allowWildcard = false } = {}) {
  if (!Array.isArray(list)) {
    throw new AuthRbacError('Permissions must be an array of permission strings', 400, 'INVALID_PERMISSION');
  }
  if (list.length > 200) {
    throw new AuthRbacError('Permissions list exceeds maximum length of 200', 400, 'INVALID_PERMISSION');
  }

  const out = [];
  const seen = new Set();
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (typeof item !== 'string') {
      throw new AuthRbacError(`Permission at index ${i} must be a string`, 400, 'INVALID_PERMISSION');
    }
    const clean = item.trim();
    if (!clean || FORBIDDEN_OBJECT_KEYS.has(clean) || /[\u0000-\u001f\u007f]/.test(clean)) {
      throw new AuthRbacError(`Invalid permission "${String(item)}"`, 400, 'INVALID_PERMISSION');
    }
    if (clean === '*') {
      if (!allowWildcard) {
        throw new AuthRbacError('Wildcard permission "*" is not allowed', 400, 'INVALID_PERMISSION');
      }
    } else if (!VALID_PERMISSIONS.has(clean)) {
      throw new AuthRbacError(`Unknown permission "${clean}"`, 400, 'INVALID_PERMISSION');
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out.sort();
}

function sanitizePermissionSetValues(rawList, { allowWildcard = false } = {}) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    if (typeof item !== 'string') continue;
    const clean = item.trim();
    if (!clean || FORBIDDEN_OBJECT_KEYS.has(clean)) continue;
    if (clean === '*') {
      if (!allowWildcard) continue;
    } else if (!VALID_PERMISSIONS.has(clean)) {
      continue;
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

/**
 * Resolves effective permissions for a role/user/API-key combination:
 * 1. Base = admin -> all VALID_PERMISSIONS; else tenant role policy override (if array) or ROLE_PERMISSIONS[role]
 * 2. Union allowPermissions (never '*')
 * 3. Subtract denyPermissions (Deny-Overrides-Allow)
 * 4. If scopedPermissions is an array, intersect with scopedPermissions
 *
 * @param {{
 *   role: string,
 *   rolePolicyPermissions?: string[]|null,
 *   allowPermissions?: string[],
 *   denyPermissions?: string[],
 *   scopedPermissions?: string[]|null
 * }} [params={}]
 * @returns {string[]}
 */
export function resolveEffectivePermissions({
  role,
  rolePolicyPermissions = null,
  allowPermissions = [],
  denyPermissions = [],
  scopedPermissions = null
} = {}) {
  let base;
  if (role === 'admin') {
    base = [...VALID_PERMISSIONS];
  } else if (Array.isArray(rolePolicyPermissions)) {
    base = sanitizePermissionSetValues(rolePolicyPermissions, { allowWildcard: false });
  } else {
    base = sanitizePermissionSetValues(ROLE_PERMISSIONS[role] || [], { allowWildcard: false });
  }

  const effectiveSet = new Set(base);
  for (const perm of sanitizePermissionSetValues(allowPermissions, { allowWildcard: false })) {
    effectiveSet.add(perm);
  }
  for (const perm of sanitizePermissionSetValues(denyPermissions, { allowWildcard: true })) {
    if (perm === '*') {
      effectiveSet.clear();
      break;
    }
    effectiveSet.delete(perm);
  }

  if (Array.isArray(scopedPermissions)) {
    const scopeSet = new Set(sanitizePermissionSetValues(scopedPermissions, { allowWildcard: false }));
    for (const perm of Array.from(effectiveSet)) {
      if (!scopeSet.has(perm)) {
        effectiveSet.delete(perm);
      }
    }
  }

  return Array.from(effectiveSet).sort();
}

/**
 * Checks whether an authenticated principal holds a given effective permission.
 * Uses `principal.permissions` when populated (including `'*'`); falls back to
 * `principal.role === 'admin'` ONLY when `principal.permissions` is not populated
 * (legacy unit-test stubs such as `{ role: 'admin' }`).
 *
 * @param {object|null|undefined} principal
 * @param {string} perm
 * @returns {boolean}
 */
export function hasEffectivePermission(principal, perm) {
  if (!principal || typeof principal !== 'object') {
    return false;
  }
  if (Array.isArray(principal.permissions)) {
    return principal.permissions.includes('*') || principal.permissions.includes(perm);
  }
  if (Array.isArray(principal.scopedPermissions)) {
    return principal.scopedPermissions.includes('*') || principal.scopedPermissions.includes(perm);
  }
  return principal.role === 'admin';
}

function buildCallerPermissionSet(callerPermissions) {
  if (!Array.isArray(callerPermissions)) return null;
  if (callerPermissions.includes('*')) {
    return new Set(VALID_PERMISSIONS);
  }
  return new Set(sanitizePermissionSetValues(callerPermissions, { allowWildcard: false }));
}

function hasAllPermissions(callerSet, perms) {
  if (!callerSet) return false;
  for (const perm of perms) {
    if (!callerSet.has(perm)) return false;
  }
  return true;
}

function callerHasSuperAdmin(callerRole, callerSet) {
  return callerRole === 'admin' && Boolean(callerSet) && callerSet.has('admin:manage') && callerSet.has('users:manage');
}

function isActiveFullAdmin(user) {
  return Boolean(
    user &&
      user.role === 'admin' &&
      !user.disabled &&
      (!Array.isArray(user.denyPermissions) || user.denyPermissions.length === 0)
  );
}

function maskVaultPreview(plaintext) {
  if (typeof plaintext !== 'string' || plaintext.length < 12) {
    return '****';
  }
  return `${plaintext.slice(0, 2)}****${plaintext.slice(-2)}`;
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

function deepFreezeClone(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return Object.freeze(value.map(item => deepFreezeClone(item)));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = deepFreezeClone(v);
  }
  return Object.freeze(out);
}

/**
 * Hashes a password using scrypt (N=16384, r=8, p=1) with a 16-byte random salt.
 *
 * @param {string} password
 * @returns {string}
 */
export function hashPassword(password) {
  if (
    typeof password !== 'string' ||
    password.length < 8 ||
    password.length > MAX_PASSWORD_LENGTH ||
    password.trim().length === 0 ||
    password.includes('\u0000')
  ) {
    throw new AuthRbacError(
      `Password must be a non-empty string between 8 and ${MAX_PASSWORD_LENGTH} characters`,
      400
    );
  }

  const salt = crypto.randomBytes(SCRYPT_SALT_BYTES);
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEY_LEN, SCRYPT_PARAMS);
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/**
 * Verifies a password against a stored `scrypt$<saltHex>$<hashHex>` hash in constant time.
 *
 * @param {string} password
 * @param {string} storedHash
 * @returns {boolean}
 */
export function verifyPassword(password, storedHash) {
  if (
    typeof password !== 'string' ||
    password.length === 0 ||
    password.length > MAX_PASSWORD_LENGTH ||
    password.includes('\u0000') ||
    typeof storedHash !== 'string'
  ) {
    return false;
  }

  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }

  const [, saltHex, hashHex] = parts;
  if (!/^[0-9a-f]{32}$/i.test(saltHex) || !/^[0-9a-f]{128}$/i.test(hashHex)) {
    return false;
  }

  const saltBuf = Buffer.from(saltHex, 'hex');
  const expectedBuf = Buffer.from(hashHex, 'hex');
  if (saltBuf.length !== SCRYPT_SALT_BYTES || expectedBuf.length !== SCRYPT_KEY_LEN) {
    return false;
  }

  try {
    const actualBuf = crypto.scryptSync(password, saltBuf, SCRYPT_KEY_LEN, SCRYPT_PARAMS);
    if (actualBuf.length !== expectedBuf.length) {
      return false;
    }
    return crypto.timingSafeEqual(actualBuf, expectedBuf);
  } catch {
    return false;
  }
}

function computeVaultKeyId(keyMaterialBuffer, kind = 'passphrase') {
  const normalizedKind = kind === 'raw' ? 'raw' : 'passphrase';
  return crypto
    .createHash('sha256')
    .update(`${VAULT_KEY_ID_DOMAIN}${normalizedKind}:`)
    .update(keyMaterialBuffer)
    .digest('hex')
    .slice(0, 16);
}

function parseVaultSaltBuffer(rawSalt) {
  if (Buffer.isBuffer(rawSalt)) {
    const copy = Buffer.from(rawSalt);
    if (copy.length < SCRYPT_SALT_BYTES) {
      throw new AuthRbacError('Vault derivation salt must be at least 16 bytes', 500);
    }
    return copy;
  }
  const saltStr = String(rawSalt ?? '').trim();
  if (!/^[0-9a-f]+$/i.test(saltStr) || saltStr.length % 2 !== 0) {
    throw new AuthRbacError('Vault derivation salt must be at least 16 bytes', 500);
  }
  const saltBuf = Buffer.from(saltStr, 'hex');
  if (saltBuf.length < SCRYPT_SALT_BYTES) {
    throw new AuthRbacError('Vault derivation salt must be at least 16 bytes', 500);
  }
  return saltBuf;
}

function buildVaultKeySpec(rawKey, { salt = null, label = 'Master key' } = {}) {
  if (Buffer.isBuffer(rawKey)) {
    if (rawKey.length !== VAULT_KEY_BYTES) {
      throw new AuthRbacError(`${label} Buffer must be exactly 32 bytes`, 500);
    }
    const keyCopy = Buffer.from(rawKey);
    return {
      kind: 'raw',
      keyId: computeVaultKeyId(keyCopy, 'raw'),
      rawKey: keyCopy,
      passphrase: null,
      legacySaltHex: null
    };
  }

  if (typeof rawKey === 'string') {
    if (rawKey.trim().length === 0 || rawKey.includes('\u0000')) {
      throw new AuthRbacError(`${label} required`, 500);
    }
    const saltBuf = salt !== undefined && salt !== null
      ? parseVaultSaltBuffer(salt)
      : crypto.randomBytes(SCRYPT_SALT_BYTES);
    const keyMaterialBuf = Buffer.from(rawKey, 'utf8');
    return {
      kind: 'passphrase',
      keyId: computeVaultKeyId(keyMaterialBuf, 'passphrase'),
      rawKey: null,
      passphrase: rawKey,
      legacySaltHex: saltBuf.toString('hex')
    };
  }

  throw new AuthRbacError(`${label} must be a 32-byte Buffer or passphrase string`, 500);
}

function assertSafeRegularStorageFile(filePath, { maxBytes = MAX_STORAGE_FILE_BYTES, allowMissing = true } = {}) {
  const resolvedPath = path.resolve(filePath);
  const dir = path.dirname(resolvedPath);

  let dirStat = null;
  try {
    dirStat = fs.lstatSync(dir);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw new AuthRbacError(`Unable to inspect storage directory ${dir}: ${err.message}`, 500);
    }
  }

  if (dirStat) {
    if (dirStat.isSymbolicLink()) {
      throw new AuthRbacError('Symlink storage directory blocked', 403, 'SYMLINK_BLOCKED');
    }
    if (!dirStat.isDirectory()) {
      throw new AuthRbacError(`Storage parent path is not a directory: ${dir}`, 400);
    }
  } else if (!allowMissing) {
    throw new AuthRbacError(`Storage directory not found: ${dir}`, 404);
  }

  let fileStat = null;
  try {
    fileStat = fs.lstatSync(resolvedPath);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      if (!allowMissing) {
        throw new AuthRbacError(`Storage file not found: ${resolvedPath}`, 404);
      }
      return { exists: false, resolvedPath, stat: null };
    }
    throw new AuthRbacError(`Unable to inspect storage file ${resolvedPath}: ${err.message}`, 500);
  }

  if (fileStat.isSymbolicLink()) {
    throw new AuthRbacError('Symlink storage file blocked', 403, 'SYMLINK_BLOCKED');
  }
  if (!fileStat.isFile()) {
    throw new AuthRbacError(`Storage path is not a regular file: ${resolvedPath}`, 400);
  }
  if (typeof fileStat.size === 'number' && fileStat.size > maxBytes) {
    throw new AuthRbacError(
      `Storage file ${resolvedPath} exceeds maximum size of ${maxBytes} bytes`,
      413
    );
  }

  return { exists: true, resolvedPath, stat: fileStat };
}

function writeJsonFileAtomically(filePath, data) {
  const resolvedPath = path.resolve(filePath);
  const dir = path.dirname(resolvedPath);
  assertSafeRegularStorageFile(resolvedPath, { maxBytes: MAX_STORAGE_FILE_BYTES, allowMissing: true });
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertSafeRegularStorageFile(resolvedPath, { maxBytes: MAX_STORAGE_FILE_BYTES, allowMissing: true });

  const tmpPath = `${resolvedPath}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const payload = JSON.stringify(data, null, 2);
  if (Buffer.byteLength(payload, 'utf8') > MAX_STORAGE_FILE_BYTES) {
    throw new AuthRbacError(
      `Storage payload for ${resolvedPath} exceeds maximum size of ${MAX_STORAGE_FILE_BYTES} bytes`,
      413
    );
  }
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Best-effort on Windows
    }
    const tmpStat = fs.lstatSync(tmpPath);
    if (tmpStat.isSymbolicLink()) {
      throw new AuthRbacError('Symlink temporary storage file blocked', 403, 'SYMLINK_BLOCKED');
    }
    fs.renameSync(tmpPath, resolvedPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {}
    if (err instanceof AuthRbacError) {
      throw err;
    }
    throw new AuthRbacError(`Failed to persist encrypted file ${resolvedPath}: ${err.message}`, 500);
  }
}

function cloneSafeObject(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_OBJECT_KEYS.has(k)) continue;
    out[k] = v;
  }
  return out;
}

/**
 * Parses previous vault master keys from an array of strings/Buffers or a
 * comma/newline-separated string, trimming entries, ignoring null/undefined,
 * filtering empties, and deduplicating.
 *
 * @param {string|Buffer|Array<string|Buffer|null|undefined>|null|undefined} raw
 * @returns {Array<string|Buffer>}
 */
export function parseVaultPreviousKeys(raw) {
  if (raw === undefined || raw === null) {
    return [];
  }

  let candidates;
  if (Array.isArray(raw)) {
    candidates = raw;
  } else if (typeof raw === 'string') {
    candidates = raw.split(/[\r\n,]+/);
  } else if (Buffer.isBuffer(raw)) {
    candidates = [raw];
  } else {
    return [];
  }

  const out = [];
  const seen = new Set();

  for (const item of candidates) {
    if (item === undefined || item === null) {
      continue;
    }
    if (Buffer.isBuffer(item)) {
      if (item.length === 0) continue;
      const copy = Buffer.from(item);
      const dedupeKey = `buf:${copy.toString('hex')}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      out.push(copy);
      continue;
    }
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (!trimmed) continue;
      const dedupeKey = `str:${trimmed}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      out.push(trimmed);
    }
  }

  return out;
}

/**
 * Multi-tenant AES-256-GCM secret vault with keyring rotation, per-record
 * scrypt kdfSalt derivation, atomic disk persistence, and AAD binding.
 */
export class SecretVault {
  #primaryKeySpec;
  #previousKeySpecs = [];
  #saltHex;
  #explicitSaltHex = null;
  #storagePath = null;
  #secrets = new Map();
  #derivedKeyCache = new Map();

  /**
   * @param {Buffer|string|{ masterKey?: Buffer|string, previousKeys?: string|Array<string|Buffer>, strict?: boolean, salt?: Buffer|string|null, storagePath?: string|null }} [optionsOrKey={}]
   */
  constructor(optionsOrKey = {}) {
    const isDirectKey = Buffer.isBuffer(optionsOrKey) || typeof optionsOrKey === 'string';
    const opts = isDirectKey
      ? { masterKey: optionsOrKey, strict: true }
      : (optionsOrKey && typeof optionsOrKey === 'object' ? optionsOrKey : {});

    const isProduction = process.env.NODE_ENV === 'production';
    const strict = isProduction ? true : (opts.strict !== undefined ? Boolean(opts.strict) : true);
    const masterKey = opts.masterKey;

    if (opts.storagePath !== undefined && opts.storagePath !== null) {
      if (typeof opts.storagePath !== 'string' || opts.storagePath.includes('\u0000')) {
        throw new AuthRbacError('Vault storagePath must be a valid string', 500);
      }
      const trimmedPath = opts.storagePath.trim();
      this.#storagePath = trimmedPath ? path.resolve(trimmedPath) : null;
    }

    const legacySaltOpt = opts.salt !== undefined && opts.salt !== null ? opts.salt : null;

    if (masterKey === undefined || masterKey === null || masterKey === '') {
      if (strict) {
        throw new AuthRbacError('Master key required', 500);
      }
      // Non-strict ephemeral development vault still uses CSPRNG key, never a hardcoded secret.
      this.#primaryKeySpec = buildVaultKeySpec(crypto.randomBytes(VAULT_KEY_BYTES));
      this.#explicitSaltHex = null;
      this.#saltHex = crypto.randomBytes(SCRYPT_SALT_BYTES).toString('hex');
    } else if (Buffer.isBuffer(masterKey)) {
      this.#primaryKeySpec = buildVaultKeySpec(masterKey, { label: 'Master key' });
      this.#explicitSaltHex = null;
      this.#saltHex = null;
    } else if (typeof masterKey === 'string') {
      this.#primaryKeySpec = buildVaultKeySpec(masterKey, { salt: legacySaltOpt, label: 'Master key' });
      this.#explicitSaltHex = legacySaltOpt !== null
        ? this.#primaryKeySpec.legacySaltHex
        : null;
      this.#saltHex = this.#primaryKeySpec.legacySaltHex;
    } else {
      throw new AuthRbacError('Master key must be a 32-byte Buffer or passphrase string', 500);
    }

    this.#setPreviousKeySpecs(parseVaultPreviousKeys(opts.previousKeys), legacySaltOpt);
    this.#loadFromDisk();
  }

  #setPreviousKeySpecs(rawPreviousKeys, legacySalt = null) {
    const specs = [];
    const seenIds = new Set([this.#primaryKeySpec.keyId]);
    for (const rawKey of rawPreviousKeys) {
      const spec = buildVaultKeySpec(rawKey, { salt: legacySalt, label: 'Previous vault key' });
      if (seenIds.has(spec.keyId)) continue;
      seenIds.add(spec.keyId);
      specs.push(spec);
    }
    this.#previousKeySpecs = specs;
  }

  #deriveKey(spec, kdfSaltHex) {
    if (spec.kind === 'raw') {
      return spec.rawKey;
    }
    if (typeof kdfSaltHex !== 'string' || !KDF_SALT_HEX_RE.test(kdfSaltHex) || kdfSaltHex.length % 2 !== 0) {
      throw new AuthRbacError('Vault decryption failed', 403);
    }
    const normalizedSaltHex = kdfSaltHex.toLowerCase();
    const cacheKey = `${spec.keyId}:${normalizedSaltHex}`;
    if (this.#derivedKeyCache.has(cacheKey)) {
      const cached = this.#derivedKeyCache.get(cacheKey);
      this.#derivedKeyCache.delete(cacheKey);
      this.#derivedKeyCache.set(cacheKey, cached);
      return cached;
    }

    const saltBuf = Buffer.from(normalizedSaltHex, 'hex');
    if (saltBuf.length < SCRYPT_SALT_BYTES) {
      throw new AuthRbacError('Vault decryption failed', 403);
    }
    const derived = crypto.scryptSync(spec.passphrase, saltBuf, VAULT_KEY_BYTES, SCRYPT_PARAMS);
    if (this.#derivedKeyCache.size >= MAX_DERIVED_KEY_CACHE) {
      const oldestKey = this.#derivedKeyCache.keys().next().value;
      if (oldestKey !== undefined) {
        this.#derivedKeyCache.delete(oldestKey);
      }
    }
    this.#derivedKeyCache.set(cacheKey, derived);
    return derived;
  }

  #tryDecryptAesGcm(keyBuf, iv, tag, ct, aadBuf) {
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv, {
      authTagLength: VAULT_TAG_BYTES
    });
    decipher.setAAD(aadBuf);
    decipher.setAuthTag(tag);
    const plaintextBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
    return plaintextBuf.toString('utf8');
  }

  #loadFromDisk() {
    if (!this.#storagePath) {
      return;
    }
    const check = assertSafeRegularStorageFile(this.#storagePath, {
      maxBytes: MAX_STORAGE_FILE_BYTES,
      allowMissing: true
    });
    if (!check.exists) {
      return;
    }
    const rawText = fs.readFileSync(this.#storagePath, 'utf8');
    if (Buffer.byteLength(rawText, 'utf8') > MAX_STORAGE_FILE_BYTES) {
      throw new AuthRbacError(
        `Storage file ${this.#storagePath} exceeds maximum size of ${MAX_STORAGE_FILE_BYTES} bytes`,
        413
      );
    }
    if (rawText.trim() === '') {
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new AuthRbacError(`Malformed vault storage JSON at ${this.#storagePath}: ${err.message}`, 500);
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new AuthRbacError('Malformed vault storage format: expected JSON object', 500);
    }
    if (parsed.format !== undefined && parsed.format !== VAULT_FILE_FORMAT) {
      throw new AuthRbacError(`Unsupported vault storage format "${String(parsed.format)}"`, 500);
    }
    if (parsed.format !== VAULT_FILE_FORMAT && !Array.isArray(parsed.records)) {
      throw new AuthRbacError('Malformed vault storage format: missing format or records', 500);
    }
    if (parsed.records !== undefined && !Array.isArray(parsed.records)) {
      throw new AuthRbacError('Malformed vault storage format: records must be an array', 500);
    }

    const records = Array.isArray(parsed.records) ? parsed.records : [];
    for (const item of records) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw new AuthRbacError('Malformed vault storage record', 500);
      }
      const cleanTenant = validateIdentifier(item.tenantId, TENANT_ID_RE, 'tenantId');
      const cleanName = validateIdentifier(item.name, SECRET_NAME_RE, 'secret name');
      if (!item.envelope || typeof item.envelope !== 'object' || Array.isArray(item.envelope)) {
        throw new AuthRbacError(`Malformed vault envelope for ${cleanTenant}:${cleanName}`, 500);
      }
      const rawEnv = item.envelope;
      const envelope = {
        v: rawEnv.v,
        alg: rawEnv.alg,
        ...(rawEnv.keyId !== undefined ? { keyId: rawEnv.keyId } : {}),
        ...(rawEnv.kdfSalt !== undefined ? { kdfSalt: rawEnv.kdfSalt } : {}),
        iv: rawEnv.iv,
        tag: rawEnv.tag,
        ct: rawEnv.ct
      };
      const updatedAt = typeof item.updatedAt === 'string' && item.updatedAt.trim()
        ? item.updatedAt
        : new Date().toISOString();
      const maskedPreview = typeof item.maskedPreview === 'string' && item.maskedPreview.trim()
        ? item.maskedPreview
        : '****';

      this.#secrets.set(`${cleanTenant}\u0000${cleanName}`, {
        tenantId: cleanTenant,
        name: cleanName,
        envelope,
        updatedAt,
        maskedPreview
      });
    }
  }

  #persistSecretsMap(secretsMap = this.#secrets) {
    if (!this.#storagePath) {
      return;
    }
    const records = [];
    for (const record of secretsMap.values()) {
      records.push({
        tenantId: record.tenantId,
        name: record.name,
        envelope: { ...record.envelope },
        updatedAt: record.updatedAt,
        maskedPreview: record.maskedPreview
      });
    }
    writeJsonFileAtomically(this.#storagePath, {
      format: VAULT_FILE_FORMAT,
      version: VAULT_FILE_VERSION,
      activeKeyId: this.activeKeyId,
      updatedAt: new Date().toISOString(),
      records
    });
  }

  /**
   * Returns the random per-vault derivation salt hex if passphrase-derived, or null.
   *
   * @returns {string|null}
   */
  get saltHex() {
    return this.#saltHex;
  }

  /**
   * Returns the non-secret 16-hex key identifier of the active primary key.
   *
   * @returns {string}
   */
  get activeKeyId() {
    return this.#primaryKeySpec.keyId;
  }

  /**
   * Returns the number of previous keys currently loaded in the keyring.
   *
   * @returns {number}
   */
  get previousKeysCount() {
    return this.#previousKeySpecs.length;
  }

  /**
   * Returns the resolved disk persistence path, or null if in-memory only.
   *
   * @returns {string|null}
   */
  get storagePath() {
    return this.#storagePath;
  }

  /**
   * Returns true if an envelope is missing, legacy v1, or encrypted under a non-active keyId.
   *
   * @param {object|null|undefined} envelope
   * @returns {boolean}
   */
  needsReencryption(envelope) {
    return !envelope || typeof envelope !== 'object' || envelope.v !== 2 || envelope.keyId !== this.activeKeyId;
  }

  /**
   * Encrypts a secret using the active primary key and AES-256-GCM with fresh 96-bit IV and optional AAD.
   *
   * @param {string} plaintext
   * @param {string|Buffer} [aad='']
   * @param {{ salt?: Buffer|string|null }} [options={}]
   * @returns {{ v: number, alg: string, keyId: string, kdfSalt: string|null, iv: string, tag: string, ct: string }}
   */
  encryptSecret(plaintext, aad = '', options = {}) {
    if (typeof plaintext !== 'string') {
      throw new AuthRbacError('Secret plaintext must be a string', 400);
    }
    if (aad !== undefined && aad !== null && typeof aad !== 'string' && !Buffer.isBuffer(aad)) {
      throw new AuthRbacError('Vault AAD must be a string or Buffer', 400);
    }

    const spec = this.#primaryKeySpec;
    let kdfSaltHex = null;
    let encryptionKey;

    if (spec.kind === 'raw') {
      encryptionKey = spec.rawKey;
    } else {
      if (options && options.salt !== undefined && options.salt !== null) {
        kdfSaltHex = parseVaultSaltBuffer(options.salt).toString('hex');
      } else if (this.#explicitSaltHex) {
        kdfSaltHex = this.#explicitSaltHex;
      } else {
        kdfSaltHex = crypto.randomBytes(SCRYPT_SALT_BYTES).toString('hex');
      }
      encryptionKey = this.#deriveKey(spec, kdfSaltHex);
    }

    const iv = crypto.randomBytes(VAULT_IV_BYTES);
    const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey, iv, {
      authTagLength: VAULT_TAG_BYTES
    });
    const aadBuf = Buffer.isBuffer(aad) ? aad : Buffer.from(String(aad ?? ''), 'utf8');
    cipher.setAAD(aadBuf);

    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      v: 2,
      alg: 'aes-256-gcm',
      keyId: spec.keyId,
      kdfSalt: kdfSaltHex,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ct: encrypted.toString('base64')
    };
  }

  /**
   * Decrypts and authenticates an AES-256-GCM envelope (v1 or v2) across the keyring, enforcing matching AAD.
   *
   * @param {{ v: number, alg: string, keyId?: string, kdfSalt?: string|null, iv: string, tag: string, ct: string }} envelope
   * @param {string|Buffer} [aad='']
   * @returns {string}
   */
  decryptSecret(envelope, aad = '') {
    if (
      !envelope ||
      typeof envelope !== 'object' ||
      Array.isArray(envelope) ||
      (envelope.v !== 1 && envelope.v !== 2) ||
      envelope.alg !== 'aes-256-gcm' ||
      typeof envelope.iv !== 'string' ||
      typeof envelope.tag !== 'string' ||
      typeof envelope.ct !== 'string'
    ) {
      throw new AuthRbacError('Vault decryption failed', 403);
    }

    if (
      !envelope.iv ||
      !envelope.tag ||
      !BASE64_RE.test(envelope.iv) ||
      !BASE64_RE.test(envelope.tag) ||
      !BASE64_RE.test(envelope.ct)
    ) {
      throw new AuthRbacError('Vault decryption failed', 403);
    }

    const iv = Buffer.from(envelope.iv, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');
    const ct = Buffer.from(envelope.ct, 'base64');

    if (
      iv.length !== VAULT_IV_BYTES ||
      tag.length !== VAULT_TAG_BYTES ||
      iv.toString('base64') !== envelope.iv ||
      tag.toString('base64') !== envelope.tag
    ) {
      throw new AuthRbacError('Vault decryption failed', 403);
    }

    const aadBuf = Buffer.isBuffer(aad) ? aad : Buffer.from(String(aad ?? ''), 'utf8');
    const allSpecs = [this.#primaryKeySpec, ...this.#previousKeySpecs];

    if (envelope.v === 1) {
      for (const spec of allSpecs) {
        try {
          const keyBuf = spec.kind === 'raw' ? spec.rawKey : this.#deriveKey(spec, spec.legacySaltHex);
          return this.#tryDecryptAesGcm(keyBuf, iv, tag, ct, aadBuf);
        } catch {
          // Try next key in keyring
        }
      }
      throw new AuthRbacError('Vault decryption failed', 403);
    }

    // v: 2 envelope validation
    if (envelope.keyId !== undefined && envelope.keyId !== null && typeof envelope.keyId !== 'string') {
      throw new AuthRbacError('Vault decryption failed', 403);
    }

    let normalizedKdfSalt = null;
    if (envelope.kdfSalt !== undefined && envelope.kdfSalt !== null) {
      if (
        typeof envelope.kdfSalt !== 'string' ||
        !KDF_SALT_HEX_RE.test(envelope.kdfSalt) ||
        envelope.kdfSalt.length % 2 !== 0
      ) {
        throw new AuthRbacError('Vault decryption failed', 403);
      }
      normalizedKdfSalt = envelope.kdfSalt.toLowerCase();
    }

    const targetKeyId = typeof envelope.keyId === 'string' && envelope.keyId ? envelope.keyId : null;
    const matchedSpecs = targetKeyId ? allSpecs.filter(s => s.keyId === targetKeyId) : [];
    const fallbackSpecs = targetKeyId ? allSpecs.filter(s => s.keyId !== targetKeyId) : allSpecs;
    const orderedSpecs = [...matchedSpecs, ...fallbackSpecs];

    for (const spec of orderedSpecs) {
      if (spec.kind === 'raw' && normalizedKdfSalt !== null) {
        continue;
      }
      if (spec.kind === 'passphrase' && normalizedKdfSalt === null) {
        continue;
      }
      try {
        const keyBuf = spec.kind === 'raw' ? spec.rawKey : this.#deriveKey(spec, normalizedKdfSalt);
        return this.#tryDecryptAesGcm(keyBuf, iv, tag, ct, aadBuf);
      } catch {
        // Try next key in keyring
      }
    }

    throw new AuthRbacError('Vault decryption failed', 403);
  }

  #recordKey(tenantId, name) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanName = validateIdentifier(name, SECRET_NAME_RE, 'secret name');
    return {
      cleanTenant,
      cleanName,
      mapKey: `${cleanTenant}\u0000${cleanName}`,
      aad: `${cleanTenant}:${cleanName}`
    };
  }

  /**
   * Encrypts and stores a tenant-scoped secret.
   *
   * @param {string} tenantId
   * @param {string} name
   * @param {string} value
   * @returns {{ tenantId: string, name: string, updatedAt: string, maskedPreview: string, keyId: string }}
   */
  set(tenantId, name, value) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new AuthRbacError('Secret value must be a non-empty string', 400);
    }
    const { cleanTenant, cleanName, mapKey, aad } = this.#recordKey(tenantId, name);
    const envelope = this.encryptSecret(value, aad);
    const updatedAt = new Date().toISOString();
    const maskedPreview = maskVaultPreview(value);
    const prevRecord = this.#secrets.get(mapKey);

    this.#secrets.set(mapKey, {
      tenantId: cleanTenant,
      name: cleanName,
      envelope,
      updatedAt,
      maskedPreview
    });

    try {
      this.#persistSecretsMap();
    } catch (err) {
      if (prevRecord) {
        this.#secrets.set(mapKey, prevRecord);
      } else {
        this.#secrets.delete(mapKey);
      }
      throw err;
    }

    return { tenantId: cleanTenant, name: cleanName, updatedAt, maskedPreview, keyId: envelope.keyId };
  }

  /**
   * Decrypts and returns a tenant-scoped secret, or null if not found for that tenant.
   *
   * @param {string} tenantId
   * @param {string} name
   * @returns {string|null}
   */
  get(tenantId, name) {
    const { cleanTenant, mapKey, aad } = this.#recordKey(tenantId, name);
    const record = this.#secrets.get(mapKey);
    if (!record) {
      return null;
    }
    if (record.tenantId !== cleanTenant) {
      throw new AuthRbacError('Vault decryption failed', 403);
    }
    return this.decryptSecret(record.envelope, aad);
  }

  /**
   * Deletes a tenant-scoped secret.
   *
   * @param {string} tenantId
   * @param {string} name
   * @returns {boolean}
   */
  delete(tenantId, name) {
    const { mapKey } = this.#recordKey(tenantId, name);
    const prevRecord = this.#secrets.get(mapKey);
    if (!prevRecord) {
      return false;
    }
    this.#secrets.delete(mapKey);
    try {
      this.#persistSecretsMap();
    } catch (err) {
      this.#secrets.set(mapKey, prevRecord);
      throw err;
    }
    return true;
  }

  /**
   * Lists metadata only (`name`, `updatedAt`, `maskedPreview`, `keyId`, `needsRotation`) for a tenant.
   *
   * @param {string} tenantId
   * @returns {Array<{ name: string, updatedAt: string, maskedPreview: string, keyId: string|null, needsRotation: boolean }>}
   */
  listMetadata(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const items = [];
    for (const record of this.#secrets.values()) {
      if (record.tenantId === cleanTenant) {
        items.push({
          name: record.name,
          updatedAt: record.updatedAt,
          maskedPreview: record.maskedPreview,
          keyId: record.envelope?.keyId || null,
          needsRotation: this.needsReencryption(record.envelope)
        });
      }
    }
    return items;
  }

  /**
   * Returns a cloned encrypted envelope record without decrypting plaintext (for DB sync).
   *
   * @param {string} tenantId
   * @param {string} name
   * @returns {{ tenantId: string, name: string, envelope: object, updatedAt: string, maskedPreview: string }|null}
   */
  getEncryptedRecord(tenantId, name) {
    const { mapKey } = this.#recordKey(tenantId, name);
    const record = this.#secrets.get(mapKey);
    if (!record) return null;
    return {
      tenantId: record.tenantId,
      name: record.name,
      envelope: { ...record.envelope },
      updatedAt: record.updatedAt,
      maskedPreview: record.maskedPreview
    };
  }

  /**
   * Hydrates an already-encrypted secret envelope record into the in-memory vault cache
   * without touching disk storage.
   *
   * @param {{ tenantId: string, name: string, envelope: object, updatedAt?: string, maskedPreview?: string }} record
   */
  importEncryptedRecord(record) {
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      throw new AuthRbacError('Vault record must be an object', 400);
    }
    const { cleanTenant, cleanName, mapKey } = this.#recordKey(record.tenantId, record.name);
    if (!record.envelope || typeof record.envelope !== 'object' || Array.isArray(record.envelope)) {
      throw new AuthRbacError('Vault record envelope must be an object', 400);
    }
    this.#secrets.set(mapKey, {
      tenantId: cleanTenant,
      name: cleanName,
      envelope: { ...record.envelope },
      updatedAt: typeof record.updatedAt === 'string' && record.updatedAt ? record.updatedAt : new Date().toISOString(),
      maskedPreview: typeof record.maskedPreview === 'string' && record.maskedPreview ? record.maskedPreview : '****'
    });
  }

  /**
   * Returns rotation readiness and stale secret counts across all tenants or a specific tenant.
   *
   * @param {string|null} [tenantId=null]
   * @returns {{ activeKeyId: string, previousKeysCount: number, persisted: boolean, totalSecrets: number, currentKeyCount: number, staleKeyCount: number, canRetirePreviousKeys: boolean }}
   */
  getRotationStatus(tenantId = null) {
    const cleanTenant = tenantId !== null && tenantId !== undefined
      ? validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId')
      : null;

    let totalSecrets = 0;
    let staleKeyCount = 0;

    for (const record of this.#secrets.values()) {
      if (cleanTenant !== null && record.tenantId !== cleanTenant) {
        continue;
      }
      totalSecrets += 1;
      if (this.needsReencryption(record.envelope)) {
        staleKeyCount += 1;
      }
    }

    return {
      activeKeyId: this.activeKeyId,
      previousKeysCount: this.previousKeysCount,
      persisted: Boolean(this.#storagePath),
      totalSecrets,
      currentKeyCount: totalSecrets - staleKeyCount,
      staleKeyCount,
      canRetirePreviousKeys: staleKeyCount === 0
    };
  }

  /**
   * Stages and atomically re-encrypts stale secrets under the active primary key,
   * preserving undecryptable records intact.
   *
   * @param {{ tenantId?: string|null }} [options={}]
   * @returns {{ activeKeyId: string, rotatedCount: number, alreadyCurrentCount: number, failedCount: number, failedRecords: Array<{ tenantId: string, name: string }>, status: object }}
   */
  reencryptAll({ tenantId = null } = {}) {
    const cleanTenant = tenantId !== null && tenantId !== undefined
      ? validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId')
      : null;

    const stagedSecrets = new Map();
    let rotatedCount = 0;
    let alreadyCurrentCount = 0;
    let failedCount = 0;
    const failedRecords = [];

    for (const [mapKey, record] of this.#secrets.entries()) {
      if (cleanTenant !== null && record.tenantId !== cleanTenant) {
        stagedSecrets.set(mapKey, record);
        continue;
      }

      if (!this.needsReencryption(record.envelope)) {
        alreadyCurrentCount += 1;
        stagedSecrets.set(mapKey, record);
        continue;
      }

      const aad = `${record.tenantId}:${record.name}`;
      try {
        const plaintext = this.decryptSecret(record.envelope, aad);
        const newEnvelope = this.encryptSecret(plaintext, aad);
        stagedSecrets.set(mapKey, {
          tenantId: record.tenantId,
          name: record.name,
          envelope: newEnvelope,
          updatedAt: new Date().toISOString(),
          maskedPreview: record.maskedPreview || maskVaultPreview(plaintext)
        });
        rotatedCount += 1;
      } catch {
        // Never delete or corrupt undecryptable records when an older key is missing.
        stagedSecrets.set(mapKey, record);
        failedCount += 1;
        failedRecords.push({ tenantId: record.tenantId, name: record.name });
      }
    }

    this.#persistSecretsMap(stagedSecrets);
    this.#secrets = stagedSecrets;

    return {
      activeKeyId: this.activeKeyId,
      rotatedCount,
      alreadyCurrentCount,
      failedCount,
      failedRecords,
      status: this.getRotationStatus(cleanTenant)
    };
  }

  /**
   * Validates a new master key, promotes the current primary key into previousKeys,
   * and atomically re-encrypts all records under the new active key.
   *
   * @param {Buffer|string} newMasterKey
   * @returns {{ activeKeyId: string, rotatedCount: number, alreadyCurrentCount: number, failedCount: number, failedRecords: Array<{ tenantId: string, name: string }>, status: object }}
   */
  rotateMasterKey(newMasterKey) {
    if (newMasterKey === undefined || newMasterKey === null || newMasterKey === '') {
      throw new AuthRbacError('Master key required', 500);
    }

    const newPrimarySpec = buildVaultKeySpec(newMasterKey, { label: 'Master key' });
    const oldPrimarySpec = this.#primaryKeySpec;
    const oldPreviousSpecs = [...this.#previousKeySpecs];
    const oldSaltHex = this.#saltHex;
    const oldExplicitSaltHex = this.#explicitSaltHex;

    const nextPrevious = [];
    const seenIds = new Set([newPrimarySpec.keyId]);
    for (const candidate of [oldPrimarySpec, ...oldPreviousSpecs]) {
      if (seenIds.has(candidate.keyId)) continue;
      seenIds.add(candidate.keyId);
      nextPrevious.push(candidate);
    }

    this.#primaryKeySpec = newPrimarySpec;
    this.#previousKeySpecs = nextPrevious;
    this.#explicitSaltHex = null;
    this.#saltHex = newPrimarySpec.kind === 'raw' ? null : newPrimarySpec.legacySaltHex;

    try {
      return this.reencryptAll();
    } catch (err) {
      this.#primaryKeySpec = oldPrimarySpec;
      this.#previousKeySpecs = oldPreviousSpecs;
      this.#saltHex = oldSaltHex;
      this.#explicitSaltHex = oldExplicitSaltHex;
      throw err;
    }
  }
}

/**
 * Loads `system-variables.json`, encrypts plaintext secret variables
 * (`isSecret: true` or category in `password|token|otp_seed`), re-encrypts stale
 * `encryptedValue` entries under `vault.activeKeyId` (with AAD `sysvar:<tenantId>:<name>`),
 * preserves undecryptable entries intact, and atomically writes updates (`0o600`).
 *
 * When `tenantId` is provided (non-null), skips mutating or counting entries whose
 * normalized `tenantId` does not match, leaving other tenants' entries untouched.
 *
 * @param {string} filePath
 * @param {SecretVault} vault
 * @param {{ tenantId?: string|null }} [options={}]
 * @returns {{ totalVariables: number, rotatedCount: number, alreadyCurrentCount: number, failedCount: number, failedVariables: Array<{ tenantId: string, name: string }> }}
 */
export function reencryptPersistedSystemVariablesFile(filePath, vault, options = {}) {
  if (!(vault instanceof SecretVault)) {
    throw new AuthRbacError('SecretVault instance required', 500);
  }
  if (typeof filePath !== 'string' || !filePath.trim() || filePath.includes('\u0000')) {
    throw new AuthRbacError('System variables file path must be a non-empty string', 400);
  }

  const opts = options && typeof options === 'object' ? options : {};
  const scopedTenantId = opts.tenantId !== undefined && opts.tenantId !== null
    ? validateIdentifier(opts.tenantId, TENANT_ID_RE, 'tenantId')
    : null;

  const resolvedPath = path.resolve(filePath.trim());
  const check = assertSafeRegularStorageFile(resolvedPath, {
    maxBytes: MAX_STORAGE_FILE_BYTES,
    allowMissing: true
  });
  if (!check.exists) {
    return {
      totalVariables: 0,
      rotatedCount: 0,
      alreadyCurrentCount: 0,
      failedCount: 0,
      failedVariables: []
    };
  }

  const rawText = fs.readFileSync(resolvedPath, 'utf8');
  if (Buffer.byteLength(rawText, 'utf8') > MAX_STORAGE_FILE_BYTES) {
    throw new AuthRbacError(
      `Storage file ${resolvedPath} exceeds maximum size of ${MAX_STORAGE_FILE_BYTES} bytes`,
      413
    );
  }
  if (rawText.trim() === '') {
    return {
      totalVariables: 0,
      rotatedCount: 0,
      alreadyCurrentCount: 0,
      failedCount: 0,
      failedVariables: []
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new AuthRbacError(`Malformed system variables JSON at ${resolvedPath}: ${err.message}`, 500);
  }

  const isArrayRoot = Array.isArray(parsed);
  const isWrappedArray = !isArrayRoot && parsed && typeof parsed === 'object' && Array.isArray(parsed.variables);
  const isObjectMap = !isArrayRoot && !isWrappedArray && parsed && typeof parsed === 'object';

  if (!isArrayRoot && !isWrappedArray && !isObjectMap) {
    throw new AuthRbacError('Malformed system variables format: expected array or object', 500);
  }

  let totalVariables = 0;
  let rotatedCount = 0;
  let alreadyCurrentCount = 0;
  let failedCount = 0;
  const failedVariables = [];
  let dirty = false;

  const processVariableEntry = (entry, fallbackName = null) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return entry;
    }
    const entryTenantId = typeof entry.tenantId === 'string' && entry.tenantId.trim()
      ? entry.tenantId.trim()
      : 'default';
    if (scopedTenantId !== null && entryTenantId !== scopedTenantId) {
      return entry;
    }

    const safeEntry = cloneSafeObject(entry);
    const rawName = typeof safeEntry.name === 'string' && safeEntry.name.trim()
      ? safeEntry.name.trim()
      : (typeof fallbackName === 'string' && fallbackName.trim() ? fallbackName.trim() : '');
    if (!rawName || FORBIDDEN_OBJECT_KEYS.has(rawName)) {
      return safeEntry;
    }

    totalVariables += 1;
    const tenantId = entryTenantId;
    const aad = `sysvar:${tenantId}:${rawName}`;
    const category = String(safeEntry.category || 'custom').trim().toLowerCase();
    const isSecretEntry = Boolean(safeEntry.isSecret) || SECRET_VAR_CATEGORIES.has(category);
    const hasEncrypted = safeEntry.encryptedValue !== undefined && safeEntry.encryptedValue !== null;

    if (hasEncrypted) {
      if (!vault.needsReencryption(safeEntry.encryptedValue)) {
        alreadyCurrentCount += 1;
        if (
          typeof safeEntry.value === 'string' &&
          safeEntry.value.length > 0 &&
          safeEntry.value !== '[SECRET]' &&
          safeEntry.value !== '[REDACTED]'
        ) {
          safeEntry.value = '[SECRET]';
          safeEntry.isSecret = true;
          safeEntry.hasValue = true;
          dirty = true;
        }
        return safeEntry;
      }

      try {
        const plaintext = vault.decryptSecret(safeEntry.encryptedValue, aad);
        const newEnvelope = vault.encryptSecret(plaintext, aad);
        safeEntry.name = rawName;
        safeEntry.tenantId = tenantId;
        safeEntry.isSecret = true;
        safeEntry.value = '[SECRET]';
        safeEntry.encryptedValue = newEnvelope;
        safeEntry.hasValue = true;
        safeEntry.updatedAt = new Date().toISOString();
        rotatedCount += 1;
        dirty = true;
        return safeEntry;
      } catch {
        // Never delete or overwrite undecryptable variables.
        failedCount += 1;
        failedVariables.push({ tenantId, name: rawName });
        return safeEntry;
      }
    }

    if (isSecretEntry) {
      const rawVal = typeof safeEntry.value === 'string' ? safeEntry.value : '';
      if (rawVal.length > 0 && rawVal !== '[SECRET]' && rawVal !== '[REDACTED]') {
        const newEnvelope = vault.encryptSecret(rawVal, aad);
        safeEntry.name = rawName;
        safeEntry.tenantId = tenantId;
        safeEntry.isSecret = true;
        safeEntry.value = '[SECRET]';
        safeEntry.encryptedValue = newEnvelope;
        safeEntry.hasValue = true;
        safeEntry.updatedAt = new Date().toISOString();
        rotatedCount += 1;
        dirty = true;
        return safeEntry;
      }
    }

    alreadyCurrentCount += 1;
    return safeEntry;
  };

  let outputData;
  if (isArrayRoot) {
    outputData = parsed.map(item => processVariableEntry(item));
  } else if (isWrappedArray) {
    const safeRoot = cloneSafeObject(parsed);
    safeRoot.variables = parsed.variables.map(item => processVariableEntry(item));
    outputData = safeRoot;
  } else {
    const outMap = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (FORBIDDEN_OBJECT_KEYS.has(k)) continue;
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        outMap[k] = processVariableEntry(v, k);
      } else {
        outMap[k] = v;
      }
    }
    outputData = outMap;
  }

  if (dirty) {
    writeJsonFileAtomically(resolvedPath, outputData);
  }

  return {
    totalVariables,
    rotatedCount,
    alreadyCurrentCount,
    failedCount,
    failedVariables
  };
}

/**
 * Multi-tenant RBAC store managing organizations, workspaces, users, API keys,
 * HMAC-SHA256 session tokens, and an append-only hash-chained audit log.
 */
export class AuthRbacStore {
  #orgs = new Map();
  #workspaces = new Map();
  #users = new Map();
  #apiKeys = new Map();
  #rolePolicies = new Map();
  #auditLog = [];
  #revokedTokens = new Map();
  #refreshSessions = new Map();
  #revokedFamilies = new Set();
  #inflightRefreshHashes = new Map();
  #tenantAdminLocks = new Map();
  #cache = null;
  #dbRepos = null;
  #auditWriteChain = Promise.resolve();
  #tokenSecret;
  #defaultTokenTtlMs;
  #defaultRefreshTtlMs;
  #now;

  /**
   * @param {{
   *   tokenSecret?: Buffer|string,
   *   defaultTokenTtlMs?: number,
   *   defaultRefreshTtlMs?: number,
   *   strict?: boolean,
   *   cache?: object|null,
   *   dbRepos?: object|null,
   *   now?: () => number
   * }} [options={}]
   */
  constructor(options = {}) {
    const isProduction = process.env.NODE_ENV === 'production';
    const strict = isProduction ? true : Boolean(options.strict);

    if (options.tokenSecret === undefined || options.tokenSecret === null || options.tokenSecret === '') {
      if (strict) {
        throw new AuthRbacError('Session token signing secret required', 500);
      }
      this.#tokenSecret = crypto.randomBytes(32);
    } else if (Buffer.isBuffer(options.tokenSecret)) {
      if (options.tokenSecret.length < 16) {
        throw new AuthRbacError('tokenSecret Buffer must be at least 16 bytes', 500);
      }
      this.#tokenSecret = Buffer.from(options.tokenSecret);
    } else if (typeof options.tokenSecret === 'string') {
      if (options.tokenSecret.trim().length < 16) {
        throw new AuthRbacError('tokenSecret string must be at least 16 characters', 500);
      }
      this.#tokenSecret = Buffer.from(options.tokenSecret, 'utf8');
    } else {
      throw new AuthRbacError('Invalid tokenSecret', 500);
    }

    const ttl = Number(options.defaultTokenTtlMs ?? 3600_000);
    this.#defaultTokenTtlMs = Number.isFinite(ttl) && ttl > 0 ? ttl : 3600_000;
    const refreshTtl = Number(options.defaultRefreshTtlMs ?? 7 * 86400_000);
    this.#defaultRefreshTtlMs = Number.isFinite(refreshTtl) && refreshTtl > 0 ? refreshTtl : 7 * 86400_000;
    this.#now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.#cache = options.cache || null;
    this.#dbRepos = options.dbRepos || null;
  }

  /**
   * Returns configured default access token TTL in milliseconds.
   *
   * @returns {number}
   */
  get defaultTokenTtlMs() {
    return this.#defaultTokenTtlMs;
  }

  /**
   * Attaches optional CacheManager and PostgreSQL dbRepos after construction.
   *
   * @param {{ cache?: object|null, dbRepos?: object|null }} [layers={}]
   */
  attachPersistence({ cache = undefined, dbRepos = undefined } = {}) {
    if (cache !== undefined) this.#cache = cache;
    if (dbRepos !== undefined) this.#dbRepos = dbRepos;
  }

  async #withTenantAdminLock(tenantId, fn) {
    const prev = this.#tenantAdminLocks.get(tenantId) || Promise.resolve();
    let release;
    const current = new Promise((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => current, () => current);
    this.#tenantAdminLocks.set(tenantId, tail);
    await prev.catch(() => {});
    try {
      return await fn();
    } finally {
      release();
      if (this.#tenantAdminLocks.get(tenantId) === tail) {
        this.#tenantAdminLocks.delete(tenantId);
      }
    }
  }

  #assertNotLastActiveAdminLocal(cleanTenant, cleanUserId) {
    let otherActiveAdmins = 0;
    for (const candidate of this.#users.values()) {
      if (candidate.tenantId !== cleanTenant || candidate.userId === cleanUserId) continue;
      if (isActiveFullAdmin(candidate)) {
        otherActiveAdmins += 1;
      }
    }
    if (otherActiveAdmins < 1) {
      throw new AuthRbacError(
        'Cannot remove users:manage or disable the last active admin in this tenant',
        400,
        'CANNOT_LOCK_OUT_LAST_ADMIN'
      );
    }
  }

  #resolveAndValidateApiKeyPermissions({
    permissions,
    effectiveDefaultPerms,
    callerPermissions = null,
    callerIsScoped = false
  }) {
    const callerSet = buildCallerPermissionSet(callerPermissions);
    if (permissions !== null && permissions !== undefined) {
      const cleanPermissions = validatePermissionList(permissions, { allowWildcard: false });
      const allowedSet = new Set(effectiveDefaultPerms);
      for (const perm of cleanPermissions) {
        if (!allowedSet.has(perm) || (callerSet && !callerSet.has(perm))) {
          throw new AuthRbacError(
            `API key cannot include permission "${perm}" not held by caller or target role`,
            403,
            'PERMISSION_ESCALATION_DENIED'
          );
        }
      }
      return cleanPermissions;
    }

    if (callerSet) {
      const hasExcessPerm = effectiveDefaultPerms.some(p => !callerSet.has(p));
      if (callerIsScoped === true || hasExcessPerm) {
        return effectiveDefaultPerms.filter(p => callerSet.has(p)).sort();
      }
    }
    return null;
  }

  #requireOrg(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const org = this.#orgs.get(cleanTenant);
    if (!org) {
      throw new AuthRbacError(`Organization "${cleanTenant}" not found`, 404);
    }
    return org;
  }

  async #requireOrgAsync(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    let org = this.#orgs.get(cleanTenant);
    if (!org && this.#dbRepos?.tenants?.getTenant) {
      const dbTenant = await this.#dbRepos.tenants.getTenant(cleanTenant).catch(() => null);
      if (dbTenant?.tenantId) {
        org = {
          tenantId: dbTenant.tenantId,
          name: dbTenant.name || dbTenant.tenantId,
          metadata: dbTenant.metadata || {},
          createdAt: dbTenant.createdAt || new Date(this.#now()).toISOString()
        };
        this.#orgs.set(cleanTenant, org);
      }
    }
    if (!org) {
      throw new AuthRbacError(`Organization "${cleanTenant}" not found`, 404);
    }
    return org;
  }

  #getRolePolicyOverride(tenantId, role) {
    if (role === 'admin') return null;
    const policy = this.#rolePolicies.get(`${tenantId}\u0000${role}`);
    return policy && Array.isArray(policy.permissions) ? [...policy.permissions] : null;
  }

  #formatSanitizedUser(user) {
    const allowPermissions = Array.isArray(user.allowPermissions) ? [...user.allowPermissions] : [];
    const denyPermissions = Array.isArray(user.denyPermissions) ? [...user.denyPermissions] : [];
    const rolePolicyPermissions = this.#getRolePolicyOverride(user.tenantId, user.role);
    const effectivePermissions = resolveEffectivePermissions({
      role: user.role,
      rolePolicyPermissions,
      allowPermissions,
      denyPermissions
    });
    return {
      userId: user.userId,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
      disabled: Boolean(user.disabled),
      allowPermissions,
      denyPermissions,
      effectivePermissions,
      createdAt: user.createdAt
    };
  }

  /**
   * Returns effective permissions for a role within a tenant (factory default or custom override).
   *
   * @param {string} tenantId
   * @param {string} role
   * @returns {string[]}
   */
  getRolePermissions(tenantId, role) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanRole = validateRole(role);
    if (cleanRole === 'admin') {
      return [...VALID_PERMISSIONS].sort();
    }
    const override = this.#getRolePolicyOverride(cleanTenant, cleanRole);
    return resolveEffectivePermissions({
      role: cleanRole,
      rolePolicyPermissions: override
    });
  }

  /**
   * Lists all roles and their effective policies for a tenant (merging factory defaults and overrides).
   *
   * @param {string} tenantId
   * @returns {Array<{ tenantId: string, role: string, editable: boolean, customized: boolean, permissions: string[], defaultPermissions: string[], updatedBy: string|null, updatedAt: string|null }>}
   */
  listTenantRolePolicies(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    return ROLES.map((role) => {
      const stored = role === 'admin' ? null : (this.#rolePolicies.get(`${cleanTenant}\u0000${role}`) || null);
      const customized = Boolean(stored);
      const defaultPermissions = role === 'admin'
        ? [...VALID_PERMISSIONS].sort()
        : [...(ROLE_PERMISSIONS[role] || [])].sort();
      const permissions = customized
        ? resolveEffectivePermissions({ role, rolePolicyPermissions: stored.permissions })
        : defaultPermissions;
      return {
        tenantId: cleanTenant,
        role,
        editable: EDITABLE_ROLES.includes(role),
        customized,
        permissions,
        defaultPermissions,
        updatedBy: stored?.updatedBy ?? null,
        updatedAt: stored?.updatedAt ?? null
      };
    });
  }

  /**
   * Async variant refreshing tenant role policies from PostgreSQL when attached.
   *
   * @param {string} tenantId
   * @returns {Promise<Array<object>>}
   */
  async listTenantRolePoliciesAsync(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    if (this.#dbRepos?.rolePolicies?.listRolePolicies) {
      const dbPolicies = await this.#dbRepos.rolePolicies.listRolePolicies(cleanTenant);
      for (const role of EDITABLE_ROLES) {
        this.#rolePolicies.delete(`${cleanTenant}\u0000${role}`);
      }
      for (const p of dbPolicies || []) {
        if (!p?.role || !EDITABLE_ROLES.includes(p.role)) continue;
        const cleanPerms = sanitizePermissionSetValues(p.permissions, { allowWildcard: false }).sort();
        this.#rolePolicies.set(`${cleanTenant}\u0000${p.role}`, {
          tenantId: cleanTenant,
          role: p.role,
          permissions: cleanPerms,
          updatedBy: p.updatedBy ?? null,
          updatedAt: p.updatedAt ?? null
        });
      }
    }
    return this.listTenantRolePolicies(cleanTenant);
  }

  /**
   * Authoritatively resolves a single tenant role policy override from PostgreSQL (or local cache).
   *
   * @param {string} tenantId
   * @param {string} role
   * @returns {Promise<string[]|null>}
   */
  async resolveLiveRolePolicyAsync(tenantId, role) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanRole = validateRole(role);
    if (cleanRole === 'admin') {
      return null;
    }
    const key = `${cleanTenant}\u0000${cleanRole}`;
    if (this.#dbRepos?.rolePolicies?.getRolePolicy) {
      const dbPolicy = await this.#dbRepos.rolePolicies.getRolePolicy(cleanTenant, cleanRole);
      if (dbPolicy && Array.isArray(dbPolicy.permissions)) {
        const cleanPerms = sanitizePermissionSetValues(dbPolicy.permissions, { allowWildcard: false }).sort();
        this.#rolePolicies.set(key, {
          tenantId: cleanTenant,
          role: cleanRole,
          permissions: cleanPerms,
          updatedBy: dbPolicy.updatedBy ?? null,
          updatedAt: dbPolicy.updatedAt ?? null
        });
        return [...cleanPerms];
      }
      this.#rolePolicies.delete(key);
      return null;
    }
    return this.#getRolePolicyOverride(cleanTenant, cleanRole);
  }

  /**
   * Updates a tenant's customizable role policy (`analyst`, `viewer`, or `runner`) and persists to PostgreSQL.
   *
   * @param {{ tenantId: string, role: string, permissions: string[], updatedBy?: string|null, actorRole?: string|null }} params
   * @returns {Promise<object>}
   */
  async setRolePermissionsPersisted({
    tenantId,
    role,
    permissions,
    updatedBy = null,
    actorRole = null,
    callerRole = undefined,
    callerPermissions = null
  } = {}) {
    const org = await this.#requireOrgAsync(tenantId);
    const cleanRole = validateRole(role);
    if (!EDITABLE_ROLES.includes(cleanRole)) {
      throw new AuthRbacError(
        `Role "${cleanRole}" cannot be modified; editable roles: ${EDITABLE_ROLES.join(', ')}`,
        400,
        'ADMIN_ROLE_LOCKED'
      );
    }
    const cleanPerms = validatePermissionList(permissions, { allowWildcard: false });

    const effectiveCallerRole = callerRole !== undefined ? callerRole : actorRole;
    const callerSet = buildCallerPermissionSet(callerPermissions);
    if (callerSet !== null) {
      if (!hasAllPermissions(callerSet, cleanPerms)) {
        throw new AuthRbacError(
          'Cannot grant permissions not held by caller',
          403,
          'PERMISSION_ESCALATION_DENIED'
        );
      }
      if (cleanRole === effectiveCallerRole && (effectiveCallerRole !== 'admin' || !callerSet.has('admin:manage'))) {
        const currentPolicy = await this.resolveLiveRolePolicyAsync(org.tenantId, cleanRole);
        const currentRolePerms = new Set(
          resolveEffectivePermissions({
            role: cleanRole,
            rolePolicyPermissions: currentPolicy
          })
        );
        if (cleanPerms.some(p => !currentRolePerms.has(p) || !callerSet.has(p))) {
          throw new AuthRbacError(
            'Non-admin caller cannot add permissions to their own role policy',
            403,
            'PERMISSION_ESCALATION_DENIED'
          );
        }
      }
    }

    const cleanUpdatedBy = updatedBy ? String(updatedBy).trim().slice(0, 256) : null;
    let updatedAt = new Date(this.#now()).toISOString();

    if (this.#dbRepos?.rolePolicies?.upsertRolePolicy) {
      if (this.#dbRepos.tenants?.getTenant && this.#dbRepos.tenants?.upsertTenant) {
        const existingTenant = await this.#dbRepos.tenants.getTenant(org.tenantId).catch(() => null);
        if (!existingTenant) {
          await this.#dbRepos.tenants.upsertTenant({
            tenantId: org.tenantId,
            name: org.name,
            metadata: org.metadata || {}
          });
        }
      }
      const persisted = await this.#dbRepos.rolePolicies.upsertRolePolicy({
        tenantId: org.tenantId,
        role: cleanRole,
        permissions: cleanPerms,
        updatedBy: cleanUpdatedBy
      });
      if (persisted?.updatedAt) {
        updatedAt = persisted.updatedAt;
      }
    }

    this.#rolePolicies.set(`${org.tenantId}\u0000${cleanRole}`, {
      tenantId: org.tenantId,
      role: cleanRole,
      permissions: [...cleanPerms],
      updatedBy: cleanUpdatedBy,
      updatedAt
    });

    this.recordAudit({
      tenantId: org.tenantId,
      actorId: cleanUpdatedBy,
      actorRole: actorRole || null,
      action: 'role.policy.updated',
      resource: `role:${cleanRole}`,
      outcome: 'allowed',
      statusCode: 200,
      details: { role: cleanRole, permissions: cleanPerms }
    });

    return {
      tenantId: org.tenantId,
      role: cleanRole,
      editable: true,
      customized: true,
      permissions: [...cleanPerms],
      defaultPermissions: [...(ROLE_PERMISSIONS[cleanRole] || [])].sort(),
      updatedBy: cleanUpdatedBy,
      updatedAt
    };
  }

  /**
   * Resets a tenant's role policy back to factory defaults and removes any DB override.
   *
   * @param {{ tenantId: string, role: string, updatedBy?: string|null, actorRole?: string|null }} params
   * @returns {Promise<object>}
   */
  async resetRolePermissionsPersisted({
    tenantId,
    role,
    updatedBy = null,
    actorRole = null,
    callerRole = undefined,
    callerPermissions = null
  } = {}) {
    const org = await this.#requireOrgAsync(tenantId);
    const cleanRole = validateRole(role);
    if (!EDITABLE_ROLES.includes(cleanRole)) {
      throw new AuthRbacError(
        `Role "${cleanRole}" cannot be modified; editable roles: ${EDITABLE_ROLES.join(', ')}`,
        400,
        'ADMIN_ROLE_LOCKED'
      );
    }
    const defaultPermissions = [...(ROLE_PERMISSIONS[cleanRole] || [])].sort();
    const callerSet = buildCallerPermissionSet(callerPermissions);
    if (callerSet !== null && !hasAllPermissions(callerSet, defaultPermissions)) {
      throw new AuthRbacError(
        `Cannot reset role "${cleanRole}" to factory defaults containing permissions not held by caller`,
        403,
        'PERMISSION_ESCALATION_DENIED'
      );
    }
    const cleanUpdatedBy = updatedBy ? String(updatedBy).trim().slice(0, 256) : null;

    if (this.#dbRepos?.rolePolicies?.deleteRolePolicy) {
      await this.#dbRepos.rolePolicies.deleteRolePolicy(org.tenantId, cleanRole);
    }

    this.#rolePolicies.delete(`${org.tenantId}\u0000${cleanRole}`);

    this.recordAudit({
      tenantId: org.tenantId,
      actorId: cleanUpdatedBy,
      actorRole: actorRole || null,
      action: 'role.policy.reset',
      resource: `role:${cleanRole}`,
      outcome: 'allowed',
      statusCode: 200,
      details: { role: cleanRole, permissions: defaultPermissions }
    });

    return {
      tenantId: org.tenantId,
      role: cleanRole,
      editable: true,
      customized: false,
      permissions: defaultPermissions,
      defaultPermissions: [...defaultPermissions],
      updatedBy: cleanUpdatedBy,
      updatedAt: new Date(this.#now()).toISOString()
    };
  }

  /**
   * Returns a frozen deep-copy of the audit log entries.
   *
   * @returns {readonly object[]}
   */
  get auditLog() {
    return this.getAuditLog({ limit: Number.MAX_SAFE_INTEGER });
  }

  /**
   * Appends a tamper-evident SHA-256 hash-chained entry to the audit log.
   *
   * @param {object} event
   * @returns {object}
   */
  recordAudit({
    tenantId = null,
    actorId = null,
    actorRole = null,
    action,
    resource = null,
    outcome = 'allowed',
    statusCode = 200,
    details = null
  } = {}) {
    const cleanAction = typeof action === 'string' && action.trim() ? action.trim() : 'unknown';
    const seq = this.#auditLog.length + 1;
    const prevHash = seq === 1 ? GENESIS_HASH : this.#auditLog[this.#auditLog.length - 1].entryHash;
    const timestamp = new Date(this.#now()).toISOString();

    const body = {
      seq,
      timestamp,
      tenantId: tenantId ? String(tenantId) : null,
      actorId: actorId ? String(actorId) : null,
      actorRole: actorRole ? String(actorRole) : null,
      action: cleanAction,
      resource: resource ? String(resource) : null,
      outcome: String(outcome || 'allowed'),
      statusCode: Number.isInteger(statusCode) ? statusCode : 200,
      details: details && typeof details === 'object' ? JSON.parse(JSON.stringify(details)) : details ?? null,
      prevHash
    };

    const entryHash = crypto
      .createHash('sha256')
      .update(canonicalJson(body), 'utf8')
      .digest('hex');

    const frozenEntry = deepFreezeClone({ ...body, entryHash });
    this.#auditLog.push(frozenEntry);
    if (this.#dbRepos?.audit?.appendAudit) {
      this.#auditWriteChain = this.#auditWriteChain
        .then(() =>
          this.#dbRepos.audit.appendAudit({
            timestamp: body.timestamp,
            tenantId: body.tenantId,
            actorId: body.actorId,
            actorRole: body.actorRole,
            action: body.action,
            resource: body.resource,
            outcome: body.outcome,
            statusCode: body.statusCode,
            details: body.details
          })
        )
        .catch(() => {});
    }
    return frozenEntry;
  }

  /**
   * Returns audit log entries, optionally filtered by tenantId.
   *
   * @param {{ tenantId?: string|null, limit?: number }} [options={}]
   * @returns {object[]}
   */
  getAuditLog({ tenantId = null, limit = 100 } = {}) {
    const filtered = tenantId
      ? this.#auditLog.filter(entry => entry.tenantId === tenantId)
      : this.#auditLog;
    const maxCount = Number.isFinite(Number(limit)) && Number(limit) > 0 ? Math.floor(Number(limit)) : 100;
    return filtered.slice(-maxCount).map(entry => JSON.parse(JSON.stringify(entry)));
  }

  /**
   * Verifies the entire SHA-256 hash chain (`prevHash -> entryHash`) for tamper evidence.
   *
   * @param {object[]|null} [entries=null]
   * @returns {{ valid: boolean, entriesChecked: number, brokenAtIndex?: number, reason?: string }}
   */
  verifyAuditLogIntegrity(entries = null) {
    const list = Array.isArray(entries) ? entries : this.#auditLog;
    let expectedPrevHash = GENESIS_HASH;

    for (let i = 0; i < list.length; i += 1) {
      const entry = list[i];
      if (!entry || typeof entry !== 'object') {
        return { valid: false, entriesChecked: i, brokenAtIndex: i, reason: 'Malformed audit entry' };
      }
      if (entry.seq !== i + 1) {
        return { valid: false, entriesChecked: i, brokenAtIndex: i, reason: 'Sequence mismatch' };
      }
      if (entry.prevHash !== expectedPrevHash) {
        return { valid: false, entriesChecked: i, brokenAtIndex: i, reason: 'prevHash mismatch' };
      }

      const { entryHash, ...body } = entry;
      if (typeof entryHash !== 'string' || !/^[0-9a-f]{64}$/i.test(entryHash)) {
        return { valid: false, entriesChecked: i, brokenAtIndex: i, reason: 'Invalid entryHash format' };
      }

      const recomputed = crypto
        .createHash('sha256')
        .update(canonicalJson(body), 'utf8')
        .digest();
      const storedBuf = Buffer.from(entryHash, 'hex');

      if (recomputed.length !== storedBuf.length || !crypto.timingSafeEqual(recomputed, storedBuf)) {
        return { valid: false, entriesChecked: i, brokenAtIndex: i, reason: 'entryHash tamper detected' };
      }
      expectedPrevHash = entryHash;
    }

    return { valid: true, entriesChecked: list.length };
  }

  /**
   * Creates a tenant organization.
   *
   * @param {{ tenantId: string, name?: string, metadata?: object }} params
   * @returns {{ tenantId: string, name: string, createdAt: string, metadata: object }}
   */
  createOrg({ tenantId, name = '', metadata = {} } = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    if (this.#orgs.has(cleanTenant)) {
      throw new AuthRbacError(`Organization "${cleanTenant}" already exists`, 409);
    }

    const org = {
      tenantId: cleanTenant,
      name: String(name || cleanTenant).trim(),
      metadata: metadata && typeof metadata === 'object' ? JSON.parse(JSON.stringify(metadata)) : {},
      createdAt: new Date(this.#now()).toISOString()
    };
    this.#orgs.set(cleanTenant, org);
    this.recordAudit({
      tenantId: cleanTenant,
      action: 'org.created',
      resource: `org:${cleanTenant}`,
      outcome: 'allowed',
      statusCode: 201
    });
    if (this.#dbRepos?.tenants?.upsertTenant) {
      Promise.resolve(
        this.#dbRepos.tenants.upsertTenant({
          tenantId: org.tenantId,
          name: org.name,
          metadata: org.metadata
        })
      ).catch(() => {});
    }
    return JSON.parse(JSON.stringify(org));
  }

  /**
   * Creates or ensures a tenant organization and awaits DB persistence when active.
   *
   * @param {{ tenantId: string, name?: string, metadata?: object }} params
   * @returns {Promise<object>}
   */
  async createOrgPersisted({ tenantId, name = '', metadata = {} } = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    let org = this.getOrg(cleanTenant);
    if (!org) {
      const cleanName = String(name || cleanTenant).trim();
      const cleanMeta = metadata && typeof metadata === 'object' ? JSON.parse(JSON.stringify(metadata)) : {};
      org = {
        tenantId: cleanTenant,
        name: cleanName,
        metadata: cleanMeta,
        createdAt: new Date(this.#now()).toISOString()
      };
      this.#orgs.set(cleanTenant, org);
      if (this.#dbRepos?.tenants?.upsertTenant) {
        const persisted = await this.#dbRepos.tenants.upsertTenant({
          tenantId: cleanTenant,
          name: cleanName,
          metadata: cleanMeta
        });
        if (persisted) org = persisted;
      }
      this.recordAudit({
        tenantId: cleanTenant,
        action: 'org.created',
        resource: `org:${cleanTenant}`,
        outcome: 'allowed',
        statusCode: 201
      });
    }
    return JSON.parse(JSON.stringify(org));
  }

  getOrg(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const org = this.#orgs.get(cleanTenant);
    return org ? JSON.parse(JSON.stringify(org)) : null;
  }

  listOrgs() {
    return Array.from(this.#orgs.values()).map(org => JSON.parse(JSON.stringify(org)));
  }

  /**
   * Creates a workspace scoped to a tenant organization.
   *
   * @param {{ workspaceId: string, tenantId: string, name?: string }} params
   * @returns {{ workspaceId: string, tenantId: string, name: string, createdAt: string }}
   */
  createWorkspace({ workspaceId, tenantId, name = '' } = {}) {
    const org = this.#requireOrg(tenantId);
    const cleanWsId = validateIdentifier(workspaceId, RESOURCE_ID_RE, 'workspaceId');
    const key = `${org.tenantId}\u0000${cleanWsId}`;
    if (this.#workspaces.has(key)) {
      throw new AuthRbacError(`Workspace "${cleanWsId}" already exists in tenant "${org.tenantId}"`, 409);
    }

    const ws = {
      workspaceId: cleanWsId,
      tenantId: org.tenantId,
      name: String(name || cleanWsId).trim(),
      createdAt: new Date(this.#now()).toISOString()
    };
    this.#workspaces.set(key, ws);
    this.recordAudit({
      tenantId: org.tenantId,
      action: 'workspace.created',
      resource: `workspace:${cleanWsId}`,
      outcome: 'allowed',
      statusCode: 201
    });
    return JSON.parse(JSON.stringify(ws));
  }

  getWorkspace(tenantId, workspaceId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanWsId = validateIdentifier(workspaceId, RESOURCE_ID_RE, 'workspaceId');
    const ws = this.#workspaces.get(`${cleanTenant}\u0000${cleanWsId}`);
    return ws ? JSON.parse(JSON.stringify(ws)) : null;
  }

  listWorkspaces(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const out = [];
    for (const ws of this.#workspaces.values()) {
      if (ws.tenantId === cleanTenant) {
        out.push(JSON.parse(JSON.stringify(ws)));
      }
    }
    return out;
  }

  /**
   * Creates a user scoped to a tenant organization and role.
   *
   * @param {{ userId?: string, tenantId: string, email?: string, password?: string, role?: string, allowPermissions?: string[], denyPermissions?: string[] }} params
   * @returns {{ userId: string, tenantId: string, email: string|null, role: string, disabled: boolean, allowPermissions: string[], denyPermissions: string[], effectivePermissions: string[], createdAt: string }}
   */
  createUser({
    userId,
    tenantId,
    email = null,
    password,
    role = 'viewer',
    allowPermissions = [],
    denyPermissions = []
  } = {}) {
    const org = this.#requireOrg(tenantId);
    const cleanRole = validateRole(role);
    const cleanAllow = allowPermissions === undefined
      ? []
      : validatePermissionList(allowPermissions, { allowWildcard: false });
    const cleanDeny = denyPermissions === undefined
      ? []
      : validatePermissionList(denyPermissions, { allowWildcard: false });
    const cleanUserId = userId
      ? validateIdentifier(userId, RESOURCE_ID_RE, 'userId')
      : `usr_${crypto.randomBytes(12).toString('hex')}`;
    const mapKey = `${org.tenantId}\u0000${cleanUserId}`;

    if (this.#users.has(mapKey)) {
      throw new AuthRbacError(`User "${cleanUserId}" already exists in tenant "${org.tenantId}"`, 409);
    }

    const cleanEmail = email ? String(email).trim().toLowerCase() : null;
    if (cleanEmail) {
      for (const existing of this.#users.values()) {
        if (existing.tenantId === org.tenantId && existing.email === cleanEmail) {
          throw new AuthRbacError(`User email already exists in tenant "${org.tenantId}"`, 409);
        }
      }
    }

    const passwordHash = password !== undefined ? hashPassword(password) : null;
    const user = {
      userId: cleanUserId,
      tenantId: org.tenantId,
      email: cleanEmail,
      role: cleanRole,
      passwordHash,
      disabled: false,
      allowPermissions: cleanAllow,
      denyPermissions: cleanDeny,
      createdAt: new Date(this.#now()).toISOString()
    };
    this.#users.set(mapKey, user);
    if (this.#dbRepos?.users?.createUser) {
      Promise.resolve(
        this.#dbRepos.users.createUser({
          tenantId: user.tenantId,
          userId: user.userId,
          email: user.email,
          role: user.role,
          passwordHash: user.passwordHash,
          disabled: user.disabled,
          allowPermissions: user.allowPermissions,
          denyPermissions: user.denyPermissions
        })
      ).catch(() => {});
    }
    this.recordAudit({
      tenantId: org.tenantId,
      actorId: cleanUserId,
      actorRole: cleanRole,
      action: 'user.created',
      resource: `user:${cleanUserId}`,
      outcome: 'allowed',
      statusCode: 201
    });

    return this.#formatSanitizedUser(user);
  }

  /**
   * Creates a user and awaits PostgreSQL persistence when dbRepos is active.
   *
   * @param {{ userId?: string, tenantId: string, email?: string, password?: string, role?: string, allowPermissions?: string[], denyPermissions?: string[] }} params
   * @returns {Promise<{ userId: string, tenantId: string, email: string|null, role: string, disabled: boolean, allowPermissions: string[], denyPermissions: string[], effectivePermissions: string[], createdAt: string }>}
   */
  async createUserPersisted({
    userId,
    tenantId,
    email = null,
    password,
    role = 'viewer',
    allowPermissions = [],
    denyPermissions = [],
    callerRole = null,
    callerPermissions = null
  } = {}) {
    const org = await this.#requireOrgAsync(tenantId);
    const cleanRole = validateRole(role);
    const cleanAllow = allowPermissions === undefined
      ? []
      : validatePermissionList(allowPermissions, { allowWildcard: false });
    const cleanDeny = denyPermissions === undefined
      ? []
      : validatePermissionList(denyPermissions, { allowWildcard: false });

    const callerSet = buildCallerPermissionSet(callerPermissions);
    if (callerSet !== null) {
      if (cleanRole === 'admin' && (!callerHasSuperAdmin(callerRole, callerSet) || !hasAllPermissions(callerSet, VALID_PERMISSIONS))) {
        throw new AuthRbacError(
          'Creating an admin user requires full super-admin permissions',
          403,
          'PERMISSION_ESCALATION_DENIED'
        );
      }
      const rolePolicyPermissions = await this.resolveLiveRolePolicyAsync(org.tenantId, cleanRole);
      const effectivePerms = resolveEffectivePermissions({
        role: cleanRole,
        rolePolicyPermissions,
        allowPermissions: cleanAllow,
        denyPermissions: cleanDeny
      });
      if (!hasAllPermissions(callerSet, cleanAllow) || !hasAllPermissions(callerSet, effectivePerms)) {
        throw new AuthRbacError(
          'Cannot create user with permissions not held by caller',
          403,
          'PERMISSION_ESCALATION_DENIED'
        );
      }
    }

    const cleanUserId = userId
      ? validateIdentifier(userId, RESOURCE_ID_RE, 'userId')
      : `usr_${crypto.randomBytes(12).toString('hex')}`;
    const mapKey = `${org.tenantId}\u0000${cleanUserId}`;

    if (this.#users.has(mapKey)) {
      throw new AuthRbacError(`User "${cleanUserId}" already exists in tenant "${org.tenantId}"`, 409);
    }

    const cleanEmail = email ? String(email).trim().toLowerCase() : null;
    if (cleanEmail) {
      for (const existing of this.#users.values()) {
        if (existing.tenantId === org.tenantId && existing.email === cleanEmail) {
          throw new AuthRbacError(`User email already exists in tenant "${org.tenantId}"`, 409);
        }
      }
    }

    const passwordHash = password !== undefined ? hashPassword(password) : null;
    const user = {
      userId: cleanUserId,
      tenantId: org.tenantId,
      email: cleanEmail,
      role: cleanRole,
      passwordHash,
      disabled: false,
      allowPermissions: cleanAllow,
      denyPermissions: cleanDeny,
      createdAt: new Date(this.#now()).toISOString()
    };

    if (this.#dbRepos?.users?.createUser) {
      if (this.#dbRepos.tenants?.upsertTenant) {
        const existingTenant = await this.#dbRepos.tenants.getTenant(org.tenantId).catch(() => null);
        if (!existingTenant) {
          await this.#dbRepos.tenants.upsertTenant({
            tenantId: org.tenantId,
            name: org.name,
            metadata: org.metadata || {}
          });
        }
      }
      const created = await this.#dbRepos.users.createUser({
        tenantId: user.tenantId,
        userId: user.userId,
        email: user.email,
        role: user.role,
        passwordHash: user.passwordHash,
        disabled: user.disabled,
        allowPermissions: user.allowPermissions,
        denyPermissions: user.denyPermissions
      });
      if (created?.createdAt) {
        user.createdAt = created.createdAt;
      }
    }

    this.#users.set(mapKey, user);
    this.recordAudit({
      tenantId: org.tenantId,
      actorId: cleanUserId,
      actorRole: cleanRole,
      action: 'user.created',
      resource: `user:${cleanUserId}`,
      outcome: 'allowed',
      statusCode: 201
    });

    return this.#formatSanitizedUser(user);
  }

  /**
   * Enables or disables a user account and revokes active refresh sessions when disabled.
   *
   * @param {string} tenantId
   * @param {string} userId
   * @param {boolean} disabled
   * @returns {{ userId: string, tenantId: string, email: string|null, role: string, disabled: boolean, createdAt: string }}
   */
  setUserDisabled(tenantId, userId, disabled) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    if (typeof disabled !== 'boolean') {
      throw new AuthRbacError('disabled must be a boolean', 400, 'INVALID_DISABLED_FLAG');
    }
    const user = this.#users.get(`${cleanTenant}\u0000${cleanUserId}`);
    if (!user) {
      throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${cleanTenant}"`, 404);
    }

    if (disabled === true && isActiveFullAdmin(user)) {
      this.#assertNotLastActiveAdminLocal(cleanTenant, cleanUserId);
    }

    const nextDisabled = disabled;
    user.disabled = nextDisabled;

    if (nextDisabled) {
      const nowIso = new Date(this.#now()).toISOString();
      for (const sess of this.#refreshSessions.values()) {
        if (sess.tenantId === cleanTenant && sess.userId === cleanUserId && !sess.revokedAtMs) {
          sess.revokedAtMs = this.#now();
          sess.revokedAt = nowIso;
          this.#revokedFamilies.add(sess.familyId);
        }
      }
      if (this.#dbRepos?.sessions?.revokeUserSessions) {
        Promise.resolve(this.#dbRepos.sessions.revokeUserSessions(cleanTenant, cleanUserId)).catch(() => {});
      }
    }

    if (this.#dbRepos?.users?.updateUser) {
      Promise.resolve(this.#dbRepos.users.updateUser(cleanTenant, cleanUserId, { disabled: nextDisabled })).catch(() => {});
    }

    this.recordAudit({
      tenantId: cleanTenant,
      actorId: cleanUserId,
      actorRole: user.role,
      action: nextDisabled ? 'user.disabled' : 'user.enabled',
      resource: `user:${cleanUserId}`,
      outcome: 'allowed',
      statusCode: 200
    });

    return this.#formatSanitizedUser(user);
  }

  /**
   * Updates a user's RBAC role within a tenant.
   *
   * @param {string} tenantId
   * @param {string} userId
   * @param {string} role
   * @returns {object}
   */
  updateUserRole(tenantId, userId, role) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    const cleanRole = validateRole(role);
    const user = this.#users.get(`${cleanTenant}\u0000${cleanUserId}`);
    if (!user) {
      throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${cleanTenant}"`, 404);
    }

    if (cleanRole !== 'admin' && isActiveFullAdmin(user)) {
      this.#assertNotLastActiveAdminLocal(cleanTenant, cleanUserId);
    }

    const previousRole = user.role;
    user.role = cleanRole;

    if (this.#dbRepos?.users?.updateUser) {
      Promise.resolve(this.#dbRepos.users.updateUser(cleanTenant, cleanUserId, { role: cleanRole })).catch(() => {});
    }

    this.recordAudit({
      tenantId: cleanTenant,
      actorId: cleanUserId,
      actorRole: cleanRole,
      action: 'user.role_updated',
      resource: `user:${cleanUserId}`,
      outcome: 'allowed',
      statusCode: 200,
      details: { previousRole, newRole: cleanRole }
    });

    return this.#formatSanitizedUser(user);
  }

  #syncLocalUserFromDb(dbUser) {
    if (!dbUser || !dbUser.tenantId || !dbUser.userId) return null;
    const mapKey = `${dbUser.tenantId}\u0000${dbUser.userId}`;
    const existing = this.#users.get(mapKey);
    const allowPermissions = Array.isArray(dbUser.allowPermissions)
      ? sanitizePermissionSetValues(dbUser.allowPermissions, { allowWildcard: false }).sort()
      : (Array.isArray(existing?.allowPermissions) ? [...existing.allowPermissions] : []);
    const denyPermissions = Array.isArray(dbUser.denyPermissions)
      ? sanitizePermissionSetValues(dbUser.denyPermissions, { allowWildcard: false }).sort()
      : (Array.isArray(existing?.denyPermissions) ? [...existing.denyPermissions] : []);
    const synced = {
      userId: dbUser.userId,
      tenantId: dbUser.tenantId,
      email: dbUser.email !== undefined ? (dbUser.email ?? null) : (existing?.email ?? null),
      role: dbUser.role || existing?.role || 'viewer',
      passwordHash: dbUser.passwordHash !== undefined ? dbUser.passwordHash : (existing?.passwordHash ?? null),
      disabled: Boolean(dbUser.disabled),
      allowPermissions,
      denyPermissions,
      createdAt: dbUser.createdAt || existing?.createdAt || new Date(this.#now()).toISOString()
    };
    this.#users.set(mapKey, synced);
    return synced;
  }

  /**
   * Persisted wrapper updating user role, disabled state, and allow/deny permission overrides
   * in PostgreSQL, with Last-Admin Lockout Protection.
   *
   * @param {string} tenantId
   * @param {string} userId
   * @param {{ role?: string, disabled?: boolean, allowPermissions?: string[], denyPermissions?: string[] }} [patch={}]
   * @returns {Promise<object>}
   */
  async updateUserPersisted(tenantId, userId, patch = {}, callerContext = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');

    return this.#withTenantAdminLock(cleanTenant, async () => {
      const mapKey = `${cleanTenant}\u0000${cleanUserId}`;

      let user = this.#users.get(mapKey) || null;
      if (this.#dbRepos?.users?.getUser) {
        let dbUser;
        try {
          dbUser = await this.#dbRepos.users.getUser(cleanTenant, cleanUserId);
        } catch (err) {
          if (err instanceof AuthRbacError) throw err;
          throw new AuthRbacError('User store unavailable', 503, 'AUTH_STORE_UNAVAILABLE');
        }
        if (dbUser) {
          user = this.#syncLocalUserFromDb(dbUser);
        } else {
          this.#users.delete(mapKey);
          user = null;
        }
      }
      if (!user) {
        throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${cleanTenant}"`, 404);
      }

      const safePatch = patch && typeof patch === 'object' ? patch : {};
      const hasRole = safePatch.role !== undefined;
      const hasDisabled = safePatch.disabled !== undefined;
      const hasAllow = safePatch.allowPermissions !== undefined;
      const hasDeny = safePatch.denyPermissions !== undefined;

      if (hasDisabled && typeof safePatch.disabled !== 'boolean') {
        throw new AuthRbacError('disabled must be a boolean', 400, 'INVALID_DISABLED_FLAG');
      }

      const nextRole = hasRole ? validateRole(safePatch.role) : user.role;
      const nextDisabled = hasDisabled ? safePatch.disabled : Boolean(user.disabled);
      const nextAllow = hasAllow
        ? validatePermissionList(safePatch.allowPermissions, { allowWildcard: false })
        : [...(user.allowPermissions || [])];
      const nextDeny = hasDeny
        ? validatePermissionList(safePatch.denyPermissions, { allowWildcard: false })
        : [...(user.denyPermissions || [])];

      const prevAllow = Array.isArray(user.allowPermissions) ? user.allowPermissions : [];
      const prevDeny = Array.isArray(user.denyPermissions) ? user.denyPermissions : [];

      const callerRole = callerContext?.callerRole ?? safePatch.callerRole ?? null;
      const callerUserId = callerContext?.callerUserId ?? safePatch.callerUserId ?? null;
      const callerPermissions = callerContext?.callerPermissions ?? safePatch.callerPermissions ?? null;
      const callerSet = buildCallerPermissionSet(callerPermissions);

      if (callerSet !== null) {
        if (callerUserId && callerUserId === cleanUserId) {
          if (hasRole && nextRole !== user.role && !(ALLOWED_DELEGATED_ROLES[user.role] || []).includes(nextRole)) {
            throw new AuthRbacError(
              'Cannot elevate own role',
              403,
              'PERMISSION_ESCALATION_DENIED'
            );
          }
          if (hasAllow && nextAllow.some(p => !prevAllow.includes(p) && !callerSet.has(p))) {
            throw new AuthRbacError(
              'Cannot grant yourself permissions you do not hold',
              403,
              'PERMISSION_ESCALATION_DENIED'
            );
          }
          if (hasDeny && prevDeny.some(p => !nextDeny.includes(p))) {
            throw new AuthRbacError(
              'Cannot remove your own denyPermissions',
              403,
              'PERMISSION_ESCALATION_DENIED'
            );
          }
        }

        if (user.role === 'admin' || nextRole === 'admin') {
          if (!callerHasSuperAdmin(callerRole, callerSet) || !hasAllPermissions(callerSet, VALID_PERMISSIONS)) {
            throw new AuthRbacError(
              'Modifying an admin user or promoting a user to admin requires full super-admin permissions',
              403,
              'PERMISSION_ESCALATION_DENIED'
            );
          }
        }

        if (hasAllow && !hasAllPermissions(callerSet, nextAllow)) {
          throw new AuthRbacError(
            'Cannot assign allowPermissions not held by caller',
            403,
            'PERMISSION_ESCALATION_DENIED'
          );
        }

        if (hasDeny) {
          const removedDenies = prevDeny.filter(p => !nextDeny.includes(p));
          if (!hasAllPermissions(callerSet, removedDenies)) {
            throw new AuthRbacError(
              'Cannot remove denyPermissions not held by caller',
              403,
              'PERMISSION_ESCALATION_DENIED'
            );
          }
        }

        if (hasRole || hasAllow || hasDeny) {
          const rolePolicyPermissions = await this.resolveLiveRolePolicyAsync(cleanTenant, nextRole);
          const nextEffectivePerms = resolveEffectivePermissions({
            role: nextRole,
            rolePolicyPermissions,
            allowPermissions: nextAllow,
            denyPermissions: nextDeny
          });
          if (!hasAllPermissions(callerSet, nextEffectivePerms)) {
            throw new AuthRbacError(
              'Resulting user effective permissions exceed caller permissions',
              403,
              'PERMISSION_ESCALATION_DENIED'
            );
          }
        }
      }

      // Symmetric Last-Admin Lockout Protection (authoritative DB check & fail-closed)
      const wasActiveAdmin = isActiveFullAdmin(user);
      const willBeActiveAdmin = isActiveFullAdmin({
        role: nextRole,
        disabled: nextDisabled,
        denyPermissions: nextDeny
      });
      const wouldLoseAdminControl = wasActiveAdmin && !willBeActiveAdmin;

      if (wouldLoseAdminControl) {
        if (this.#dbRepos?.users?.listUsers) {
          let dbUsers;
          try {
            dbUsers = await this.#dbRepos.users.listUsers(cleanTenant, { limit: 1000 });
          } catch (err) {
            if (err instanceof AuthRbacError) throw err;
            throw new AuthRbacError('User store unavailable', 503, 'AUTH_STORE_UNAVAILABLE');
          }
          let otherActiveAdmins = 0;
          for (const dbCandidate of dbUsers || []) {
            if (!dbCandidate?.userId || dbCandidate.userId === cleanUserId) continue;
            if (isActiveFullAdmin(dbCandidate)) {
              otherActiveAdmins += 1;
            }
          }
          if (otherActiveAdmins < 1 && (!this.#dbRepos?.users?.updateUserGuarded || (dbUsers || []).length < 1000)) {
            throw new AuthRbacError(
              'Cannot remove users:manage or disable the last active admin in this tenant',
              400,
              'CANNOT_LOCK_OUT_LAST_ADMIN'
            );
          }
        } else {
          this.#assertNotLastActiveAdminLocal(cleanTenant, cleanUserId);
        }
      }

      if (this.#dbRepos?.users?.updateUserGuarded || this.#dbRepos?.users?.updateUser) {
        const dbPatch = {};
        if (hasRole) dbPatch.role = nextRole;
        if (hasDisabled) dbPatch.disabled = nextDisabled;
        if (hasAllow) dbPatch.allowPermissions = nextAllow;
        if (hasDeny) dbPatch.denyPermissions = nextDeny;
        if (Object.keys(dbPatch).length > 0) {
          try {
            if (this.#dbRepos?.users?.updateUserGuarded) {
              const updatedRow = await this.#dbRepos.users.updateUserGuarded({
                tenantId: cleanTenant,
                userId: cleanUserId,
                patch: dbPatch,
                requireRemainingActiveAdmin: wouldLoseAdminControl
              });
              if (!updatedRow) {
                throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${cleanTenant}"`, 404);
              }
            } else {
              await this.#dbRepos.users.updateUser(cleanTenant, cleanUserId, dbPatch);
            }
          } catch (err) {
            if (err instanceof AuthRbacError) throw err;
            if (err?.code === 'CANNOT_LOCK_OUT_LAST_ADMIN') {
              throw new AuthRbacError(err.message, 400, 'CANNOT_LOCK_OUT_LAST_ADMIN');
            }
            if (err?.statusCode && err.statusCode >= 400 && err.statusCode < 500) {
              throw new AuthRbacError(err.message, err.statusCode, err.code);
            }
            throw new AuthRbacError('User store unavailable', 503, 'AUTH_STORE_UNAVAILABLE');
          }
        }
        if (hasDisabled && nextDisabled === true && this.#dbRepos?.sessions?.revokeUserSessions) {
          await this.#dbRepos.sessions.revokeUserSessions(cleanTenant, cleanUserId).catch(() => {});
        }
      }

      const previousRole = user.role;
      user.role = nextRole;
      user.disabled = nextDisabled;
      user.allowPermissions = nextAllow;
      user.denyPermissions = nextDeny;

      if (hasDisabled && nextDisabled) {
        const nowIso = new Date(this.#now()).toISOString();
        for (const sess of this.#refreshSessions.values()) {
          if (sess.tenantId === cleanTenant && sess.userId === cleanUserId && !sess.revokedAtMs) {
            sess.revokedAtMs = this.#now();
            sess.revokedAt = nowIso;
            this.#revokedFamilies.add(sess.familyId);
          }
        }
      }

      if (hasRole && previousRole !== nextRole) {
        this.recordAudit({
          tenantId: cleanTenant,
          actorId: cleanUserId,
          actorRole: nextRole,
          action: 'user.role_updated',
          resource: `user:${cleanUserId}`,
          outcome: 'allowed',
          statusCode: 200,
          details: { previousRole, newRole: nextRole }
        });
      }
      if (hasDisabled) {
        this.recordAudit({
          tenantId: cleanTenant,
          actorId: cleanUserId,
          actorRole: user.role,
          action: nextDisabled ? 'user.disabled' : 'user.enabled',
          resource: `user:${cleanUserId}`,
          outcome: 'allowed',
          statusCode: 200
        });
      }
      if (hasAllow || hasDeny) {
        this.recordAudit({
          tenantId: cleanTenant,
          actorId: cleanUserId,
          actorRole: user.role,
          action: 'user.permissions_updated',
          resource: `user:${cleanUserId}`,
          outcome: 'allowed',
          statusCode: 200,
          details: { allowPermissions: nextAllow, denyPermissions: nextDeny }
        });
      }

      return this.#formatSanitizedUser(user);
    });
  }

  /**
   * Hydrates organizations, users, role policies, and active API keys from PostgreSQL repositories.
   *
   * @param {object|null} [dbRepos=this.#dbRepos]
   * @returns {Promise<{ tenantsLoaded: number, usersLoaded: number, apiKeysLoaded: number, rolePoliciesLoaded: number }>}
   */
  async hydrateFromDb(dbRepos = this.#dbRepos) {
    if (!dbRepos) {
      return { tenantsLoaded: 0, usersLoaded: 0, apiKeysLoaded: 0, rolePoliciesLoaded: 0 };
    }
    this.#dbRepos = dbRepos;

    let tenantsLoaded = 0;
    let usersLoaded = 0;
    let apiKeysLoaded = 0;
    let rolePoliciesLoaded = 0;

    if (dbRepos.tenants?.listTenants) {
      const tenants = await dbRepos.tenants.listTenants({ limit: 1000 });
      for (const t of tenants) {
        if (!t?.tenantId) continue;
        if (!this.#orgs.has(t.tenantId)) {
          this.#orgs.set(t.tenantId, {
            tenantId: t.tenantId,
            name: t.name || t.tenantId,
            metadata: t.metadata || {},
            createdAt: t.createdAt || new Date(this.#now()).toISOString()
          });
          tenantsLoaded += 1;
        }

        if (dbRepos.users?.listUsers && dbRepos.users?.getUser) {
          const userSummaries = await dbRepos.users.listUsers(t.tenantId, { limit: 1000 });
          for (const summary of userSummaries) {
            const fullUser = await dbRepos.users.getUser(t.tenantId, summary.userId);
            if (!fullUser) continue;
            this.#syncLocalUserFromDb(fullUser);
            usersLoaded += 1;
          }
        }

        if (dbRepos.rolePolicies?.listRolePolicies) {
          const policies = await dbRepos.rolePolicies.listRolePolicies(t.tenantId);
          for (const p of policies || []) {
            if (!p?.role || !EDITABLE_ROLES.includes(p.role)) continue;
            const cleanPerms = sanitizePermissionSetValues(p.permissions, { allowWildcard: false }).sort();
            this.#rolePolicies.set(`${t.tenantId}\u0000${p.role}`, {
              tenantId: t.tenantId,
              role: p.role,
              permissions: cleanPerms,
              updatedBy: p.updatedBy ?? null,
              updatedAt: p.updatedAt ?? null
            });
            rolePoliciesLoaded += 1;
          }
        }

        if (dbRepos.apiKeys?.listApiKeys) {
          const keys = await dbRepos.apiKeys.listApiKeys(t.tenantId, { limit: 1000 });
          for (const k of keys) {
            if (!this.#apiKeys.has(k.keyId)) {
              apiKeysLoaded += 1;
            }
          }
        }
      }
    }

    return { tenantsLoaded, usersLoaded, apiKeysLoaded, rolePoliciesLoaded };
  }

  getUser(tenantId, userId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    const user = this.#users.get(`${cleanTenant}\u0000${cleanUserId}`);
    if (!user) return null;
    return this.#formatSanitizedUser(user);
  }

  listUsers(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const out = [];
    for (const user of this.#users.values()) {
      if (user.tenantId === cleanTenant) {
        out.push(this.#formatSanitizedUser(user));
      }
    }
    return out;
  }

  /**
   * Authenticates a tenant user via password and returns a sanitized principal.
   *
   * @param {{ tenantId: string, userId?: string, email?: string, password: string }} params
   * @returns {{ userId: string, tenantId: string, email: string|null, role: string }}
   */
  authenticateUser({ tenantId, userId = null, email = null, password } = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    let user = null;

    if (userId) {
      const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
      user = this.#users.get(`${cleanTenant}\u0000${cleanUserId}`) || null;
    } else if (email) {
      const targetEmail = String(email).trim().toLowerCase();
      for (const candidate of this.#users.values()) {
        if (candidate.tenantId === cleanTenant && candidate.email === targetEmail) {
          user = candidate;
          break;
        }
      }
    }

    const passwordValid =
      user && !user.disabled && user.passwordHash
        ? verifyPassword(password, user.passwordHash)
        : (verifyPassword(typeof password === 'string' && password ? password : 'dummy-password-check', DUMMY_SCRYPT_HASH), false);

    if (!passwordValid) {
      this.recordAudit({
        tenantId: cleanTenant,
        actorId: user?.userId || userId || null,
        action: 'user.login',
        resource: `tenant:${cleanTenant}`,
        outcome: 'denied',
        statusCode: 401
      });
      throw new AuthRbacError('Invalid credentials', 401);
    }

    this.recordAudit({
      tenantId: user.tenantId,
      actorId: user.userId,
      actorRole: user.role,
      action: 'user.login',
      resource: `user:${user.userId}`,
      outcome: 'allowed',
      statusCode: 200
    });

    return {
      userId: user.userId,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role
    };
  }

  /**
   * Authoritatively resolves a user record from PostgreSQL when attached, falling back to
   * local cache when no DB repository is configured.
   *
   * @param {string} tenantId
   * @param {string} userId
   * @returns {Promise<{ authoritative: boolean, user: object|null }>}
   */
  async resolveLiveUserAsync(tenantId, userId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    if (this.#dbRepos?.users?.getUser) {
      const dbUser = await this.#dbRepos.users.getUser(cleanTenant, cleanUserId);
      if (dbUser) {
        const synced = this.#syncLocalUserFromDb(dbUser);
        return { authoritative: true, user: synced || dbUser };
      }
      this.#users.delete(`${cleanTenant}\u0000${cleanUserId}`);
      return { authoritative: true, user: null };
    }
    return { authoritative: false, user: this.getUser(cleanTenant, cleanUserId) };
  }

  /**
   * Resolves all active tenant memberships matching a userId or email across PostgreSQL
   * (when attached) and local in-memory users, deduplicated by tenantId+userId.
   *
   * @param {{ userId?: string|null, email?: string|null }} [params={}]
   * @returns {Promise<Array<{ tenantId: string, tenantName?: string, userId: string, email: string|null, role: string }>>}
   */
  async findTenantsForIdentityAsync({ userId = null, email = null } = {}) {
    const cleanUserId = typeof userId === 'string' && userId.trim()
      ? validateIdentifier(userId, RESOURCE_ID_RE, 'userId')
      : null;
    const cleanEmail = typeof email === 'string' && email.trim()
      ? email.trim().toLowerCase()
      : null;
    if (!cleanUserId && !cleanEmail) {
      return [];
    }

    const deduped = new Map();
    if (this.#dbRepos?.users?.findTenantsForIdentity) {
      try {
        const dbMatches = await this.#dbRepos.users.findTenantsForIdentity({
          ...(cleanEmail ? { email: cleanEmail } : {}),
          ...(cleanUserId ? { userId: cleanUserId } : {})
        });
        for (const m of dbMatches || []) {
          if (!m?.tenantId || !m?.userId) continue;
          deduped.set(`${m.tenantId}\u0000${m.userId}`, {
            tenantId: m.tenantId,
            ...(m.tenantName ? { tenantName: m.tenantName } : {}),
            userId: m.userId,
            email: m.email ?? null,
            role: m.role
          });
        }
      } catch (err) {
        if (err?.statusCode !== 400 && err?.code !== 'INVALID_EMAIL' && err?.code !== 'INVALID_INPUT') {
          throw err;
        }
      }
    }

    for (const candidate of this.#users.values()) {
      if (candidate.disabled) continue;
      const matches = cleanUserId
        ? candidate.userId === cleanUserId
        : (cleanEmail ? candidate.email === cleanEmail : false);
      if (!matches) continue;
      const key = `${candidate.tenantId}\u0000${candidate.userId}`;
      if (!deduped.has(key)) {
        // Avoid resurrecting a user that was disabled/deleted on another replica in DB mode
        if (this.#dbRepos?.users?.getUser) {
          const live = await this.#dbRepos.users.getUser(candidate.tenantId, candidate.userId).catch(() => undefined);
          if (live === null) {
            this.#users.delete(key);
            continue;
          }
          if (live && live.disabled) {
            this.#syncLocalUserFromDb(live);
            continue;
          }
        }
        deduped.set(key, {
          tenantId: candidate.tenantId,
          tenantName: this.#orgs.get(candidate.tenantId)?.name || candidate.tenantId,
          userId: candidate.userId,
          email: candidate.email,
          role: candidate.role
        });
      }
    }

    return Array.from(deduped.values());
  }

  /**
   * Authenticates a tenant user via password against authoritative PostgreSQL user store
   * when attached (falling back to local #users only when dbRepos.users is absent).
   *
   * @param {{ tenantId: string, userId?: string|null, email?: string|null, password: string }} params
   * @returns {Promise<{ userId: string, tenantId: string, email: string|null, role: string }>}
   */
  async authenticateUserAsync({ tenantId, userId = null, email = null, password } = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = typeof userId === 'string' && userId.trim()
      ? validateIdentifier(userId, RESOURCE_ID_RE, 'userId')
      : null;
    const cleanEmail = typeof email === 'string' && email.trim()
      ? email.trim().toLowerCase()
      : null;

    let user = null;
    const hasDbUsers = Boolean(
      this.#dbRepos?.users &&
      (typeof this.#dbRepos.users.getUser === 'function' || typeof this.#dbRepos.users.getUserByEmail === 'function')
    );

    if (hasDbUsers) {
      try {
        if (cleanUserId && typeof this.#dbRepos.users.getUser === 'function') {
          user = await this.#dbRepos.users.getUser(cleanTenant, cleanUserId);
        } else if (cleanEmail && typeof this.#dbRepos.users.getUserByEmail === 'function') {
          user = await this.#dbRepos.users.getUserByEmail(cleanTenant, cleanEmail);
        }
      } catch (err) {
        if (err?.statusCode === 400 || err?.code === 'INVALID_EMAIL' || err?.code === 'INVALID_INPUT') {
          user = null;
        } else {
          throw err;
        }
      }

      if (user) {
        user = this.#syncLocalUserFromDb(user);
      } else if (cleanUserId) {
        this.#users.delete(`${cleanTenant}\u0000${cleanUserId}`);
      }
    } else {
      if (cleanUserId) {
        user = this.#users.get(`${cleanTenant}\u0000${cleanUserId}`) || null;
      } else if (cleanEmail) {
        for (const candidate of this.#users.values()) {
          if (candidate.tenantId === cleanTenant && candidate.email === cleanEmail) {
            user = candidate;
            break;
          }
        }
      }
    }

    const passwordValid =
      user && !user.disabled && user.passwordHash
        ? verifyPassword(password, user.passwordHash)
        : (verifyPassword(typeof password === 'string' && password ? password : 'dummy-password-check', DUMMY_SCRYPT_HASH), false);

    if (!passwordValid) {
      this.recordAudit({
        tenantId: cleanTenant,
        actorId: user?.userId || cleanUserId || null,
        action: 'user.login',
        resource: `tenant:${cleanTenant}`,
        outcome: 'denied',
        statusCode: 401
      });
      throw new AuthRbacError('Invalid credentials', 401);
    }

    this.recordAudit({
      tenantId: user.tenantId,
      actorId: user.userId,
      actorRole: user.role,
      action: 'user.login',
      resource: `user:${user.userId}`,
      outcome: 'allowed',
      statusCode: 200
    });

    return {
      userId: user.userId,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role
    };
  }

  /**
   * Creates an API key; stores ONLY SHA-256 hash + prefix and returns the raw key ONCE.
   *
   * @param {{ tenantId: string, userId?: string|null, role?: string, name?: string, permissions?: string[]|null, callerPermissions?: string[]|null, expiresInMs?: number|null, expiresAt?: string|number|null }} params
   * @returns {{ keyId: string, tenantId: string, userId: string|null, role: string, name: string, prefix: string, permissions: string[]|null, apiKey: string, createdAt: string, expiresAt: string|null }}
   */
  createApiKey({
    tenantId,
    userId = null,
    role = undefined,
    name = 'api-key',
    permissions = null,
    callerPermissions = null,
    callerIsScoped = false,
    callerRole = null,
    expiresInMs = null,
    expiresAt = null
  } = {}) {
    const org = this.#requireOrg(tenantId);
    let effectiveRole;
    let cleanUserId = null;
    let targetUser = null;

    if (userId !== null && userId !== undefined) {
      cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
      targetUser = this.#users.get(`${org.tenantId}\u0000${cleanUserId}`) || null;
      if (!targetUser) {
        throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${org.tenantId}"`, 404);
      }
      effectiveRole = role === undefined ? targetUser.role : validateRole(role);
      const allowedForUser = ALLOWED_DELEGATED_ROLES[targetUser.role] || [];
      if (!allowedForUser.includes(effectiveRole)) {
        throw new AuthRbacError('API key role cannot exceed user role', 403);
      }
    } else {
      effectiveRole = role === undefined ? 'viewer' : validateRole(role);
    }

    if (callerRole && ROLES.includes(callerRole)) {
      const allowedByCaller = ALLOWED_DELEGATED_ROLES[callerRole] || [];
      if (!allowedByCaller.includes(effectiveRole)) {
        throw new AuthRbacError('API key role cannot exceed caller role', 403);
      }
    }

    const rolePolicyPermissions = this.#getRolePolicyOverride(org.tenantId, effectiveRole);
    const effectiveDefaultPerms = resolveEffectivePermissions({
      role: effectiveRole,
      rolePolicyPermissions,
      allowPermissions: targetUser && effectiveRole === targetUser.role ? (targetUser.allowPermissions || []) : [],
      denyPermissions: targetUser?.denyPermissions || []
    });
    const cleanPermissions = this.#resolveAndValidateApiKeyPermissions({
      permissions,
      effectiveDefaultPerms,
      callerPermissions,
      callerIsScoped
    });

    const nowMs = this.#now();
    let expiresAtMs = null;
    if (expiresAt !== null && expiresAt !== undefined) {
      const parsed = typeof expiresAt === 'number' ? expiresAt : Date.parse(String(expiresAt));
      if (!Number.isFinite(parsed)) {
        throw new AuthRbacError('Invalid expiresAt timestamp', 400);
      }
      expiresAtMs = parsed;
    } else if (expiresInMs !== null && expiresInMs !== undefined) {
      const ttl = Number(expiresInMs);
      if (!Number.isFinite(ttl)) {
        throw new AuthRbacError('Invalid expiresInMs duration', 400);
      }
      expiresAtMs = nowMs + ttl;
    }

    const rawKey = `secscan_${crypto.randomBytes(24).toString('hex')}`;
    const prefix = rawKey.slice(0, 16);
    const keyHash = crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
    const keyId = `key_${crypto.randomBytes(12).toString('hex')}`;
    const createdAt = new Date(nowMs).toISOString();
    const expiresAtIso = expiresAtMs !== null ? new Date(expiresAtMs).toISOString() : null;
    const cleanName = String(name || 'api-key').trim().slice(0, 128);

    this.#apiKeys.set(keyId, {
      keyId,
      tenantId: org.tenantId,
      userId: cleanUserId,
      role: effectiveRole,
      name: cleanName,
      prefix,
      keyHash,
      permissions: cleanPermissions ? [...cleanPermissions] : null,
      createdAt,
      expiresAt: expiresAtIso,
      expiresAtMs,
      revokedAt: null
    });

    if (this.#dbRepos?.apiKeys?.createApiKey) {
      Promise.resolve(
        this.#dbRepos.apiKeys.createApiKey({
          keyId,
          tenantId: org.tenantId,
          userId: cleanUserId,
          role: effectiveRole,
          name: cleanName,
          prefix,
          keyHash,
          permissions: cleanPermissions,
          expiresAt: expiresAtIso
        })
      ).catch(() => {});
    }

    this.recordAudit({
      tenantId: org.tenantId,
      actorId: cleanUserId,
      actorRole: effectiveRole,
      action: 'apikey.created',
      resource: `apikey:${keyId}`,
      outcome: 'allowed',
      statusCode: 201,
      details: { prefix, name: cleanName, permissions: cleanPermissions }
    });

    return {
      keyId,
      tenantId: org.tenantId,
      userId: cleanUserId,
      role: effectiveRole,
      name: cleanName,
      prefix,
      permissions: cleanPermissions ? [...cleanPermissions] : null,
      apiKey: rawKey,
      createdAt,
      expiresAt: expiresAtIso
    };
  }

  /**
   * Creates an API key and awaits PostgreSQL persistence when dbRepos is active.
   *
   * @param {object} params
   * @returns {Promise<object>}
   */
  async createApiKeyPersisted(params = {}) {
    const org = await this.#requireOrgAsync(params?.tenantId);
    let effectiveRole;
    let cleanUserId = null;
    let targetUser = null;

    if (params?.userId !== null && params?.userId !== undefined) {
      cleanUserId = validateIdentifier(params.userId, RESOURCE_ID_RE, 'userId');
      targetUser = this.#users.get(`${org.tenantId}\u0000${cleanUserId}`) || null;
      if (this.#dbRepos?.users?.getUser) {
        const dbUser = await this.#dbRepos.users.getUser(org.tenantId, cleanUserId);
        if (dbUser) {
          targetUser = this.#syncLocalUserFromDb(dbUser);
        }
      }
      if (!targetUser) {
        throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${org.tenantId}"`, 404);
      }
      effectiveRole = params.role === undefined ? targetUser.role : validateRole(params.role);
      const allowedForUser = ALLOWED_DELEGATED_ROLES[targetUser.role] || [];
      if (!allowedForUser.includes(effectiveRole)) {
        throw new AuthRbacError('API key role cannot exceed user role', 403);
      }
    } else {
      effectiveRole = params?.role === undefined ? 'viewer' : validateRole(params.role);
    }

    if (params?.callerRole && ROLES.includes(params.callerRole)) {
      const allowedByCaller = ALLOWED_DELEGATED_ROLES[params.callerRole] || [];
      if (!allowedByCaller.includes(effectiveRole)) {
        throw new AuthRbacError('API key role cannot exceed caller role', 403);
      }
    }

    const rolePolicyPermissions = await this.resolveLiveRolePolicyAsync(org.tenantId, effectiveRole);
    const effectiveDefaultPerms = resolveEffectivePermissions({
      role: effectiveRole,
      rolePolicyPermissions,
      allowPermissions: targetUser && effectiveRole === targetUser.role ? (targetUser.allowPermissions || []) : [],
      denyPermissions: targetUser?.denyPermissions || []
    });
    const cleanPermissions = this.#resolveAndValidateApiKeyPermissions({
      permissions: params?.permissions,
      effectiveDefaultPerms,
      callerPermissions: params?.callerPermissions,
      callerIsScoped: Boolean(params?.callerIsScoped)
    });

    const nowMs = this.#now();
    let expiresAtMs = null;
    if (params?.expiresAt !== null && params?.expiresAt !== undefined) {
      const parsed = typeof params.expiresAt === 'number' ? params.expiresAt : Date.parse(String(params.expiresAt));
      if (!Number.isFinite(parsed)) {
        throw new AuthRbacError('Invalid expiresAt timestamp', 400);
      }
      expiresAtMs = parsed;
    } else if (params?.expiresInMs !== null && params?.expiresInMs !== undefined) {
      const ttl = Number(params.expiresInMs);
      if (!Number.isFinite(ttl)) {
        throw new AuthRbacError('Invalid expiresInMs duration', 400);
      }
      expiresAtMs = nowMs + ttl;
    }

    const rawKey = `secscan_${crypto.randomBytes(24).toString('hex')}`;
    const prefix = rawKey.slice(0, 16);
    const keyHash = crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
    const keyId = `key_${crypto.randomBytes(12).toString('hex')}`;
    const createdAt = new Date(nowMs).toISOString();
    const expiresAtIso = expiresAtMs !== null ? new Date(expiresAtMs).toISOString() : null;
    const cleanName = String(params?.name || 'api-key').trim().slice(0, 128);

    if (this.#dbRepos?.apiKeys?.createApiKey) {
      if (this.#dbRepos.tenants?.getTenant && this.#dbRepos.tenants?.upsertTenant) {
        const existingTenant = await this.#dbRepos.tenants.getTenant(org.tenantId).catch(() => null);
        if (!existingTenant) {
          await this.#dbRepos.tenants.upsertTenant({
            tenantId: org.tenantId,
            name: org.name,
            metadata: org.metadata || {}
          });
        }
      }
      await this.#dbRepos.apiKeys.createApiKey({
        keyId,
        tenantId: org.tenantId,
        userId: cleanUserId,
        role: effectiveRole,
        name: cleanName,
        prefix,
        keyHash,
        permissions: cleanPermissions,
        expiresAt: expiresAtIso
      });
    }

    this.#apiKeys.set(keyId, {
      keyId,
      tenantId: org.tenantId,
      userId: cleanUserId,
      role: effectiveRole,
      name: cleanName,
      prefix,
      keyHash,
      permissions: cleanPermissions ? [...cleanPermissions] : null,
      createdAt,
      expiresAt: expiresAtIso,
      expiresAtMs,
      revokedAt: null
    });

    this.recordAudit({
      tenantId: org.tenantId,
      actorId: cleanUserId,
      actorRole: effectiveRole,
      action: 'apikey.created',
      resource: `apikey:${keyId}`,
      outcome: 'allowed',
      statusCode: 201,
      details: { prefix, name: cleanName, permissions: cleanPermissions }
    });

    return {
      keyId,
      tenantId: org.tenantId,
      userId: cleanUserId,
      role: effectiveRole,
      name: cleanName,
      prefix,
      permissions: cleanPermissions ? [...cleanPermissions] : null,
      apiKey: rawKey,
      createdAt,
      expiresAt: expiresAtIso
    };
  }

  /**
   * Verifies a raw API key in constant time using SHA-256 + timingSafeEqual, checking expiry and revocation.
   *
   * @param {string} rawKey
   * @returns {{ authType: 'apiKey', keyId: string, userId: string|null, tenantId: string, role: string }}
   */
  verifyApiKey(rawKey) {
    if (typeof rawKey !== 'string' || rawKey.trim().length < 16 || rawKey.length > 512) {
      throw new AuthRbacError('Invalid API key', 401);
    }

    const candidateBuf = crypto.createHash('sha256').update(rawKey, 'utf8').digest();
    let matched = null;

    // Constant-time comparison across stored SHA-256 digests.
    for (const record of this.#apiKeys.values()) {
      const storedBuf = Buffer.from(record.keyHash, 'hex');
      if (storedBuf.length === candidateBuf.length && crypto.timingSafeEqual(candidateBuf, storedBuf)) {
        matched = record;
      }
    }

    if (!matched) {
      throw new AuthRbacError('Invalid API key', 401);
    }

    if (matched.revokedAt !== null) {
      this.recordAudit({
        tenantId: matched.tenantId,
        actorId: matched.userId || matched.keyId,
        actorRole: matched.role,
        action: 'auth.apikey.rejected',
        resource: `apikey:${matched.keyId}`,
        outcome: 'denied',
        statusCode: 401,
        details: { reason: 'revoked' }
      });
      throw new AuthRbacError('API key revoked', 401);
    }

    if (matched.expiresAtMs !== null && this.#now() >= matched.expiresAtMs) {
      this.recordAudit({
        tenantId: matched.tenantId,
        actorId: matched.userId || matched.keyId,
        actorRole: matched.role,
        action: 'auth.apikey.rejected',
        resource: `apikey:${matched.keyId}`,
        outcome: 'denied',
        statusCode: 401,
        details: { reason: 'expired' }
      });
      throw new AuthRbacError('API key expired', 401);
    }

    return {
      authType: 'apiKey',
      keyId: matched.keyId,
      userId: matched.userId,
      tenantId: matched.tenantId,
      role: matched.role,
      permissions: Array.isArray(matched.permissions) ? [...matched.permissions] : null
    };
  }

  /**
   * Verifies a raw API key asynchronously, checking in-memory keys and PostgreSQL dbRepos fallback.
   *
   * @param {string} rawKey
   * @returns {Promise<{ authType: 'apiKey', keyId: string, userId: string|null, tenantId: string, role: string, permissions: string[]|null }>}
   */
  async verifyApiKeyAsync(rawKey) {
    if (typeof rawKey !== 'string' || rawKey.trim().length < 16 || rawKey.length > 512) {
      throw new AuthRbacError('Invalid API key', 401);
    }

    if (!this.#dbRepos?.apiKeys?.getApiKeyByHash) {
      const localPrincipal = this.verifyApiKey(rawKey);
      if (this.#dbRepos?.apiKeys?.touchApiKeyLastUsed) {
        Promise.resolve(
          this.#dbRepos.apiKeys.touchApiKeyLastUsed(localPrincipal.tenantId, localPrincipal.keyId)
        ).catch(() => {});
      }
      return localPrincipal;
    }

    const candidateHex = crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
    const candidateBuf = Buffer.from(candidateHex, 'hex');
    const dbRec = await this.#dbRepos.apiKeys.getApiKeyByHash(candidateHex);

    if (!dbRec || typeof dbRec.keyHash !== 'string') {
      // Invalidate any stale in-memory entry matching this hash
      for (const [keyId, rec] of this.#apiKeys.entries()) {
        if (rec.keyHash === candidateHex) {
          this.#apiKeys.delete(keyId);
        }
      }
      throw new AuthRbacError('Invalid API key', 401);
    }

    const storedBuf = Buffer.from(dbRec.keyHash, 'hex');
    if (storedBuf.length !== candidateBuf.length || !crypto.timingSafeEqual(candidateBuf, storedBuf)) {
      throw new AuthRbacError('Invalid API key', 401);
    }

    const expMs = dbRec.expiresAt ? Date.parse(dbRec.expiresAt) : null;
    const normalizedExpMs = expMs !== null && Number.isFinite(expMs) ? expMs : null;
    const keyPermissions = Array.isArray(dbRec.permissions)
      ? sanitizePermissionSetValues(dbRec.permissions, { allowWildcard: false }).sort()
      : null;

    // Sync local #apiKeys cache with authoritative DB record (including revocations)
    this.#apiKeys.set(dbRec.keyId, {
      keyId: dbRec.keyId,
      tenantId: dbRec.tenantId,
      userId: dbRec.userId ?? null,
      role: dbRec.role,
      name: dbRec.name || 'api-key',
      prefix: dbRec.prefix || rawKey.slice(0, 16),
      keyHash: dbRec.keyHash,
      permissions: keyPermissions ? [...keyPermissions] : null,
      createdAt: dbRec.createdAt || new Date(this.#now()).toISOString(),
      expiresAt: dbRec.expiresAt ?? null,
      expiresAtMs: normalizedExpMs,
      revokedAt: dbRec.revokedAt ?? null
    });

    if (dbRec.revokedAt !== null && dbRec.revokedAt !== undefined) {
      this.recordAudit({
        tenantId: dbRec.tenantId,
        actorId: dbRec.userId || dbRec.keyId,
        actorRole: dbRec.role,
        action: 'auth.apikey.rejected',
        resource: `apikey:${dbRec.keyId}`,
        outcome: 'denied',
        statusCode: 401,
        details: { reason: 'revoked' }
      });
      throw new AuthRbacError('API key revoked', 401);
    }

    if (normalizedExpMs !== null && this.#now() >= normalizedExpMs) {
      this.recordAudit({
        tenantId: dbRec.tenantId,
        actorId: dbRec.userId || dbRec.keyId,
        actorRole: dbRec.role,
        action: 'auth.apikey.rejected',
        resource: `apikey:${dbRec.keyId}`,
        outcome: 'denied',
        statusCode: 401,
        details: { reason: 'expired' }
      });
      throw new AuthRbacError('API key expired', 401);
    }

    if (this.#dbRepos.apiKeys.touchApiKeyLastUsed) {
      Promise.resolve(this.#dbRepos.apiKeys.touchApiKeyLastUsed(dbRec.tenantId, dbRec.keyId)).catch(() => {});
    }

    return {
      authType: 'apiKey',
      keyId: dbRec.keyId,
      userId: dbRec.userId ?? null,
      tenantId: dbRec.tenantId,
      role: dbRec.role,
      permissions: keyPermissions
    };
  }

  /**
   * Revokes an API key within its owning tenant.
   *
   * @param {string} tenantId
   * @param {string} keyId
   * @returns {{ keyId: string, tenantId: string, revokedAt: string }}
   */
  revokeApiKey(tenantId, keyId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanKeyId = validateIdentifier(keyId, RESOURCE_ID_RE, 'keyId');
    const record = this.#apiKeys.get(cleanKeyId);

    if (!record) {
      throw new AuthRbacError('API key not found', 404);
    }
    if (record.tenantId !== cleanTenant) {
      this.recordAudit({
        tenantId: cleanTenant,
        action: 'apikey.revoke.cross_tenant_denied',
        resource: `apikey:${cleanKeyId}`,
        outcome: 'denied',
        statusCode: 403
      });
      throw new AuthRbacError('Cross-tenant access denied', 403);
    }

    if (!record.revokedAt) {
      record.revokedAt = new Date(this.#now()).toISOString();
      if (this.#dbRepos?.apiKeys?.revokeApiKey) {
        Promise.resolve(this.#dbRepos.apiKeys.revokeApiKey(cleanTenant, cleanKeyId)).catch(() => {});
      }
      this.recordAudit({
        tenantId: cleanTenant,
        actorId: record.userId || cleanKeyId,
        actorRole: record.role,
        action: 'apikey.revoked',
        resource: `apikey:${cleanKeyId}`,
        outcome: 'allowed',
        statusCode: 200
      });
    }

    return {
      keyId: record.keyId,
      tenantId: record.tenantId,
      revokedAt: record.revokedAt
    };
  }

  /**
   * Revokes an API key and awaits PostgreSQL persistence when dbRepos is active.
   *
   * @param {string} tenantId
   * @param {string} keyId
   * @returns {Promise<{ keyId: string, tenantId: string, revokedAt: string }>}
   */
  async revokeApiKeyPersisted(tenantId, keyId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanKeyId = validateIdentifier(keyId, RESOURCE_ID_RE, 'keyId');
    if (this.#apiKeys.has(cleanKeyId)) {
      const res = this.revokeApiKey(cleanTenant, cleanKeyId);
      if (this.#dbRepos?.apiKeys?.revokeApiKey) {
        await this.#dbRepos.apiKeys.revokeApiKey(cleanTenant, cleanKeyId);
      }
      return res;
    }

    if (this.#dbRepos?.apiKeys?.getApiKeyById) {
      const existing = await this.#dbRepos.apiKeys.getApiKeyById(cleanTenant, cleanKeyId);
      if (!existing) {
        throw new AuthRbacError('API key not found', 404);
      }
      const revoked = await this.#dbRepos.apiKeys.revokeApiKey(cleanTenant, cleanKeyId);
      this.recordAudit({
        tenantId: cleanTenant,
        actorId: existing.userId || cleanKeyId,
        actorRole: existing.role,
        action: 'apikey.revoked',
        resource: `apikey:${cleanKeyId}`,
        outcome: 'allowed',
        statusCode: 200
      });
      return {
        keyId: revoked?.keyId || cleanKeyId,
        tenantId: cleanTenant,
        revokedAt: revoked?.revokedAt || new Date(this.#now()).toISOString()
      };
    }

    throw new AuthRbacError('API key not found', 404);
  }

  listApiKeys(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const out = [];
    for (const record of this.#apiKeys.values()) {
      if (record.tenantId === cleanTenant) {
        out.push({
          keyId: record.keyId,
          tenantId: record.tenantId,
          userId: record.userId,
          role: record.role,
          name: record.name,
          prefix: record.prefix,
          permissions: Array.isArray(record.permissions) ? [...record.permissions] : null,
          createdAt: record.createdAt,
          expiresAt: record.expiresAt,
          revokedAt: record.revokedAt
        });
      }
    }
    return out;
  }

  /**
   * Mints an HMAC-SHA256 signed session token containing `exp`, `tenantId`, `userId`, and `role`.
   *
   * @param {{ tenantId: string, userId: string, role: string, ttlMs?: number, exp?: number }} params
   * @returns {string}
   */
  signSessionToken({ tenantId, userId, role, ttlMs, exp } = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    const cleanRole = validateRole(role);

    const nowMs = this.#now();
    let expMs;
    if (exp !== undefined && exp !== null) {
      if (typeof exp !== 'number' || !Number.isFinite(exp)) {
        throw new AuthRbacError('Token exp must be a finite number', 400);
      }
      expMs = exp;
    } else {
      const effectiveTtl = ttlMs !== undefined && ttlMs !== null ? Number(ttlMs) : this.#defaultTokenTtlMs;
      if (!Number.isFinite(effectiveTtl)) {
        throw new AuthRbacError('Token ttlMs must be a finite number', 400);
      }
      expMs = nowMs + effectiveTtl;
    }

    const headerB64u = Buffer.from(
      JSON.stringify({ alg: 'HS256', typ: 'SecScanSession' }),
      'utf8'
    ).toString('base64url');

    const payloadB64u = Buffer.from(
      JSON.stringify({
        tenantId: cleanTenant,
        userId: cleanUserId,
        role: cleanRole,
        iat: nowMs,
        exp: expMs,
        jti: crypto.randomBytes(12).toString('hex')
      }),
      'utf8'
    ).toString('base64url');

    const signingInput = `${headerB64u}.${payloadB64u}`;
    const sigB64u = crypto
      .createHmac('sha256', this.#tokenSecret)
      .update(signingInput, 'utf8')
      .digest('base64url');

    return `${signingInput}.${sigB64u}`;
  }

  /**
   * Verifies an HMAC-SHA256 session token, rejecting tampered or expired tokens.
   *
   * @param {string} token
   * @returns {{ authType: 'session', tenantId: string, userId: string, role: string, exp: number, iat: number, jti: string }}
   */
  verifySessionToken(token) {
    if (typeof token !== 'string' || !token || token.length > 4096) {
      throw new AuthRbacError('Invalid session token', 401);
    }

    const parts = token.split('.');
    if (parts.length !== 3 || parts.some(p => !p || !BASE64URL_RE.test(p))) {
      throw new AuthRbacError('Invalid session token format', 401);
    }

    const [headerB64u, payloadB64u, sigB64u] = parts;
    const expectedSig = crypto
      .createHmac('sha256', this.#tokenSecret)
      .update(`${headerB64u}.${payloadB64u}`, 'utf8')
      .digest();
    const providedSig = Buffer.from(sigB64u, 'base64url');

    if (
      providedSig.length !== expectedSig.length ||
      !crypto.timingSafeEqual(providedSig, expectedSig)
    ) {
      throw new AuthRbacError('Invalid session token signature', 401);
    }

    let header;
    let payload;
    try {
      header = JSON.parse(Buffer.from(headerB64u, 'base64url').toString('utf8'));
      payload = JSON.parse(Buffer.from(payloadB64u, 'base64url').toString('utf8'));
    } catch {
      throw new AuthRbacError('Malformed session token payload', 401);
    }

    if (!header || header.alg !== 'HS256' || header.typ !== 'SecScanSession') {
      throw new AuthRbacError('Unsupported session token algorithm', 401);
    }

    if (
      !payload ||
      typeof payload !== 'object' ||
      typeof payload.tenantId !== 'string' ||
      !TENANT_ID_RE.test(payload.tenantId) ||
      typeof payload.userId !== 'string' ||
      !RESOURCE_ID_RE.test(payload.userId) ||
      typeof payload.role !== 'string' ||
      !ROLES.includes(payload.role) ||
      typeof payload.exp !== 'number' ||
      !Number.isFinite(payload.exp)
    ) {
      throw new AuthRbacError('Invalid session token claims', 401);
    }

    if (this.#now() >= payload.exp) {
      throw new AuthRbacError('Session token expired', 401);
    }

    if (typeof payload.jti === 'string' && this.isTokenRevoked(payload.jti)) {
      throw new AuthRbacError('Session token revoked', 401);
    }

    const storedUser = this.#users.get(`${payload.tenantId}\u0000${payload.userId}`);
    if (storedUser && storedUser.disabled) {
      throw new AuthRbacError('User account is disabled', 403);
    }

    return {
      authType: 'session',
      tenantId: payload.tenantId,
      userId: payload.userId,
      role: payload.role,
      exp: payload.exp,
      iat: payload.iat,
      jti: payload.jti
    };
  }

  #pruneRevokedTokensMap() {
    if (this.#revokedTokens.size <= 10_000) return;
    const nowMs = this.#now();
    for (const [jti, expMs] of this.#revokedTokens.entries()) {
      if (expMs <= nowMs) {
        this.#revokedTokens.delete(jti);
      }
    }
    while (this.#revokedTokens.size > 10_000) {
      const oldest = this.#revokedTokens.keys().next().value;
      if (oldest === undefined) break;
      this.#revokedTokens.delete(oldest);
    }
  }

  /**
   * Synchronously checks the in-memory revocation denylist for a JTI.
   *
   * @param {string} jti
   * @returns {boolean}
   */
  isTokenRevoked(jti) {
    if (typeof jti !== 'string' || !jti.trim()) {
      return false;
    }
    const cleanJti = jti.trim();
    const expMs = this.#revokedTokens.get(cleanJti);
    if (expMs === undefined) {
      return false;
    }
    if (expMs <= this.#now()) {
      this.#revokedTokens.delete(cleanJti);
      return false;
    }
    return true;
  }

  /**
   * Asynchronously checks in-memory, L1/L2 CacheManager, and PostgreSQL JTI revocation denylists.
   *
   * @param {string} jti
   * @returns {Promise<boolean>}
   */
  async isTokenRevokedAsync(jti) {
    if (typeof jti !== 'string' || !jti.trim()) {
      return false;
    }
    const cleanJti = jti.trim();
    if (this.isTokenRevoked(cleanJti)) {
      return true;
    }

    const hasExternalCacheL2 = Boolean(
      this.#cache?.l2 && (typeof this.#cache.l2.isConfigured !== 'function' || this.#cache.l2.isConfigured())
    );
    const hasStoreDb = Boolean(
      typeof this.#dbRepos?.sessions?.isTokenJtiRevoked === 'function' ||
      typeof this.#dbRepos?.revokedTokens?.isRevoked === 'function'
    );

    let externalConfirmedNonRevoked = false;
    let storeUnavailable = false;

    if (this.#cache && typeof this.#cache.isJtiRevoked === 'function') {
      try {
        const hit = await this.#cache.isJtiRevoked(cleanJti);
        if (hit) {
          this.#revokedTokens.set(cleanJti, this.#now() + 300_000);
          return true;
        }
        if (hasExternalCacheL2 && !hasStoreDb) {
          externalConfirmedNonRevoked = true;
        }
      } catch {
        storeUnavailable = true;
      }
    }

    if (hasStoreDb) {
      try {
        const dbHit = typeof this.#dbRepos?.sessions?.isTokenJtiRevoked === 'function'
          ? await this.#dbRepos.sessions.isTokenJtiRevoked(cleanJti)
          : await this.#dbRepos.revokedTokens.isRevoked(cleanJti);
        if (dbHit) {
          this.#revokedTokens.set(cleanJti, this.#now() + 300_000);
          return true;
        }
        externalConfirmedNonRevoked = true;
      } catch {
        throw new AuthRbacError('Revocation store unavailable', 503, 'REVOCATION_STORE_UNAVAILABLE');
      }
    }

    if (storeUnavailable && !externalConfirmedNonRevoked) {
      throw new AuthRbacError('Revocation store unavailable', 503, 'REVOCATION_STORE_UNAVAILABLE');
    }

    return false;
  }

  /**
   * Revokes a session access token (or raw JTI) across in-memory denylist, CacheManager, and PostgreSQL.
   * Synchronous in-memory denylist update occurs before the first await.
   *
   * @param {string} tokenOrJti
   * @param {{ exp?: number|string|Date|null, tenantId?: string|null, userId?: string|null, reason?: string }} [options={}]
   * @returns {Promise<{ revoked: boolean, jti: string, expiresAt: string }>}
   */
  async revokeSessionToken(tokenOrJti, { exp = null, tenantId = null, userId = null, reason = 'logout' } = {}) {
    if (typeof tokenOrJti !== 'string' || !tokenOrJti.trim()) {
      throw new AuthRbacError('Token or JTI is required for revocation', 400);
    }

    const trimmed = tokenOrJti.trim();
    let jti = null;
    let resolvedExpMs = null;
    let resolvedTenantId = tenantId ? validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId') : null;
    let resolvedUserId = userId ? validateIdentifier(userId, RESOURCE_ID_RE, 'userId') : null;

    if (trimmed.includes('.')) {
      const parts = trimmed.split('.');
      if (parts.length !== 3 || parts.some(p => !p || !BASE64URL_RE.test(p))) {
        throw new AuthRbacError('Invalid session token format', 401);
      }
      const [headerB64u, payloadB64u, sigB64u] = parts;
      const expectedSig = crypto
        .createHmac('sha256', this.#tokenSecret)
        .update(`${headerB64u}.${payloadB64u}`, 'utf8')
        .digest();
      const providedSig = Buffer.from(sigB64u, 'base64url');
      if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
        throw new AuthRbacError('Invalid session token signature', 401);
      }
      let payload;
      try {
        payload = JSON.parse(Buffer.from(payloadB64u, 'base64url').toString('utf8'));
      } catch {
        throw new AuthRbacError('Malformed session token payload', 401);
      }
      if (!payload || typeof payload.jti !== 'string' || !RESOURCE_ID_RE.test(payload.jti)) {
        throw new AuthRbacError('Session token missing valid jti', 400);
      }
      jti = payload.jti;
      if (typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
        resolvedExpMs = payload.exp;
      }
      if (!resolvedTenantId && typeof payload.tenantId === 'string' && TENANT_ID_RE.test(payload.tenantId)) {
        resolvedTenantId = payload.tenantId;
      }
      if (!resolvedUserId && typeof payload.userId === 'string' && RESOURCE_ID_RE.test(payload.userId)) {
        resolvedUserId = payload.userId;
      }
    } else {
      jti = validateIdentifier(trimmed, RESOURCE_ID_RE, 'jti');
    }

    if (exp !== null && exp !== undefined) {
      if (typeof exp === 'number' && Number.isFinite(exp)) {
        resolvedExpMs = exp;
      } else {
        const parsed = Date.parse(String(exp));
        if (Number.isFinite(parsed)) {
          resolvedExpMs = parsed;
        }
      }
    }

    const nowMs = this.#now();
    if (!Number.isFinite(resolvedExpMs)) {
      resolvedExpMs = nowMs + this.#defaultTokenTtlMs;
    }

    this.#pruneRevokedTokensMap();
    this.#revokedTokens.set(jti, resolvedExpMs);

    const cleanReason = typeof reason === 'string' && reason.trim() ? reason.trim().slice(0, 256) : 'logout';
    this.recordAudit({
      tenantId: resolvedTenantId,
      actorId: resolvedUserId,
      action: 'session.token_revoked',
      resource: `jti:${jti}`,
      outcome: 'allowed',
      statusCode: 200,
      details: { reason: cleanReason }
    });

    const ttlMs = resolvedExpMs - nowMs;
    const expiresAtIso = new Date(resolvedExpMs).toISOString();

    if (ttlMs > 0 && this.#cache && typeof this.#cache.revokeJti === 'function') {
      await this.#cache.revokeJti(jti, ttlMs);
    }

    if (this.#dbRepos?.sessions?.revokeTokenJti) {
      await this.#dbRepos.sessions.revokeTokenJti({
        jti,
        tenantId: resolvedTenantId,
        userId: resolvedUserId,
        reason: cleanReason,
        expiresAt: expiresAtIso
      });
    }

    return {
      revoked: true,
      jti,
      expiresAt: expiresAtIso
    };
  }

  /**
   * Issues a rotating refresh token bound to a session family.
   *
   * @param {{ tenantId: string, userId: string, role: string, familyId?: string|null, ttlMs?: number, ipAddress?: string|null, userAgent?: string|null }} params
   * @returns {Promise<{ sessionId: string, familyId: string, tenantId: string, userId: string, role: string, refreshToken: string, expiresAt: string, expiresAtMs: number }>}
   */
  async issueRefreshToken({
    tenantId,
    userId,
    role,
    familyId = null,
    ttlMs = this.#defaultRefreshTtlMs,
    ipAddress = null,
    userAgent = null
  } = {}) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    const cleanRole = validateRole(role);
    const effectiveFamilyId = familyId
      ? validateIdentifier(familyId, RESOURCE_ID_RE, 'familyId')
      : `fam_${crypto.randomBytes(12).toString('hex')}`;

    const effectiveTtl = Number(ttlMs ?? this.#defaultRefreshTtlMs);
    if (!Number.isFinite(effectiveTtl) || effectiveTtl <= 0) {
      throw new AuthRbacError('Refresh token ttlMs must be a positive finite number', 400);
    }

    const nowMs = this.#now();
    const expiresAtMs = nowMs + effectiveTtl;
    const expiresAt = new Date(expiresAtMs).toISOString();
    const sessionId = `ses_${crypto.randomBytes(16).toString('hex')}`;
    const rawRefreshToken = `secscan_rt_${crypto.randomBytes(32).toString('hex')}`;
    const refreshTokenHash = crypto.createHash('sha256').update(rawRefreshToken, 'utf8').digest('hex');

    const cleanIp = typeof ipAddress === 'string' && ipAddress.trim() ? ipAddress.trim().slice(0, 128) : null;
    const cleanUa = typeof userAgent === 'string' && userAgent.trim() ? userAgent.trim().slice(0, 512) : null;

    this.#refreshSessions.set(refreshTokenHash, {
      sessionId,
      tenantId: cleanTenant,
      userId: cleanUserId,
      role: cleanRole,
      refreshTokenHash,
      familyId: effectiveFamilyId,
      ipAddress: cleanIp,
      userAgent: cleanUa,
      expiresAt,
      expiresAtMs,
      revokedAt: null,
      revokedAtMs: null,
      usedAtMs: null
    });

    if (this.#dbRepos?.sessions?.createSession) {
      await this.#dbRepos.sessions.createSession({
        sessionId,
        tenantId: cleanTenant,
        userId: cleanUserId,
        role: cleanRole,
        refreshTokenHash,
        familyId: effectiveFamilyId,
        ipAddress: cleanIp,
        userAgent: cleanUa,
        expiresAt
      });
    }

    return {
      sessionId,
      familyId: effectiveFamilyId,
      tenantId: cleanTenant,
      userId: cleanUserId,
      role: cleanRole,
      refreshToken: rawRefreshToken,
      expiresAt,
      expiresAtMs
    };
  }

  /**
   * Revokes all refresh tokens belonging to a session family.
   *
   * @param {string} tenantId
   * @param {string} familyId
   * @returns {Promise<number>}
   */
  async revokeSessionFamily(tenantId, familyId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanFamilyId = validateIdentifier(familyId, RESOURCE_ID_RE, 'familyId');

    this.#revokedFamilies.add(cleanFamilyId);
    const nowMs = this.#now();
    const nowIso = new Date(nowMs).toISOString();
    let count = 0;

    for (const sess of this.#refreshSessions.values()) {
      if (sess.tenantId === cleanTenant && sess.familyId === cleanFamilyId && !sess.revokedAtMs) {
        sess.revokedAtMs = nowMs;
        sess.revokedAt = nowIso;
        count += 1;
      }
    }

    if (this.#dbRepos?.sessions?.revokeSessionFamily) {
      const dbCount = await this.#dbRepos.sessions.revokeSessionFamily(cleanTenant, cleanFamilyId);
      count = Math.max(count, Number(dbCount) || 0);
    }

    this.recordAudit({
      tenantId: cleanTenant,
      action: 'session.family_revoked',
      resource: `family:${cleanFamilyId}`,
      outcome: 'allowed',
      statusCode: 200,
      details: { revokedCount: count }
    });

    return count;
  }

  /**
   * Revokes a refresh token's session family (e.g. on explicit logout).
   *
   * @param {string} rawRefreshToken
   * @param {{ tenantId?: string|null }} [options={}]
   * @returns {Promise<number>}
   */
  async revokeRefreshToken(rawRefreshToken, { tenantId = null } = {}) {
    if (typeof rawRefreshToken !== 'string' || !rawRefreshToken.trim() || rawRefreshToken.length > 512) {
      return 0;
    }
    const refreshTokenHash = crypto.createHash('sha256').update(rawRefreshToken.trim(), 'utf8').digest('hex');
    let sess = this.#refreshSessions.get(refreshTokenHash) || null;
    if (!sess && this.#dbRepos?.sessions?.getSessionByRefreshHash) {
      sess = await this.#dbRepos.sessions.getSessionByRefreshHash(refreshTokenHash);
    }
    if (!sess) {
      return 0;
    }
    if (tenantId && sess.tenantId !== tenantId) {
      throw new AuthRbacError('Cross-tenant access denied', 403);
    }
    return await this.revokeSessionFamily(sess.tenantId, sess.familyId);
  }

  /**
   * Validates and rotates a refresh token, revoking the entire session family if token reuse is detected.
   *
   * @param {string} rawRefreshToken
   * @param {{ ipAddress?: string|null, userAgent?: string|null, accessTtlMs?: number|null, refreshTtlMs?: number }} [options={}]
   * @returns {Promise<object>}
   */
  async rotateRefreshToken(
    rawRefreshToken,
    { ipAddress = null, userAgent = null, accessTtlMs = null, refreshTtlMs = this.#defaultRefreshTtlMs } = {}
  ) {
    if (typeof rawRefreshToken !== 'string' || !rawRefreshToken.trim() || rawRefreshToken.length > 512) {
      throw new AuthRbacError('Invalid refresh token', 401);
    }

    const cleanRaw = rawRefreshToken.trim();
    const refreshTokenHash = crypto.createHash('sha256').update(cleanRaw, 'utf8').digest('hex');

    // Synchronous per-hash lock BEFORE any await so concurrent in-process callers cannot race past isReused
    const existingInflight = this.#inflightRefreshHashes.get(refreshTokenHash);
    if (existingInflight) {
      await existingInflight.catch(() => null);

      let dupSess = this.#refreshSessions.get(refreshTokenHash) || null;
      if (!dupSess && this.#dbRepos?.sessions?.getSessionByRefreshHash) {
        dupSess = await this.#dbRepos.sessions.getSessionByRefreshHash(refreshTokenHash);
      }
      if (!dupSess) {
        throw new AuthRbacError('Invalid refresh token', 401);
      }

      const dupExpMs = Number.isFinite(dupSess.expiresAtMs) ? dupSess.expiresAtMs : Date.parse(dupSess.expiresAt);
      const dupWasUsedOrRevoked = Boolean(
        dupSess.revokedAt ||
        dupSess.revokedAtMs ||
        dupSess.usedAtMs ||
        this.#revokedFamilies.has(dupSess.familyId)
      );
      if (!dupWasUsedOrRevoked && (!Number.isFinite(dupExpMs) || this.#now() >= dupExpMs)) {
        throw new AuthRbacError('Refresh token expired', 401);
      }

      await this.revokeSessionFamily(dupSess.tenantId, dupSess.familyId);
      this.recordAudit({
        tenantId: dupSess.tenantId,
        actorId: dupSess.userId,
        actorRole: dupSess.role,
        action: 'session.refresh_reuse_detected',
        resource: `family:${dupSess.familyId}`,
        outcome: 'denied',
        statusCode: 401
      });
      throw new AuthRbacError('Refresh token reuse detected; session family revoked', 401);
    }

    const localSess = this.#refreshSessions.get(refreshTokenHash) || null;
    const nowMs = this.#now();

    if (localSess) {
      const localIsReused = Boolean(
        localSess.revokedAt ||
        localSess.revokedAtMs ||
        localSess.usedAtMs ||
        this.#revokedFamilies.has(localSess.familyId)
      );
      if (localIsReused) {
        await this.revokeSessionFamily(localSess.tenantId, localSess.familyId);
        this.recordAudit({
          tenantId: localSess.tenantId,
          actorId: localSess.userId,
          actorRole: localSess.role,
          action: 'session.refresh_reuse_detected',
          resource: `family:${localSess.familyId}`,
          outcome: 'denied',
          statusCode: 401
        });
        throw new AuthRbacError('Refresh token reuse detected; session family revoked', 401);
      }

      const localExpMs = Number.isFinite(localSess.expiresAtMs) ? localSess.expiresAtMs : Date.parse(localSess.expiresAt);
      if (!Number.isFinite(localExpMs) || nowMs >= localExpMs) {
        throw new AuthRbacError('Refresh token expired', 401);
      }

      // Synchronously claim local session before first await
      localSess.usedAtMs = nowMs;
    }

    const rotationPromise = (async () => {
      let sess = localSess;
      if (!sess && this.#dbRepos?.sessions?.getSessionByRefreshHash) {
        const dbSess = await this.#dbRepos.sessions.getSessionByRefreshHash(refreshTokenHash);
        if (dbSess) {
          sess = {
            ...dbSess,
            expiresAtMs: Date.parse(dbSess.expiresAt),
            revokedAtMs: dbSess.revokedAt ? Date.parse(dbSess.revokedAt) : null,
            usedAtMs: dbSess.revokedAt ? Date.parse(dbSess.revokedAt) : null
          };
          this.#refreshSessions.set(refreshTokenHash, sess);
        }
      }

      if (!sess) {
        throw new AuthRbacError('Invalid refresh token', 401);
      }

      const isReused = Boolean(
        sess.revokedAt ||
        sess.revokedAtMs ||
        (sess !== localSess && sess.usedAtMs) ||
        this.#revokedFamilies.has(sess.familyId)
      );

      if (isReused) {
        await this.revokeSessionFamily(sess.tenantId, sess.familyId);
        this.recordAudit({
          tenantId: sess.tenantId,
          actorId: sess.userId,
          actorRole: sess.role,
          action: 'session.refresh_reuse_detected',
          resource: `family:${sess.familyId}`,
          outcome: 'denied',
          statusCode: 401
        });
        throw new AuthRbacError('Refresh token reuse detected; session family revoked', 401);
      }

      const expMs = Number.isFinite(sess.expiresAtMs) ? sess.expiresAtMs : Date.parse(sess.expiresAt);
      if (!Number.isFinite(expMs) || nowMs >= expMs) {
        throw new AuthRbacError('Refresh token expired', 401);
      }

      let userRecord = null;
      if (this.#dbRepos?.users?.getUser) {
        userRecord = await this.#dbRepos.users.getUser(sess.tenantId, sess.userId);
        if (userRecord) {
          userRecord = this.#syncLocalUserFromDb(userRecord);
        } else {
          this.#users.delete(`${sess.tenantId}\u0000${sess.userId}`);
        }
        if (!userRecord || userRecord.disabled) {
          await this.revokeSessionFamily(sess.tenantId, sess.familyId);
          throw new AuthRbacError('User account is disabled', 403);
        }
      } else {
        userRecord = this.#users.get(`${sess.tenantId}\u0000${sess.userId}`) || null;
        if (userRecord && userRecord.disabled) {
          await this.revokeSessionFamily(sess.tenantId, sess.familyId);
          throw new AuthRbacError('User account is disabled', 403);
        }
      }

      const effectiveRole = userRecord?.role || sess.role;
      const nowIso = new Date(nowMs).toISOString();
      sess.usedAtMs = nowMs;

      // Atomic CAS consumption in PostgreSQL BEFORE minting any new refresh/access token
      if (this.#dbRepos?.sessions) {
        if (typeof this.#dbRepos.sessions.consumeSession === 'function') {
          const consumed = await this.#dbRepos.sessions.consumeSession(sess.tenantId, sess.sessionId);
          if (!consumed) {
            sess.revokedAtMs = nowMs;
            sess.revokedAt = nowIso;
            await this.revokeSessionFamily(sess.tenantId, sess.familyId);
            this.recordAudit({
              tenantId: sess.tenantId,
              actorId: sess.userId,
              actorRole: effectiveRole,
              action: 'session.refresh_reuse_detected',
              resource: `family:${sess.familyId}`,
              outcome: 'denied',
              statusCode: 401
            });
            throw new AuthRbacError('Refresh token reuse detected; session family revoked', 401);
          }
        } else if (typeof this.#dbRepos.sessions.revokeSession === 'function') {
          const wallBeforeMs = Date.now();
          const revokedRow = await this.#dbRepos.sessions.revokeSession(sess.tenantId, sess.sessionId);
          const rowRevokedMs = revokedRow?.revokedAt ? Date.parse(revokedRow.revokedAt) : NaN;
          const wasAlreadyRevoked =
            !revokedRow ||
            (Number.isFinite(rowRevokedMs) &&
              Math.abs(wallBeforeMs - rowRevokedMs) < 60_000 &&
              rowRevokedMs < wallBeforeMs);
          if (wasAlreadyRevoked) {
            sess.revokedAtMs = nowMs;
            sess.revokedAt = nowIso;
            await this.revokeSessionFamily(sess.tenantId, sess.familyId);
            this.recordAudit({
              tenantId: sess.tenantId,
              actorId: sess.userId,
              actorRole: effectiveRole,
              action: 'session.refresh_reuse_detected',
              resource: `family:${sess.familyId}`,
              outcome: 'denied',
              statusCode: 401
            });
            throw new AuthRbacError('Refresh token reuse detected; session family revoked', 401);
          }
        }
      }

      sess.revokedAtMs = nowMs;
      sess.revokedAt = nowIso;

      if (this.#revokedFamilies.has(sess.familyId)) {
        await this.revokeSessionFamily(sess.tenantId, sess.familyId);
        throw new AuthRbacError('Refresh token reuse detected; session family revoked', 401);
      }

      const nextRefresh = await this.issueRefreshToken({
        tenantId: sess.tenantId,
        userId: sess.userId,
        role: effectiveRole,
        familyId: sess.familyId,
        ttlMs: refreshTtlMs,
        ipAddress,
        userAgent
      });

      const effectiveAccessTtl = Number.isFinite(Number(accessTtlMs)) && Number(accessTtlMs) > 0
        ? Number(accessTtlMs)
        : this.#defaultTokenTtlMs;
      const accessToken = this.signSessionToken({
        tenantId: sess.tenantId,
        userId: sess.userId,
        role: effectiveRole,
        ttlMs: effectiveAccessTtl
      });

      this.recordAudit({
        tenantId: sess.tenantId,
        actorId: sess.userId,
        actorRole: effectiveRole,
        action: 'session.refreshed',
        resource: `session:${nextRefresh.sessionId}`,
        outcome: 'allowed',
        statusCode: 200
      });

      return {
        token: accessToken,
        accessToken,
        refreshToken: nextRefresh.refreshToken,
        sessionId: nextRefresh.sessionId,
        familyId: sess.familyId,
        tenantId: sess.tenantId,
        userId: sess.userId,
        role: effectiveRole,
        expiresIn: Math.floor(effectiveAccessTtl / 1000),
        refreshExpiresAt: nextRefresh.expiresAt
      };
    })();

    this.#inflightRefreshHashes.set(refreshTokenHash, rotationPromise);
    try {
      return await rotationPromise;
    } finally {
      if (this.#inflightRefreshHashes.get(refreshTokenHash) === rotationPromise) {
        this.#inflightRefreshHashes.delete(refreshTokenHash);
      }
    }
  }

  /**
   * Computes live effective permissions for an authenticated or synthetic principal
   * using local tenant role policy, user allow/deny overrides, and optional API key scope.
   *
   * @param {object} principal
   * @returns {string[]}
   */
  getPrincipalEffectivePermissions(principal) {
    if (!principal || typeof principal !== 'object' || !principal.tenantId || !ROLES.includes(principal.role)) {
      return [];
    }
    const localUser = principal.userId
      ? this.#users.get(`${principal.tenantId}\u0000${principal.userId}`) || null
      : null;
    const localKey = principal.keyId
      ? this.#apiKeys.get(principal.keyId) || null
      : null;

    const allowPermissions = Array.isArray(principal.allowPermissions)
      ? principal.allowPermissions
      : (localUser && (principal.authType !== 'apiKey' || principal.role === localUser.role)
          ? (localUser.allowPermissions || [])
          : []);
    const denyPermissions = Array.isArray(principal.denyPermissions)
      ? principal.denyPermissions
      : (localUser?.denyPermissions || []);
    const scopedPermissions = Array.isArray(principal.scopedPermissions)
      ? principal.scopedPermissions
      : (principal.authType === 'apiKey' && Array.isArray(localKey?.permissions)
          ? localKey.permissions
          : null);

    return resolveEffectivePermissions({
      role: principal.role,
      rolePolicyPermissions: this.#getRolePolicyOverride(principal.tenantId, principal.role),
      allowPermissions,
      denyPermissions,
      scopedPermissions
    });
  }

  /**
   * Enforces BOTH RBAC granular permissions (with tenant role policy + per-user allow/deny + API key scope)
   * and strict cross-tenant isolation.
   *
   * @param {{ tenantId: string, userId?: string|null, keyId?: string|null, role: string, permissions?: string[] }} principal
   * @param {string|null} permission
   * @param {{ targetTenantId?: string|null }} [options={}]
   * @returns {{ allowed: true, principal: object, permission: string|null, tenantId: string }}
   */
  authorize(principal, permission, { targetTenantId } = {}) {
    if (
      !principal ||
      typeof principal !== 'object' ||
      typeof principal.tenantId !== 'string' ||
      !TENANT_ID_RE.test(principal.tenantId) ||
      typeof principal.role !== 'string'
    ) {
      throw new AuthRbacError('Authentication required', 401);
    }

    if (!ROLES.includes(principal.role)) {
      this.recordAudit({
        tenantId: principal.tenantId,
        actorId: principal.userId || principal.keyId || null,
        actorRole: principal.role,
        action: 'authz.invalid_role',
        outcome: 'denied',
        statusCode: 403
      });
      throw new AuthRbacError('Invalid role', 403);
    }

    if (targetTenantId !== undefined && targetTenantId !== null) {
      if (typeof targetTenantId !== 'string' || principal.tenantId !== targetTenantId) {
        this.recordAudit({
          tenantId: principal.tenantId,
          actorId: principal.userId || principal.keyId || null,
          actorRole: principal.role,
          action: 'authz.cross_tenant_denied',
          resource: `tenant:${String(targetTenantId)}`,
          outcome: 'denied',
          statusCode: 403,
          details: { permission: permission ?? null, targetTenantId: String(targetTenantId) }
        });
        throw new AuthRbacError('Cross-tenant access denied', 403);
      }
    }

    if (permission !== undefined && permission !== null) {
      if (typeof permission !== 'string' || !permission.trim()) {
        throw new AuthRbacError('Invalid permission specification', 403);
      }
      const cleanPerm = permission.trim();
      const effectivePermissions = Array.isArray(principal.permissions)
        ? principal.permissions
        : this.getPrincipalEffectivePermissions(principal);
      const grantedSet = new Set(effectivePermissions);
      const allowed = grantedSet.has('*') || grantedSet.has(cleanPerm);
      if (!allowed) {
        this.recordAudit({
          tenantId: principal.tenantId,
          actorId: principal.userId || principal.keyId || null,
          actorRole: principal.role,
          action: 'authz.forbidden',
          resource: `permission:${cleanPerm}`,
          outcome: 'denied',
          statusCode: 403,
          details: { permission: cleanPerm, role: principal.role }
        });
        const err = new AuthRbacError(`Permission denied: ${cleanPerm}`, 403, 'PERMISSION_DENIED');
        err.requiredPermission = cleanPerm;
        err.role = principal.role;
        throw err;
      }
    }

    return {
      allowed: true,
      principal,
      permission: permission ? String(permission).trim() : null,
      tenantId: targetTenantId || principal.tenantId
    };
  }
}

function writeHttpAuthError(res, statusCode, message, extra = null) {
  const payload = extra && typeof extra === 'object' ? { error: message, ...extra } : { error: message };
  if (!res || typeof res !== 'object') return;
  if (typeof res.status === 'function' && typeof res.json === 'function') {
    res.status(statusCode).json(payload);
    return;
  }
  if (typeof res.writeHead === 'function' && typeof res.end === 'function') {
    if (!res.headersSent) {
      res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(payload));
    }
    return;
  }
  res.statusCode = statusCode;
  res.body = payload;
}

function extractRequestPathnameAndQuery(req) {
  const rawUrl = String(req?.url || req?.path || '/');
  if (/[\u0000-\u001f\u007f]/.test(rawUrl)) {
    throw new AuthRbacError('Malformed request URL', 400);
  }
  const rawPath = rawUrl.split('?')[0];
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e|\\/i.test(rawPath)) {
    throw new AuthRbacError('Access denied', 403);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl, 'http://127.0.0.1');
  } catch {
    throw new AuthRbacError('Malformed request URL', 400);
  }
  return {
    pathname: parsed.pathname,
    queryTenantId: parsed.searchParams.get('tenantId')
  };
}

const STATE_CHANGING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Safely parses an HTTP `Cookie` header into a plain key-value map,
 * rejecting prototype-pollution keys and capping total parsed entries.
 *
 * @param {string|string[]|null|undefined} cookieHeader
 * @returns {Record<string, string>}
 */
export function parseCookieHeader(cookieHeader) {
  const out = Object.create(null);
  const raw = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : cookieHeader;
  if (typeof raw !== 'string' || !raw.trim()) {
    return out;
  }

  const parts = raw.split(';');
  const maxCookies = Math.min(parts.length, 64);
  for (let i = 0; i < maxCookies; i += 1) {
    const part = parts[i];
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    if (!key || FORBIDDEN_OBJECT_KEYS.has(key)) continue;
    let val = part.slice(eqIdx + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    try {
      val = decodeURIComponent(val);
    } catch {
      // Keep raw value if percent-encoding is malformed
    }
    out[key] = val;
  }
  return out;
}

function timingSafeCsrfEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b || a.length > 512 || b.length > 512) {
    return false;
  }
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  if (aBuf.length !== bBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

/**
 * Creates a fail-closed authentication and RBAC authorization middleware.
 * Supports `Authorization: Bearer <token>` and `Cookie: secscan_session=<token>`
 * (with double-submit `X-CSRF-Token` enforcement on mutating methods), JTI revocation checks,
 * and optional rate limiter hooks. When `enabled === false`, preserves local-single-user mode.
 *
 * @param {AuthRbacStore} store
 * @param {{
 *   enabled?: boolean,
 *   publicPaths?: string[],
 *   permission?: string|null,
 *   resolvePolicy?: Function,
 *   rateLimiter?: Function|{ check?: Function, consume?: Function }|null,
 *   cookieName?: string,
 *   csrfCookieName?: string,
 *   csrfHeaderName?: string
 * }} [options={}]
 * @returns {(req: object, res?: object, nextOrOptions?: Function|object) => Promise<object>}
 */
export function createAuthMiddleware(store, options = {}) {
  const {
    enabled = false,
    publicPaths = ['/healthz'],
    permission: defaultPermission = null,
    resolvePolicy = null,
    rateLimiter = null,
    cookieName = 'secscan_session',
    csrfCookieName = 'secscan_csrf',
    csrfHeaderName = 'x-csrf-token'
  } = options || {};

  if (enabled && !(store instanceof AuthRbacStore)) {
    throw new AuthRbacError('AuthRbacStore instance required when auth middleware is enabled', 500);
  }

  const publicSet = new Set(
    Array.isArray(publicPaths)
      ? publicPaths.map(p => String(p || '').trim()).filter(Boolean)
      : ['/healthz']
  );

  return async function authMiddleware(req, res = null, nextOrOptions = null) {
    if (!enabled) {
      if (req && typeof req === 'object') {
        req.auth = { mode: 'local-single-user', authenticated: true };
      }
      if (typeof nextOrOptions === 'function') {
        nextOrOptions();
      }
      return { allowed: true, mode: 'local-single-user' };
    }

    let pathname;
    let queryTenantId;
    try {
      ({ pathname, queryTenantId } = extractRequestPathnameAndQuery(req));
    } catch (err) {
      const code = err instanceof AuthRbacError ? err.statusCode : 400;
      writeHttpAuthError(res, code, err.message);
      return { allowed: false, statusCode: code, error: err.message };
    }

    if (publicSet.has(pathname)) {
      if (req && typeof req === 'object') {
        req.auth = { mode: 'public', authenticated: false };
      }
      if (typeof nextOrOptions === 'function') {
        nextOrOptions();
      }
      return { allowed: true, mode: 'public' };
    }

    const headers = req?.headers && typeof req.headers === 'object' ? req.headers : {};
    const method = String(req?.method || 'GET').trim().toUpperCase();
    const authHeader = headers.authorization ?? headers.Authorization;

    let token = null;
    let authSource = null;

    if (authHeader !== undefined) {
      if (typeof authHeader !== 'string' || !/^Bearer\s+\S+$/i.test(authHeader.trim())) {
        store.recordAudit({
          action: 'auth.missing_or_invalid_header',
          resource: pathname,
          outcome: 'denied',
          statusCode: 401
        });
        writeHttpAuthError(res, 401, 'Missing or invalid Authorization Bearer token');
        return { allowed: false, statusCode: 401, error: 'Missing or invalid Authorization Bearer token' };
      }
      token = authHeader.trim().replace(/^Bearer\s+/i, '').trim();
      authSource = 'bearer';
    } else {
      const cookies = parseCookieHeader(headers.cookie ?? headers.Cookie);
      const cookieTok = cookies[cookieName];
      if (typeof cookieTok === 'string' && cookieTok.trim()) {
        token = cookieTok.trim();
        authSource = 'cookie';
        if (STATE_CHANGING_HTTP_METHODS.has(method)) {
          const csrfCookie = cookies[csrfCookieName];
          const csrfHeaderRaw =
            headers[csrfHeaderName] ??
            headers['X-CSRF-Token'] ??
            headers['x-csrf-token'] ??
            headers['x-xsrf-token'];
          const csrfHeader = Array.isArray(csrfHeaderRaw) ? csrfHeaderRaw[0] : csrfHeaderRaw;
          if (!timingSafeCsrfEqual(csrfHeader, csrfCookie)) {
            store.recordAudit({
              action: 'auth.csrf_rejected',
              resource: pathname,
              outcome: 'denied',
              statusCode: 403
            });
            writeHttpAuthError(res, 403, 'Invalid or missing CSRF token');
            return { allowed: false, statusCode: 403, error: 'Invalid or missing CSRF token' };
          }
        }
      }
    }

    if (!token) {
      store.recordAudit({
        action: 'auth.missing_or_invalid_header',
        resource: pathname,
        outcome: 'denied',
        statusCode: 401
      });
      writeHttpAuthError(res, 401, 'Missing or invalid Authorization Bearer token');
      return { allowed: false, statusCode: 401, error: 'Missing or invalid Authorization Bearer token' };
    }

    let principal;
    try {
      if (token.split('.').length === 3) {
        principal = store.verifySessionToken(token);
        if (principal.jti && (await store.isTokenRevokedAsync(principal.jti))) {
          throw new AuthRbacError('Session token revoked', 401);
        }
      } else {
        principal = await store.verifyApiKeyAsync(token);
      }
      let liveUser = null;
      if (principal.userId) {
        const { authoritative, user: resolvedUser } = await store.resolveLiveUserAsync(principal.tenantId, principal.userId);
        liveUser = resolvedUser;
        if (authoritative) {
          if (!liveUser || liveUser.disabled === true) {
            throw new AuthRbacError('User account disabled', 401);
          }
          if (principal.authType === 'session') {
            principal.role = liveUser.role;
          } else if (principal.authType === 'apiKey') {
            const allowedForLiveUser = ALLOWED_DELEGATED_ROLES[liveUser.role] || [];
            if (!allowedForLiveUser.includes(principal.role)) {
              principal.role = liveUser.role;
            }
          }
        } else if (liveUser) {
          if (liveUser.disabled) {
            throw new AuthRbacError('User account disabled', 401);
          }
          if (principal.authType === 'session') {
            principal.role = liveUser.role;
          } else if (principal.authType === 'apiKey') {
            const allowedForLiveUser = ALLOWED_DELEGATED_ROLES[liveUser.role] || [];
            if (!allowedForLiveUser.includes(principal.role)) {
              principal.role = liveUser.role;
            }
          }
        }
      }

      const rolePolicyPermissions = await store.resolveLiveRolePolicyAsync(principal.tenantId, principal.role);
      const userAllow = liveUser && (principal.authType !== 'apiKey' || principal.role === liveUser.role)
        ? (liveUser.allowPermissions || [])
        : [];
      const userDeny = liveUser ? (liveUser.denyPermissions || []) : [];
      const scopedPermissions = principal.authType === 'apiKey' && Array.isArray(principal.permissions)
        ? principal.permissions
        : null;

      const effectivePermissions = resolveEffectivePermissions({
        role: principal.role,
        rolePolicyPermissions,
        allowPermissions: userAllow,
        denyPermissions: userDeny,
        scopedPermissions
      });

      principal.allowPermissions = Array.isArray(liveUser?.allowPermissions) ? [...liveUser.allowPermissions] : [];
      principal.denyPermissions = Array.isArray(liveUser?.denyPermissions) ? [...liveUser.denyPermissions] : [];
      if (scopedPermissions !== null) {
        principal.scopedPermissions = [...scopedPermissions];
      }
      principal.permissions = effectivePermissions;
    } catch (err) {
      const statusCode =
        err instanceof AuthRbacError && (err.statusCode === 403 || err.statusCode === 503)
          ? err.statusCode
          : 401;
      store.recordAudit({
        action: 'auth.token_rejected',
        resource: pathname,
        outcome: 'denied',
        statusCode,
        details: { reason: err.message }
      });
      writeHttpAuthError(res, statusCode, err.message || 'Authentication failed');
      return { allowed: false, statusCode, error: err.message || 'Authentication failed' };
    }

    if (rateLimiter) {
      let rlOutcome = null;
      if (typeof rateLimiter === 'function') {
        rlOutcome = await rateLimiter(req, { principal, pathname, authSource });
      } else if (typeof rateLimiter.check === 'function') {
        rlOutcome = await rateLimiter.check(req, { principal, pathname, authSource });
      }
      if (rlOutcome && rlOutcome.allowed === false) {
        const retryAfter = rlOutcome.retryAfterSec || 60;
        if (res && typeof res.setHeader === 'function') {
          res.setHeader('Retry-After', String(retryAfter));
        }
        writeHttpAuthError(res, 429, rlOutcome.error || 'Rate limit exceeded');
        return { allowed: false, statusCode: 429, error: rlOutcome.error || 'Rate limit exceeded' };
      }
    }

    const callOpts =
      nextOrOptions && typeof nextOrOptions === 'object' && typeof nextOrOptions !== 'function'
        ? nextOrOptions
        : {};
    const policy = typeof resolvePolicy === 'function' ? (resolvePolicy(req, pathname) || {}) : {};

    const headerTenantRaw = headers['x-tenant-id'] ?? headers['X-Tenant-Id'];
    if (Array.isArray(headerTenantRaw)) {
      writeHttpAuthError(res, 400, 'Duplicate X-Tenant-Id header');
      return { allowed: false, statusCode: 400, error: 'Duplicate X-Tenant-Id header' };
    }
    const headerTenantId = typeof headerTenantRaw === 'string' && headerTenantRaw.trim()
      ? headerTenantRaw.trim()
      : null;

    if (headerTenantId && queryTenantId && headerTenantId !== queryTenantId) {
      store.recordAudit({
        tenantId: principal.tenantId,
        actorId: principal.userId || principal.keyId || null,
        actorRole: principal.role,
        action: 'authz.conflicting_tenant_headers',
        resource: pathname,
        outcome: 'denied',
        statusCode: 403
      });
      writeHttpAuthError(res, 403, 'Cross-tenant access denied');
      return { allowed: false, statusCode: 403, error: 'Cross-tenant access denied' };
    }

    const effectivePermission = callOpts.permission ?? policy.permission ?? defaultPermission ?? null;
    const effectiveTargetTenantId =
      callOpts.targetTenantId ??
      policy.targetTenantId ??
      req?.targetTenantId ??
      headerTenantId ??
      queryTenantId ??
      undefined;

    try {
      store.authorize(principal, effectivePermission, { targetTenantId: effectiveTargetTenantId });
    } catch (err) {
      const statusCode = err instanceof AuthRbacError ? err.statusCode : 403;
      if (err instanceof AuthRbacError && err.code === 'PERMISSION_DENIED') {
        const reqPerm = err.requiredPermission ?? effectivePermission;
        const role = err.role ?? principal.role;
        const hint = `Ask a tenant administrator to grant '${reqPerm}' to your role or user account.`;
        writeHttpAuthError(res, statusCode, err.message, {
          code: 'PERMISSION_DENIED',
          requiredPermission: reqPerm,
          role,
          hint
        });
        return {
          allowed: false,
          statusCode,
          error: err.message,
          code: 'PERMISSION_DENIED',
          requiredPermission: reqPerm,
          role,
          hint
        };
      }
      writeHttpAuthError(res, statusCode, err.message);
      return { allowed: false, statusCode, error: err.message };
    }

    store.recordAudit({
      tenantId: principal.tenantId,
      actorId: principal.userId || principal.keyId || null,
      actorRole: principal.role,
      action: 'auth.request_allowed',
      resource: pathname,
      outcome: 'allowed',
      statusCode: 200,
      details: { permission: effectivePermission, authSource }
    });

    if (req && typeof req === 'object') {
      req.auth = { mode: 'multi-tenant', authenticated: true, authSource, principal };
    }

    if (typeof nextOrOptions === 'function') {
      nextOrOptions();
    }

    return { allowed: true, mode: 'multi-tenant', authSource, principal };
  };
}
