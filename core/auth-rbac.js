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

export const ROLE_PERMISSIONS = Object.freeze({
  admin: Object.freeze(['*']),
  analyst: Object.freeze([
    'scans:read',
    'scans:write',
    'reports:read',
    'vault:read',
    'issues:sync',
    'easm:read',
    'easm:write'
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

const ALLOWED_DELEGATED_ROLES = Object.freeze({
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
  #auditLog = [];
  #tokenSecret;
  #defaultTokenTtlMs;
  #now;

  /**
   * @param {{ tokenSecret?: Buffer|string, defaultTokenTtlMs?: number, strict?: boolean, now?: () => number }} [options={}]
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
    this.#now = typeof options.now === 'function' ? options.now : () => Date.now();
  }

  #requireOrg(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const org = this.#orgs.get(cleanTenant);
    if (!org) {
      throw new AuthRbacError(`Organization "${cleanTenant}" not found`, 404);
    }
    return org;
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
   * @param {{ userId?: string, tenantId: string, email?: string, password?: string, role?: string }} params
   * @returns {{ userId: string, tenantId: string, email: string|null, role: string, disabled: boolean, createdAt: string }}
   */
  createUser({ userId, tenantId, email = null, password, role = 'viewer' } = {}) {
    const org = this.#requireOrg(tenantId);
    const cleanRole = validateRole(role);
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
      createdAt: new Date(this.#now()).toISOString()
    };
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

    return {
      userId: user.userId,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
      disabled: user.disabled,
      createdAt: user.createdAt
    };
  }

  getUser(tenantId, userId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
    const user = this.#users.get(`${cleanTenant}\u0000${cleanUserId}`);
    if (!user) return null;
    return {
      userId: user.userId,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
      disabled: user.disabled,
      createdAt: user.createdAt
    };
  }

  listUsers(tenantId) {
    const cleanTenant = validateIdentifier(tenantId, TENANT_ID_RE, 'tenantId');
    const out = [];
    for (const user of this.#users.values()) {
      if (user.tenantId === cleanTenant) {
        out.push({
          userId: user.userId,
          tenantId: user.tenantId,
          email: user.email,
          role: user.role,
          disabled: user.disabled,
          createdAt: user.createdAt
        });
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
   * Creates an API key; stores ONLY SHA-256 hash + prefix and returns the raw key ONCE.
   *
   * @param {{ tenantId: string, userId?: string|null, role?: string, name?: string, expiresInMs?: number|null, expiresAt?: string|number|null }} params
   * @returns {{ keyId: string, tenantId: string, userId: string|null, role: string, name: string, prefix: string, apiKey: string, createdAt: string, expiresAt: string|null }}
   */
  createApiKey({
    tenantId,
    userId = null,
    role = undefined,
    name = 'api-key',
    expiresInMs = null,
    expiresAt = null
  } = {}) {
    const org = this.#requireOrg(tenantId);
    let effectiveRole;
    let cleanUserId = null;

    if (userId !== null && userId !== undefined) {
      cleanUserId = validateIdentifier(userId, RESOURCE_ID_RE, 'userId');
      const user = this.#users.get(`${org.tenantId}\u0000${cleanUserId}`);
      if (!user) {
        throw new AuthRbacError(`User "${cleanUserId}" not found in tenant "${org.tenantId}"`, 404);
      }
      effectiveRole = role === undefined ? user.role : validateRole(role);
      const allowedForUser = ALLOWED_DELEGATED_ROLES[user.role] || [];
      if (!allowedForUser.includes(effectiveRole)) {
        throw new AuthRbacError('API key role cannot exceed user role', 403);
      }
    } else {
      effectiveRole = role === undefined ? 'viewer' : validateRole(role);
    }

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
      details: { prefix, name: cleanName }
    });

    return {
      keyId,
      tenantId: org.tenantId,
      userId: cleanUserId,
      role: effectiveRole,
      name: cleanName,
      prefix,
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
      role: matched.role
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

  /**
   * Enforces BOTH RBAC role permissions and strict cross-tenant isolation.
   *
   * @param {{ tenantId: string, userId?: string|null, keyId?: string|null, role: string }} principal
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
      const granted = ROLE_PERMISSIONS[principal.role] || [];
      if (!granted.includes('*') && !granted.includes(cleanPerm)) {
        this.recordAudit({
          tenantId: principal.tenantId,
          actorId: principal.userId || principal.keyId || null,
          actorRole: principal.role,
          action: 'authz.forbidden',
          resource: `permission:${cleanPerm}`,
          outcome: 'denied',
          statusCode: 403,
          details: { permission: cleanPerm }
        });
        throw new AuthRbacError(`Permission denied: ${cleanPerm}`, 403);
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

function writeHttpAuthError(res, statusCode, message) {
  if (!res || typeof res !== 'object') return;
  if (typeof res.status === 'function' && typeof res.json === 'function') {
    res.status(statusCode).json({ error: message });
    return;
  }
  if (typeof res.writeHead === 'function' && typeof res.end === 'function') {
    if (!res.headersSent) {
      res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: message }));
    }
    return;
  }
  res.statusCode = statusCode;
  res.body = { error: message };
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

/**
 * Creates a fail-closed authentication and RBAC authorization middleware.
 * When `enabled === false`, preserves default localhost single-user mode cleanly.
 *
 * @param {AuthRbacStore} store
 * @param {{ enabled?: boolean, publicPaths?: string[], permission?: string|null, resolvePolicy?: Function }} [options={}]
 * @returns {(req: object, res?: object, nextOrOptions?: Function|object) => Promise<object>}
 */
export function createAuthMiddleware(store, options = {}) {
  const {
    enabled = false,
    publicPaths = ['/healthz'],
    permission: defaultPermission = null,
    resolvePolicy = null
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
    const authHeader = headers.authorization ?? headers.Authorization;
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

    const token = authHeader.trim().replace(/^Bearer\s+/i, '').trim();
    let principal;
    try {
      if (token.split('.').length === 3) {
        principal = store.verifySessionToken(token);
      } else {
        principal = store.verifyApiKey(token);
      }
    } catch (err) {
      const statusCode = err instanceof AuthRbacError && err.statusCode === 401 ? 401 : 401;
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
      details: { permission: effectivePermission }
    });

    if (req && typeof req === 'object') {
      req.auth = { mode: 'multi-tenant', authenticated: true, principal };
    }

    if (typeof nextOrOptions === 'function') {
      nextOrOptions();
    }

    return { allowed: true, mode: 'multi-tenant', principal };
  };
}
