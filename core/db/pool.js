const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const closedPools = new WeakSet();

const DEFAULTS = Object.freeze({
  POOL_MAX: 20,
  IDLE_TIMEOUT_MS: 30_000,
  CONNECT_TIMEOUT_MS: 5_000,
  STATEMENT_TIMEOUT_MS: 15_000,
  PG_PORT: 5_432
});

/**
 * Recursively rejects prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 * on plain option objects.
 *
 * @param {unknown} value
 * @param {Set<object>} [seen=new Set()]
 */
function assertSafeObjectKeys(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (value instanceof Date || value instanceof RegExp || Buffer.isBuffer(value)) return;
  if (seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertSafeObjectKeys(value[i], seen);
    }
    return;
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`Rejected configuration containing forbidden key "${key}"`);
    }
    assertSafeObjectKeys(value[key], seen);
  }
}

/**
 * Redacts connection URLs, embedded credentials, and password key-value pairs from
 * arbitrary text or error messages so secrets are never leaked in logs or responses.
 *
 * @param {unknown} input
 * @returns {string}
 */
export function redactCredentials(input) {
  const raw = input instanceof Error
    ? String(input.message || 'Unknown database error')
    : String(input ?? '');

  return raw
    .replace(/(postgres(?:ql)?:\/\/)([^\s/@]+(?::[^\s/@]*)?)@/gi, '$1[REDACTED]@')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1[REDACTED]:[REDACTED]@')
    .replace(/((?:password|passwd|pwd|pgpassword|secret|token)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1[REDACTED]');
}

function parseBoundedInt(rawValue, fallback, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (rawValue === undefined || rawValue === null) {
    return fallback;
  }
  const str = String(rawValue).trim();
  if (!str) {
    return fallback;
  }
  if (!/^-?\d+$/.test(str)) {
    throw new Error(`Invalid ${name}: expected an integer`);
  }
  const parsed = Number.parseInt(str, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid ${name}: expected integer between ${min} and ${max}`);
  }
  return parsed;
}

function resolveSslOption(rawSsl, urlSslMode = '') {
  const hasExplicit = rawSsl !== undefined && rawSsl !== null && String(rawSsl).trim() !== '';
  const mode = hasExplicit
    ? String(rawSsl).trim().toLowerCase()
    : String(urlSslMode || '').trim().toLowerCase();

  if (!mode) {
    return false;
  }

  switch (mode) {
    case 'false':
    case 'disable':
    case 'no':
    case '0':
      return false;
    case 'require':
      // Matches PostgreSQL sslmode=require (TLS transport encryption without CA/hostname verification).
      // Use 'verify-full' in production deployments with trusted CA certificates.
      return { rejectUnauthorized: false };
    case 'verify-full':
    case 'verify-ca':
    case 'true':
    case 'yes':
    case '1':
      return { rejectUnauthorized: true };
    default:
      if (hasExplicit) {
        throw new Error('Invalid DATABASE_SSL value: expected "require", "verify-full", or "false"');
      }
      return false;
  }
}

/**
 * Parses PostgreSQL pool configuration from environment variables without exposing
 * secrets in validation errors.
 *
 * @param {Record<string, string|undefined>} [env=process.env]
 * @returns {object}
 */
export function parsePgConfig(env = process.env) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    throw new Error('Environment configuration must be an object');
  }

  const max = parseBoundedInt(env.DATABASE_POOL_MAX, DEFAULTS.POOL_MAX, 'DATABASE_POOL_MAX', {
    min: 1,
    max: 500
  });
  const idleTimeoutMillis = parseBoundedInt(
    env.DATABASE_IDLE_TIMEOUT_MS,
    DEFAULTS.IDLE_TIMEOUT_MS,
    'DATABASE_IDLE_TIMEOUT_MS',
    { min: 0, max: 3_600_000 }
  );
  const connectionTimeoutMillis = parseBoundedInt(
    env.DATABASE_CONNECT_TIMEOUT_MS,
    DEFAULTS.CONNECT_TIMEOUT_MS,
    'DATABASE_CONNECT_TIMEOUT_MS',
    { min: 100, max: 300_000 }
  );
  const statement_timeout = parseBoundedInt(
    env.DATABASE_STATEMENT_TIMEOUT_MS,
    DEFAULTS.STATEMENT_TIMEOUT_MS,
    'DATABASE_STATEMENT_TIMEOUT_MS',
    { min: 0, max: 3_600_000 }
  );

  const rawDatabaseUrl = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';

  if (rawDatabaseUrl) {
    let parsedUrl;
    try {
      parsedUrl = new URL(rawDatabaseUrl);
    } catch {
      // Never echo the raw DATABASE_URL (which may contain credentials) in error messages.
      throw new Error('Invalid DATABASE_URL format');
    }

    if (parsedUrl.protocol !== 'postgres:' && parsedUrl.protocol !== 'postgresql:') {
      throw new Error('Invalid DATABASE_URL protocol: expected postgres:// or postgresql://');
    }

    const urlSslMode = parsedUrl.searchParams.get('sslmode') || '';
    const ssl = resolveSslOption(env.DATABASE_SSL, urlSslMode);

    let connectionString = rawDatabaseUrl;
    if (env.DATABASE_SSL !== undefined && env.DATABASE_SSL !== null && String(env.DATABASE_SSL).trim() !== '' && urlSslMode) {
      parsedUrl.searchParams.delete('sslmode');
      connectionString = parsedUrl.toString();
    }

    return {
      connectionString,
      ssl,
      max,
      idleTimeoutMillis,
      connectionTimeoutMillis,
      statement_timeout
    };
  }

  const ssl = resolveSslOption(env.DATABASE_SSL, '');
  const port = parseBoundedInt(env.PGPORT, DEFAULTS.PG_PORT, 'PGPORT', {
    min: 1,
    max: 65_535
  });

  const config = {
    host: typeof env.PGHOST === 'string' && env.PGHOST.trim() ? env.PGHOST.trim() : 'localhost',
    port,
    ssl,
    max,
    idleTimeoutMillis,
    connectionTimeoutMillis,
    statement_timeout
  };

  if (typeof env.PGDATABASE === 'string' && env.PGDATABASE.trim()) {
    config.database = env.PGDATABASE.trim();
  }
  if (typeof env.PGUSER === 'string' && env.PGUSER.trim()) {
    config.user = env.PGUSER.trim();
  }
  if (env.PGPASSWORD !== undefined && env.PGPASSWORD !== null && String(env.PGPASSWORD) !== '') {
    config.password = String(env.PGPASSWORD);
  }

  return config;
}

/**
 * Lazily creates a PostgreSQL connection pool using `pg`, or accepts an injected
 * `pool` / `PoolClass` for offline unit testing.
 *
 * @param {object} [options={}]
 * @returns {Promise<object>}
 */
export async function createPgPool(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new Error('Pool options must be an object');
  }

  // Validate only serializable configuration keys; skip live Pool/PoolClass instances.
  for (const key of Object.getOwnPropertyNames(options)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`Rejected pool option containing forbidden key "${key}"`);
    }
  }
  if (options.env && options.env !== process.env) {
    assertSafeObjectKeys(options.env);
  }

  if (options.pool) {
    if (typeof options.pool.query !== 'function') {
      throw new Error('Injected pool must provide a query() method');
    }
    return options.pool;
  }

  const baseEnv = options.env || process.env;
  const effectiveEnv = Object.create(null);
  for (const key of [
    'DATABASE_URL',
    'DATABASE_SSL',
    'DATABASE_POOL_MAX',
    'DATABASE_IDLE_TIMEOUT_MS',
    'DATABASE_CONNECT_TIMEOUT_MS',
    'DATABASE_STATEMENT_TIMEOUT_MS',
    'PGHOST',
    'PGPORT',
    'PGDATABASE',
    'PGUSER',
    'PGPASSWORD'
  ]) {
    if (Object.hasOwn(baseEnv, key) && baseEnv[key] !== undefined) {
      effectiveEnv[key] = baseEnv[key];
    }
  }

  if (options.databaseUrl !== undefined && options.databaseUrl !== null) {
    effectiveEnv.DATABASE_URL = String(options.databaseUrl);
  }
  if (options.ssl !== undefined && typeof options.ssl !== 'object') {
    effectiveEnv.DATABASE_SSL = String(options.ssl);
  }
  if (options.max !== undefined) {
    effectiveEnv.DATABASE_POOL_MAX = String(options.max);
  }
  if (options.idleTimeoutMillis !== undefined) {
    effectiveEnv.DATABASE_IDLE_TIMEOUT_MS = String(options.idleTimeoutMillis);
  }
  if (options.connectionTimeoutMillis !== undefined) {
    effectiveEnv.DATABASE_CONNECT_TIMEOUT_MS = String(options.connectionTimeoutMillis);
  }
  if (options.statementTimeoutMs !== undefined) {
    effectiveEnv.DATABASE_STATEMENT_TIMEOUT_MS = String(options.statementTimeoutMs);
  }

  const config = parsePgConfig(effectiveEnv);
  if (options.ssl && typeof options.ssl === 'object') {
    assertSafeObjectKeys(options.ssl);
    config.ssl = { ...options.ssl };
  }
  if (typeof options.applicationName === 'string' && options.applicationName.trim()) {
    config.application_name = options.applicationName.trim().slice(0, 64);
  }

  let PoolCtor = options.PoolClass;
  if (PoolCtor !== undefined) {
    if (typeof PoolCtor !== 'function') {
      throw new Error('PoolClass must be a constructor function');
    }
  } else {
    let pgModule;
    try {
      pgModule = await import('pg');
    } catch (err) {
      throw new Error(`PostgreSQL driver "pg" could not be loaded: ${redactCredentials(err)}`);
    }
    PoolCtor = pgModule.Pool || pgModule.default?.Pool;
    if (typeof PoolCtor !== 'function') {
      throw new Error('PostgreSQL driver "pg" did not export a Pool constructor');
    }
  }

  const pool = new PoolCtor(config);

  if (typeof pool.on === 'function') {
    const errorHandler = typeof options.onError === 'function'
      ? options.onError
      : (safeErr) => {
          console.error('[secscan:db] Idle pool client error:', safeErr.message);
        };

    pool.on('error', (err) => {
      const sanitized = new Error(redactCredentials(err));
      if (err && typeof err === 'object' && err.code) {
        sanitized.code = String(err.code);
      }
      errorHandler(sanitized);
    });
  }

  return pool;
}

/**
 * Performs a lightweight `SELECT 1` health check against the PostgreSQL pool.
 *
 * @param {object|null} pool
 * @returns {Promise<{ ok: boolean, latencyMs: number, backend: 'postgres', error?: string }>}
 */
export async function healthCheck(pool) {
  if (!pool || typeof pool.query !== 'function') {
    return {
      ok: false,
      latencyMs: 0,
      backend: 'postgres',
      error: 'PostgreSQL pool is not initialized'
    };
  }

  const startNs = process.hrtime.bigint();
  try {
    await pool.query('SELECT 1 AS ok');
    const latencyMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
    return {
      ok: true,
      latencyMs: Math.round(latencyMs * 100) / 100,
      backend: 'postgres'
    };
  } catch (err) {
    const latencyMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
    return {
      ok: false,
      latencyMs: Math.round(latencyMs * 100) / 100,
      backend: 'postgres',
      error: redactCredentials(err)
    };
  }
}

/**
 * Safely closes a PostgreSQL pool, remaining idempotent if invoked multiple times.
 *
 * @param {object|null} pool
 * @returns {Promise<void>}
 */
export async function closePool(pool) {
  if (!pool || typeof pool.end !== 'function') {
    return;
  }
  if (closedPools.has(pool)) {
    return;
  }
  closedPools.add(pool);

  try {
    await pool.end();
  } catch (err) {
    const msg = redactCredentials(err);
    if (/more than once|already ended/i.test(msg)) {
      return;
    }
    throw new Error(`Failed to close PostgreSQL pool: ${msg}`);
  }
}
