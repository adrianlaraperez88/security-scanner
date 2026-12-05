import {
  createPgPool,
  parsePgConfig,
  healthCheck as pgHealthCheck,
  closePool,
  redactCredentials
} from './pool.js';
import { runMigrations } from './migrator.js';
import { createPostgresRepositories, DbRepositoryError } from './repositories.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_BACKENDS = new Set(['postgres', 'local', 'auto']);

function assertSafeOptions(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new Error('createDatabaseLayer options must be an object');
  }
  for (const key of Object.getOwnPropertyNames(options)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`Rejected database option containing forbidden key "${key}"`);
    }
  }
}

/**
 * Initializes the database persistence layer based on `STORAGE_BACKEND`
 * (`postgres` | `local` | `auto`) and `DATABASE_URL` / `options.databaseUrl`.
 *
 * @param {object} [options={}]
 * @returns {Promise<{
 *   backend: 'postgres' | 'local',
 *   pool: object | null,
 *   repos: object | null,
 *   migrate: Function,
 *   healthCheck: Function,
 *   close: Function
 * }>}
 */
export async function createDatabaseLayer(options = {}) {
  assertSafeOptions(options);

  const env = options.env || process.env;
  const databaseUrl = options.databaseUrl ?? env.DATABASE_URL;
  const rawBackend = String(options.storageBackend ?? env.STORAGE_BACKEND ?? 'auto')
    .trim()
    .toLowerCase() || 'auto';

  if (!VALID_BACKENDS.has(rawBackend)) {
    throw new Error(
      `Invalid STORAGE_BACKEND "${rawBackend}"; expected "postgres", "local", or "auto"`
    );
  }

  const hasDatabaseUrl = typeof databaseUrl === 'string' && databaseUrl.trim().length > 0;
  const hasPgHost = typeof env.PGHOST === 'string' && env.PGHOST.trim().length > 0;
  const hasInjectedPool = Boolean(options.pool);
  const hasPoolClass = typeof options.PoolClass === 'function';

  let usePostgres = false;
  if (rawBackend === 'local') {
    usePostgres = false;
  } else if (rawBackend === 'postgres') {
    if (!hasDatabaseUrl && !hasPgHost && !hasInjectedPool && !hasPoolClass) {
      throw new Error(
        'STORAGE_BACKEND="postgres" requires DATABASE_URL or PGHOST to be configured'
      );
    }
    usePostgres = true;
  } else {
    usePostgres = hasDatabaseUrl || hasInjectedPool;
  }

  if (!usePostgres) {
    return {
      backend: 'local',
      pool: null,
      repos: null,
      migrate: async () => ({ applied: [], skipped: [], total: 0 }),
      healthCheck: async () => ({ ok: true, backend: 'local' }),
      close: async () => {}
    };
  }

  const pool = await createPgPool({
    ...options,
    ...(databaseUrl !== undefined ? { databaseUrl } : {})
  });
  const createdOwnPool = !options.pool;
  const migrate = (migrateOptions = {}) =>
    runMigrations(pool, {
      migrationsDir: options.migrationsDir,
      ...migrateOptions
    });

  if (options.autoMigrate !== false) {
    try {
      await migrate();
    } catch (err) {
      if (createdOwnPool) {
        try {
          await closePool(pool);
        } catch {
          // Ignore cleanup errors during failed startup
        }
      }
      throw err;
    }
  }

  const repos = createPostgresRepositories(pool);

  return {
    backend: 'postgres',
    pool,
    repos,
    migrate,
    healthCheck: () => pgHealthCheck(pool),
    close: () => closePool(pool)
  };
}

export {
  createPgPool,
  parsePgConfig,
  runMigrations,
  createPostgresRepositories,
  pgHealthCheck as healthCheck,
  closePool,
  redactCredentials,
  DbRepositoryError
};
