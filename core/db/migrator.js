import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactCredentials } from './pool.js';

const MIGRATION_LOCK_ID = 732189401;
const DEFAULT_MIGRATIONS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  'migrations'
);

const ENSURE_MIGRATIONS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`;

function parseMigrationFilename(filename) {
  const stem = filename.slice(0, -4);
  const idx = stem.indexOf('_');
  if (idx > 0 && idx < stem.length - 1) {
    return {
      version: stem.slice(0, idx),
      name: stem.slice(idx + 1)
    };
  }
  return {
    version: stem,
    name: stem
  };
}

function loadMigrationFiles(migrationsDir) {
  const rawDir = migrationsDir === undefined || migrationsDir === null
    ? DEFAULT_MIGRATIONS_DIR
    : String(migrationsDir);

  if (!rawDir || rawDir.includes('\u0000')) {
    throw new Error('Invalid migrations directory path');
  }

  const resolvedDir = path.resolve(rawDir);
  let stat;
  try {
    stat = fs.statSync(resolvedDir);
  } catch {
    throw new Error(`Migrations directory does not exist: ${path.basename(resolvedDir)}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Migrations path is not a directory: ${path.basename(resolvedDir)}`);
  }

  const entries = fs.readdirSync(resolvedDir, { withFileTypes: true });
  const sqlFiles = entries
    .filter(entry => entry.isFile() && entry.name.endsWith('.sql'))
    .map(entry => entry.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const seenVersions = new Set();
  return sqlFiles.map((file) => {
    const { version, name } = parseMigrationFilename(file);
    if (seenVersions.has(version)) {
      throw new Error(`Duplicate migration version "${version}" in file "${file}"`);
    }
    seenVersions.add(version);
    return {
      file,
      fullPath: path.join(resolvedDir, file),
      version,
      name
    };
  });
}

/**
 * Executes unapplied `.sql` migrations in lexicographical order inside individual
 * transactions, protected by PostgreSQL advisory lock `732189401`.
 *
 * @param {object} pool
 * @param {{ migrationsDir?: string }} [options={}]
 * @returns {Promise<{ applied: Array<{ version: string, name: string, file: string }>, skipped: Array<{ version: string, name: string, file: string }>, total: number }>}
 */
export async function runMigrations(pool, { migrationsDir } = {}) {
  if (!pool || typeof pool.query !== 'function') {
    throw new Error('runMigrations requires a valid PostgreSQL pool');
  }

  const migrations = loadMigrationFiles(migrationsDir);
  const hasConnect = typeof pool.connect === 'function';
  const client = hasConnect ? await pool.connect() : pool;
  let lockAcquired = false;

  try {
    await client.query(`SELECT pg_advisory_lock(${MIGRATION_LOCK_ID})`);
    lockAcquired = true;

    await client.query(ENSURE_MIGRATIONS_TABLE_SQL);
    const existingResult = await client.query(
      'SELECT version FROM schema_migrations ORDER BY version ASC'
    );
    const appliedVersions = new Set(
      (existingResult?.rows || []).map(row => String(row.version))
    );

    const applied = [];
    const skipped = [];

    for (const migration of migrations) {
      if (appliedVersions.has(migration.version)) {
        skipped.push({
          version: migration.version,
          name: migration.name,
          file: migration.file
        });
        continue;
      }

      const sql = fs.readFileSync(migration.fullPath, 'utf8');
      await client.query('BEGIN');
      try {
        if (sql.trim().length > 0) {
          await client.query(sql);
        }
        await client.query(
          'INSERT INTO schema_migrations (version, name) VALUES ($1, $2)',
          [migration.version, migration.name]
        );
        await client.query('COMMIT');
        appliedVersions.add(migration.version);
        applied.push({
          version: migration.version,
          name: migration.name,
          file: migration.file
        });
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore secondary rollback errors
        }
        throw new Error(
          `Migration ${migration.file} (${migration.version}) failed: ${redactCredentials(err)}`
        );
      }
    }

    return {
      applied,
      skipped,
      total: migrations.length
    };
  } finally {
    if (lockAcquired) {
      try {
        await client.query(`SELECT pg_advisory_unlock(${MIGRATION_LOCK_ID})`);
      } catch {
        // Ignore unlock errors if connection already terminated
      }
    }
    if (hasConnect && typeof client?.release === 'function') {
      client.release();
    }
  }
}
