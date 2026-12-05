import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  parsePgConfig,
  redactCredentials,
  runMigrations,
  createPostgresRepositories,
  createDatabaseLayer,
  DbRepositoryError
} from '../../core/db/index.js';

function createMockPgPool(handler) {
  const queries = [];
  let releaseCount = 0;

  const client = {
    async query(sql, params = []) {
      const normalizedSql = String(sql).replace(/\s+/g, ' ').trim();
      const entry = { sql: normalizedSql, rawSql: String(sql), params: [...params] };
      queries.push(entry);
      if (typeof handler === 'function') {
        return await handler(normalizedSql, params, entry, queries);
      }
      return { rows: [], rowCount: 0 };
    },
    release() {
      releaseCount += 1;
    }
  };

  return {
    queries,
    getReleaseCount: () => releaseCount,
    connect: async () => client,
    query: (sql, params) => client.query(sql, params),
    end: async () => {}
  };
}

test('db/pool: parsePgConfig parses DATABASE_URL, PG*, DATABASE_SSL modes, and redacts credentials in errors', () => {
  // DATABASE_URL with sslmode=require overridden by DATABASE_SSL=verify-full
  const cfg1 = parsePgConfig({
    DATABASE_URL: 'postgresql://secscan:SuperSecretPass99@db.internal:5433/secscan?sslmode=require',
    DATABASE_SSL: 'verify-full',
    DATABASE_POOL_MAX: '25',
    DATABASE_CONNECT_TIMEOUT_MS: '2500',
    DATABASE_IDLE_TIMEOUT_MS: '10000',
    DATABASE_STATEMENT_TIMEOUT_MS: '8000'
  });
  assert.equal(cfg1.max, 25);
  assert.equal(cfg1.connectionTimeoutMillis, 2500);
  assert.equal(cfg1.idleTimeoutMillis, 10000);
  assert.equal(cfg1.statement_timeout, 8000);
  assert.deepEqual(cfg1.ssl, { rejectUnauthorized: true });
  assert.ok(!cfg1.connectionString.includes('sslmode='));

  // DATABASE_SSL=require -> rejectUnauthorized: false
  const cfgRequire = parsePgConfig({
    DATABASE_URL: 'postgres://u:p@localhost:5432/app',
    DATABASE_SSL: 'require'
  });
  assert.deepEqual(cfgRequire.ssl, { rejectUnauthorized: false });

  // DATABASE_SSL=false -> false
  const cfgFalse = parsePgConfig({
    DATABASE_URL: 'postgres://u:p@localhost:5432/app?sslmode=require',
    DATABASE_SSL: 'false'
  });
  assert.equal(cfgFalse.ssl, false);

  // PG* fallback variables
  const cfgPg = parsePgConfig({
    PGHOST: 'pg.local',
    PGPORT: '5434',
    PGDATABASE: 'scanner',
    PGUSER: 'svc',
    PGPASSWORD: 'pg-password-secret',
    DATABASE_SSL: 'disable'
  });
  assert.equal(cfgPg.host, 'pg.local');
  assert.equal(cfgPg.port, 5434);
  assert.equal(cfgPg.database, 'scanner');
  assert.equal(cfgPg.user, 'svc');
  assert.equal(cfgPg.password, 'pg-password-secret');
  assert.equal(cfgPg.ssl, false);

  // Invalid DATABASE_URL never echoes credentials
  assert.throws(
    () => parsePgConfig({ DATABASE_URL: 'not a valid url with SecretPass123!' }),
    (err) => {
      assert.ok(!err.message.includes('SecretPass123'));
      return true;
    }
  );

  // Invalid protocol rejected
  assert.throws(
    () => parsePgConfig({ DATABASE_URL: 'mysql://user:SecretPass123@localhost/db' }),
    /Invalid DATABASE_URL protocol/
  );

  // Invalid DATABASE_SSL rejected
  assert.throws(
    () => parsePgConfig({ DATABASE_URL: 'postgres://u:p@localhost/db', DATABASE_SSL: 'bogus' }),
    /Invalid DATABASE_SSL/
  );

  // redactCredentials strips postgres URL passwords & password=... pairs
  const redacted = redactCredentials(
    new Error('connect failed for postgresql://admin:UltraSecret99@db.example.com:5432/prod password=TopSecretValue')
  );
  assert.ok(!redacted.includes('UltraSecret99'));
  assert.ok(!redacted.includes('TopSecretValue'));
  assert.ok(redacted.includes('[REDACTED]'));
});

test('db/migrator: runMigrations uses advisory lock 732189401, is idempotent, and rolls back on error', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-mig-'));
  try {
    fs.writeFileSync(path.join(tmpDir, '001_init.sql'), 'CREATE TABLE test_a (id INT);', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '002_more.sql'), 'CREATE TABLE test_b (id INT);', 'utf8');

    const appliedInDb = new Set();
    const pool = createMockPgPool((sql, params) => {
      if (sql.startsWith('SELECT version FROM schema_migrations')) {
        return { rows: Array.from(appliedInDb).map(v => ({ version: v })) };
      }
      if (sql.startsWith('INSERT INTO schema_migrations')) {
        appliedInDb.add(params[0]);
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const first = await runMigrations(pool, { migrationsDir: tmpDir });
    assert.equal(first.total, 2);
    assert.deepEqual(first.applied.map(m => m.version), ['001', '002']);
    assert.deepEqual(first.skipped, []);
    assert.equal(pool.getReleaseCount(), 1);

    const sqlList = pool.queries.map(q => q.sql);
    assert.ok(sqlList.includes('SELECT pg_advisory_lock(732189401)'));
    assert.ok(sqlList.includes('SELECT pg_advisory_unlock(732189401)'));
    assert.equal(sqlList.filter(s => s === 'BEGIN').length, 2);
    assert.equal(sqlList.filter(s => s === 'COMMIT').length, 2);
    assert.equal(sqlList.filter(s => s === 'ROLLBACK').length, 0);

    // Idempotent second run skips both migrations
    pool.queries.length = 0;
    const second = await runMigrations(pool, { migrationsDir: tmpDir });
    assert.equal(second.total, 2);
    assert.deepEqual(second.applied, []);
    assert.deepEqual(second.skipped.map(m => m.version), ['001', '002']);
    assert.equal(pool.getReleaseCount(), 2);

    // Failure during 002 triggers ROLLBACK, unlocks advisory lock, and redacts credentials
    fs.writeFileSync(path.join(tmpDir, '003_fail.sql'), 'CREATE TABLE test_c (id INT);', 'utf8');
    pool.queries.length = 0;
    const failingPool = createMockPgPool((sql) => {
      if (sql.startsWith('SELECT version FROM schema_migrations')) {
        return { rows: [{ version: '001' }, { version: '002' }] };
      }
      if (sql.includes('test_c')) {
        throw new Error('syntax error near postgres://admin:LeakSecret99@db.local/prod');
      }
      return { rows: [], rowCount: 0 };
    });

    await assert.rejects(
      () => runMigrations(failingPool, { migrationsDir: tmpDir }),
      (err) => {
        assert.ok(err.message.includes('003_fail.sql'));
        assert.ok(!err.message.includes('LeakSecret99'));
        assert.ok(err.message.includes('[REDACTED]'));
        return true;
      }
    );
    const failSql = failingPool.queries.map(q => q.sql);
    assert.ok(failSql.includes('BEGIN'));
    assert.ok(failSql.includes('ROLLBACK'));
    assert.ok(!failSql.includes('COMMIT'));
    assert.ok(failSql.includes('SELECT pg_advisory_unlock(732189401)'));
    assert.equal(failingPool.getReleaseCount(), 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('db/repositories: parameterized queries ($1, $2...) across all repositories and audit hash chain', async () => {
  const auditRows = [];
  const pool = createMockPgPool((sql, params) => {
    // Assert no interpolated secrets and proper $1 parameterized placeholders when params exist
    if (params.length > 0) {
      assert.ok(/\$1\b/.test(sql), `Expected parameterized placeholder $1 in: ${sql}`);
    }

    if (sql.includes('INSERT INTO tenants')) {
      return {
        rows: [{
          tenant_id: params[0],
          name: params[1],
          metadata: JSON.parse(params[2]),
          max_concurrent_scans: params[3],
          daily_scan_quota: params[4],
          allowed_cidrs: JSON.parse(params[5]),
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.startsWith('SELECT * FROM tenants WHERE tenant_id = $1')) {
      return {
        rows: [{
          tenant_id: params[0],
          name: 'Acme',
          metadata: {},
          max_concurrent_scans: 5,
          daily_scan_quota: 100,
          allowed_cidrs: ['10.0.0.0/8'],
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('UPDATE tenants SET')) {
      return {
        rows: [{
          tenant_id: params[0],
          name: 'Acme',
          metadata: {},
          max_concurrent_scans: params[2],
          daily_scan_quota: params[4],
          allowed_cidrs: JSON.parse(params[6]),
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('INSERT INTO users')) {
      return {
        rows: [{
          tenant_id: params[0],
          user_id: params[1],
          email: params[2],
          role: params[3],
          mfa_enabled: false,
          disabled: params[6],
          failed_login_attempts: 0,
          locked_until: null,
          last_login_at: null,
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND user_id = $2') ||
        sql.startsWith('SELECT * FROM users WHERE tenant_id = $1 AND LOWER(email)')) {
      return {
        rows: [{
          tenant_id: params[0],
          user_id: 'usr_1',
          email: 'alice@example.com',
          role: 'analyst',
          password_hash: 'scrypt$salt$hash',
          mfa_secret_enc: null,
          disabled: false,
          failed_login_attempts: 0,
          locked_until: null,
          last_login_at: null,
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('INSERT INTO sessions')) {
      return {
        rows: [{
          session_id: params[0],
          tenant_id: params[1],
          user_id: params[2],
          role: params[3],
          refresh_token_hash: params[4],
          family_id: params[5],
          ip_address: params[6],
          user_agent: params[7],
          expires_at: new Date(params[8]),
          revoked_at: null,
          created_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.startsWith('SELECT * FROM sessions WHERE refresh_token_hash = $1')) {
      return {
        rows: [{
          session_id: 'ses_1',
          tenant_id: 'acme',
          user_id: 'usr_1',
          role: 'analyst',
          refresh_token_hash: params[0],
          family_id: 'fam_1',
          expires_at: new Date('2027-01-01T00:00:00Z'),
          revoked_at: null,
          created_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('UPDATE sessions SET revoked_at = NOW()')) {
      return { rows: [], rowCount: 2 };
    }
    if (sql.includes('INSERT INTO revoked_tokens')) {
      return {
        rows: [{
          jti: params[0],
          tenant_id: params[1],
          user_id: params[2],
          reason: params[3],
          expires_at: new Date(params[4]),
          revoked_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.startsWith('SELECT 1 FROM revoked_tokens WHERE jti = $1')) {
      return { rows: [{ '?column?': 1 }] };
    }
    if (sql.includes('INSERT INTO api_keys')) {
      return {
        rows: [{
          key_id: params[0],
          tenant_id: params[1],
          user_id: params[2],
          role: params[3],
          name: params[4],
          prefix: params[5],
          created_at: new Date('2026-01-01T00:00:00Z'),
          expires_at: params[7] ? new Date(params[7]) : null,
          revoked_at: null,
          last_used_at: null
        }]
      };
    }
    if (sql.startsWith('SELECT * FROM api_keys WHERE key_hash = $1')) {
      return {
        rows: [{
          key_id: 'key_1',
          tenant_id: 'acme',
          user_id: 'usr_1',
          role: 'runner',
          name: 'ci-key',
          prefix: 'sec_live_',
          key_hash: params[0],
          created_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('INSERT INTO verified_targets')) {
      return {
        rows: [{
          id: params[0],
          tenant_id: params[1],
          domain: params[2],
          method: params[3],
          challenge_token: params[4],
          status: 'pending',
          verified_at: null,
          expires_at: params[5] ? new Date(params[5]) : null,
          created_by: params[6],
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.startsWith('SELECT 1 FROM verified_targets')) {
      return { rows: [{ '?column?': 1 }] };
    }
    if (sql.includes('INSERT INTO scans')) {
      return {
        rows: [{
          scan_id: params[0],
          tenant_id: params[1],
          created_by: params[2],
          status: params[3],
          targets: JSON.parse(params[4]),
          risk: JSON.parse(params[5]),
          stacks: JSON.parse(params[6]),
          results: JSON.parse(params[7]),
          findings_count: params[8],
          vulnerable_count: params[9],
          suspicious_count: params[10],
          created_at: new Date(params[11]),
          completed_at: params[12] ? new Date(params[12]) : null
        }]
      };
    }
    if (sql.includes('SELECT COUNT(*)::int AS cnt FROM scans')) {
      return { rows: [{ cnt: 2 }] };
    }
    if (sql.includes('INSERT INTO target_systems')) {
      return {
        rows: [{
          tenant_id: params[0],
          system_id: params[1],
          name: params[2],
          environment: params[3],
          target_url: params[4],
          config: JSON.parse(params[5]),
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('INSERT INTO findings_triage')) {
      return {
        rows: [{
          tenant_id: params[0],
          fingerprint: params[1],
          status: params[2],
          reason: params[3],
          expires_at: params[4] ? new Date(params[4]) : null,
          check_id: params[5],
          target: params[6],
          title: params[7],
          updated_by: params[8],
          created_at: new Date('2026-01-01T00:00:00Z'),
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql.includes('INSERT INTO vault_secrets')) {
      return {
        rows: [{
          tenant_id: params[0],
          name: params[1],
          envelope: JSON.parse(params[2]),
          masked_preview: params[3],
          updated_at: new Date('2026-01-01T00:00:00Z')
        }]
      };
    }
    if (sql === 'SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1') {
      const last = auditRows[auditRows.length - 1];
      return { rows: last ? [{ seq: last.seq, entry_hash: last.entry_hash }] : [] };
    }
    if (sql.includes('INSERT INTO audit_logs')) {
      const row = {
        seq: params[0],
        timestamp: new Date(params[1]),
        tenant_id: params[2],
        actor_id: params[3],
        actor_role: params[4],
        action: params[5],
        resource: params[6],
        outcome: params[7],
        status_code: params[8],
        details: JSON.parse(params[9]),
        prev_hash: params[10],
        entry_hash: params[11]
      };
      auditRows.push(row);
      return { rows: [row] };
    }
    if (sql.startsWith('SELECT seq, timestamp, tenant_id, actor_id, actor_role, action, resource, outcome, status_code, details, prev_hash, entry_hash FROM audit_logs ORDER BY seq ASC')) {
      return { rows: auditRows.map(r => ({ ...r })) };
    }
    if (sql.startsWith('SELECT * FROM audit_logs')) {
      return { rows: [...auditRows].reverse() };
    }
    return { rows: [], rowCount: 0 };
  });

  const repos = createPostgresRepositories(pool);

  // Tenants
  const tenant = await repos.tenants.upsertTenant({
    tenantId: 'acme',
    name: 'Acme Corp',
    maxConcurrentScans: 5,
    dailyScanQuota: 100,
    allowedCidrs: ['10.0.0.0/8']
  });
  assert.equal(tenant.tenantId, 'acme');
  assert.equal(tenant.maxConcurrentScans, 5);
  const fetchedTenant = await repos.tenants.getTenant('acme');
  assert.equal(fetchedTenant.tenantId, 'acme');
  const updatedQuotas = await repos.tenants.updateTenantQuotas('acme', { dailyScanQuota: 250 });
  assert.equal(updatedQuotas.dailyScanQuota, 250);

  // Users
  const user = await repos.users.createUser({
    tenantId: 'acme',
    userId: 'usr_1',
    email: 'Alice@Example.com',
    role: 'analyst',
    passwordHash: 'scrypt$salt$hash'
  });
  assert.equal(user.email, 'alice@example.com');
  assert.equal(user.role, 'analyst');
  assert.equal((await repos.users.getUserByEmail('acme', 'alice@example.com')).userId, 'usr_1');

  // Sessions & revokedTokens
  const session = await repos.sessions.createSession({
    tenantId: 'acme',
    userId: 'usr_1',
    role: 'analyst',
    refreshTokenHash: 'hash_abc',
    expiresAt: '2027-01-01T00:00:00Z'
  });
  assert.equal(session.tenantId, 'acme');
  assert.equal((await repos.sessions.getSessionByRefreshHash('hash_abc')).familyId, 'fam_1');
  assert.equal(await repos.sessions.revokeSessionFamily('acme', 'fam_1'), 2);
  await repos.revokedTokens.revoke('jti_1', {
    tenantId: 'acme',
    userId: 'usr_1',
    reason: 'logout',
    expiresAt: '2027-01-01T00:00:00Z'
  });
  assert.equal(await repos.revokedTokens.isRevoked('jti_1'), true);

  // API keys
  const apiKey = await repos.apiKeys.createApiKey({
    tenantId: 'acme',
    userId: 'usr_1',
    role: 'runner',
    name: 'ci-key',
    prefix: 'sec_live_',
    keyHash: 'kh_123'
  });
  assert.equal(apiKey.role, 'runner');
  assert.equal((await repos.apiKeys.getApiKeyByHash('kh_123')).keyHash, 'kh_123');

  // Verified targets
  const vt = await repos.verifiedTargets.upsertChallenge({
    tenantId: 'acme',
    domain: 'app.example.com',
    method: 'dns_txt',
    challengeToken: 'secscan-verify=abc123',
    expiresAt: '2027-01-01T00:00:00Z'
  });
  assert.equal(vt.status, 'pending');
  assert.equal(await repos.verifiedTargets.isDomainVerified('acme', 'app.example.com'), true);

  // Scans
  const savedScan = await repos.scans.saveScan({
    scanId: 'scan_1',
    tenantId: 'acme',
    status: 'completed',
    targets: ['https://app.example.com'],
    results: [{ status: 'VULNERABLE' }, { status: 'SUSPICIOUS' }]
  });
  assert.equal(savedScan.findingsCount, 2);
  assert.equal(savedScan.vulnerableCount, 1);
  assert.equal(savedScan.suspiciousCount, 1);
  assert.equal(await repos.scans.countActiveTenantScans('acme'), 2);
  assert.equal(await repos.scans.countTenantScansSince('acme', '2026-01-01T00:00:00Z'), 2);

  // Target Systems
  const sys = await repos.targetSystems.upsertTargetSystem({
    tenantId: 'acme',
    systemId: 'sys_1',
    name: 'Prod API',
    targetUrl: 'https://app.example.com',
    config: { auth: 'none' }
  });
  assert.equal(sys.systemId, 'sys_1');

  // Triage
  const tri = await repos.triage.upsertTriage({
    tenantId: 'acme',
    fingerprint: 'fp_123',
    status: 'accepted_risk',
    reason: 'WAF mitigated'
  });
  assert.equal(tri.status, 'accepted_risk');

  // Vault
  const sec = await repos.vault.upsertSecret({
    tenantId: 'acme',
    name: 'db_pass',
    envelope: { v: 1, keyId: 'k1', ct: 'abc' },
    maskedPreview: '****1234'
  });
  assert.equal(sec.maskedPreview, '****1234');

  // Audit log with advisory lock 732189402 & SHA-256 hash chain verification
  pool.queries.length = 0;
  const e1 = await repos.audit.appendAudit({
    tenantId: 'acme',
    actorId: 'usr_1',
    actorRole: 'admin',
    action: 'user.created',
    resource: 'user:usr_2',
    outcome: 'allowed',
    statusCode: 201,
    details: { role: 'analyst' }
  });
  const e2 = await repos.audit.appendAudit({
    tenantId: 'acme',
    actorId: 'usr_1',
    actorRole: 'admin',
    action: 'scan.started',
    resource: 'scan:scan_1',
    outcome: 'allowed',
    statusCode: 202
  });
  assert.equal(e1.seq, 1);
  assert.equal(e1.prevHash, '0'.repeat(64));
  assert.equal(e2.seq, 2);
  assert.equal(e2.prevHash, e1.entryHash);
  assert.ok(pool.queries.some(q => q.sql === 'SELECT pg_advisory_xact_lock(732189402)'));

  const validCheck = await repos.audit.verifyAuditChain();
  assert.equal(validCheck.valid, true);
  assert.equal(validCheck.entriesChecked, 2);

  // Tamper with audit row 2 and verify tamper detection
  auditRows[1].action = 'tampered.action';
  const tamperedCheck = await repos.audit.verifyAuditChain();
  assert.equal(tamperedCheck.valid, false);
  assert.equal(tamperedCheck.brokenAtSeq, 2);
  assert.match(tamperedCheck.reason, /tamper/i);
});

test('db: rejects prototype-pollution keys and handles createDatabaseLayer local vs postgres fallback', async () => {
  const pool = createMockPgPool();
  const repos = createPostgresRepositories(pool);

  // Prototype pollution payloads rejected cleanly
  const protoPayload = JSON.parse('{"tenantId":"acme","__proto__":{"polluted":true}}');
  await assert.rejects(
    () => repos.tenants.upsertTenant(protoPayload),
    (err) => err instanceof DbRepositoryError && err.code === 'UNSAFE_PAYLOAD'
  );
  await assert.rejects(
    () => repos.tenants.upsertTenant({ tenantId: 'acme', constructor: { prototype: {} } }),
    (err) => err instanceof DbRepositoryError && err.code === 'UNSAFE_PAYLOAD'
  );
  await assert.rejects(
    () => repos.tenants.getTenant('__proto__'),
    (err) => err instanceof DbRepositoryError && err.code === 'INVALID_IDENTIFIER'
  );
  await assert.rejects(
    () => repos.tenants.getTenant('constructor'),
    (err) => err instanceof DbRepositoryError && err.code === 'INVALID_IDENTIFIER'
  );

  // createDatabaseLayer rejects forbidden option keys
  const badOpts = JSON.parse('{"storageBackend":"local","__proto__":{"evil":1}}');
  await assert.rejects(() => createDatabaseLayer(badOpts), /forbidden key/i);

  // local backend / auto without DATABASE_URL falls back cleanly to local
  const localLayer = await createDatabaseLayer({ storageBackend: 'auto', env: {} });
  assert.equal(localLayer.backend, 'local');
  assert.equal(localLayer.pool, null);
  assert.equal(localLayer.repos, null);
  assert.deepEqual(await localLayer.healthCheck(), { ok: true, backend: 'local' });
  await localLayer.close();

  const explicitLocal = await createDatabaseLayer({
    storageBackend: 'local',
    databaseUrl: 'postgres://u:p@localhost:5432/db'
  });
  assert.equal(explicitLocal.backend, 'local');

  // STORAGE_BACKEND=postgres without DATABASE_URL or PGHOST throws
  await assert.rejects(
    () => createDatabaseLayer({ storageBackend: 'postgres', env: {} }),
    /requires DATABASE_URL or PGHOST/
  );

  // postgres backend with injected pool & autoMigrate: false
  const pgLayer = await createDatabaseLayer({
    storageBackend: 'postgres',
    pool,
    autoMigrate: false
  });
  assert.equal(pgLayer.backend, 'postgres');
  assert.ok(pgLayer.repos);
  assert.ok(pgLayer.repos.tenants);
  await pgLayer.close();
});

test('db/scans: reserveTenantScanSlot enforces atomic advisory-locked quotas and releaseScanReservation removes queued rows', async () => {
  const rows = [];
  const lockCalls = [];
  const txSeq = [];
  const pool = createMockPgPool((sql, params) => {
    if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
      txSeq.push(sql);
      return { rows: [], rowCount: 0 };
    }
    if (sql.startsWith('SELECT pg_advisory_xact_lock(732189403, $1)')) {
      lockCalls.push(params[0]);
      assert.equal(Number.isInteger(params[0]), true);
      assert.ok(params[0] >= -2147483648 && params[0] <= 2147483647);
      return { rows: [{ pg_advisory_xact_lock: '' }], rowCount: 1 };
    }
    if (sql.startsWith('SELECT COUNT(*)::int AS cnt FROM scans WHERE tenant_id = $1 AND status IN')) {
      const cnt = rows.filter(
        (r) => r.tenant_id === params[0] && (r.status === 'queued' || r.status === 'running')
      ).length;
      return { rows: [{ cnt }], rowCount: 1 };
    }
    if (sql.startsWith('SELECT COUNT(*)::int AS cnt FROM scans WHERE tenant_id = $1 AND created_at >=')) {
      const sinceMs = Date.parse(params[1]);
      const cnt = rows.filter(
        (r) => r.tenant_id === params[0] && Date.parse(r.created_at) >= sinceMs
      ).length;
      return { rows: [{ cnt }], rowCount: 1 };
    }
    if (sql.startsWith('INSERT INTO scans (scan_id, tenant_id, created_by, status, targets, created_at)')) {
      const row = {
        scan_id: params[0],
        tenant_id: params[1],
        created_by: params[2],
        status: 'queued',
        targets: JSON.parse(params[3]),
        created_at: new Date().toISOString()
      };
      rows.push(row);
      return { rows: [{ scan_id: row.scan_id }], rowCount: 1 };
    }
    if (sql.startsWith('DELETE FROM scans WHERE tenant_id = $1 AND scan_id = $2 AND status = \'queued\'')) {
      const idx = rows.findIndex(
        (r) => r.tenant_id === params[0] && r.scan_id === params[1] && r.status === 'queued'
      );
      if (idx === -1) return { rows: [], rowCount: 0 };
      const [removed] = rows.splice(idx, 1);
      return { rows: [{ scan_id: removed.scan_id }], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  });

  const repos = createPostgresRepositories(pool);

  // 1) First reservation succeeds
  const res1 = await repos.scans.reserveTenantScanSlot({
    scanId: 'scan_r1',
    tenantId: 'acme',
    createdBy: 'usr_1',
    targets: ['https://app.example.com'],
    maxConcurrentScans: 1,
    dailyScanQuota: 2,
    sinceIso: '2026-01-01T00:00:00Z'
  });
  assert.deepEqual(res1, { allowed: true, scanId: 'scan_r1', activeCount: 1, dailyCount: 1 });
  assert.deepEqual(txSeq, ['BEGIN', 'COMMIT']);
  assert.equal(lockCalls.length, 1);

  // 2) Concurrent limit blocks second reservation and rolls back
  txSeq.length = 0;
  const res2 = await repos.scans.reserveTenantScanSlot({
    scanId: 'scan_r2',
    tenantId: 'acme',
    maxConcurrentScans: 1,
    dailyScanQuota: 2,
    sinceIso: '2026-01-01T00:00:00Z'
  });
  assert.deepEqual(res2, {
    allowed: false,
    code: 'CONCURRENT_SCAN_LIMIT',
    activeCount: 1,
    dailyCount: 1
  });
  assert.deepEqual(txSeq, ['BEGIN', 'ROLLBACK']);

  // 3) Transition scan_r1 to completed -> active=0, daily=1 -> second slot allowed (daily becomes 2)
  rows[0].status = 'completed';
  const res3 = await repos.scans.reserveTenantScanSlot({
    scanId: 'scan_r3',
    tenantId: 'acme',
    maxConcurrentScans: 1,
    dailyScanQuota: 2,
    sinceIso: '2026-01-01T00:00:00Z'
  });
  assert.deepEqual(res3, { allowed: true, scanId: 'scan_r3', activeCount: 1, dailyCount: 2 });

  // 4) Daily quota exceeded blocks even when active=0
  rows[1].status = 'completed';
  txSeq.length = 0;
  const res4 = await repos.scans.reserveTenantScanSlot({
    scanId: 'scan_r4',
    tenantId: 'acme',
    maxConcurrentScans: 1,
    dailyScanQuota: 2,
    sinceIso: '2026-01-01T00:00:00Z'
  });
  assert.deepEqual(res4, {
    allowed: false,
    code: 'DAILY_SCAN_QUOTA_EXCEEDED',
    activeCount: 0,
    dailyCount: 2
  });
  assert.deepEqual(txSeq, ['BEGIN', 'ROLLBACK']);

  // 5) releaseScanReservation deletes only queued slots
  assert.equal(await repos.scans.releaseScanReservation('acme', 'scan_r1'), false);
  const resQueued = await repos.scans.reserveTenantScanSlot({
    scanId: 'scan_r5',
    tenantId: 'beta',
    maxConcurrentScans: 1,
    dailyScanQuota: 1,
    sinceIso: '2026-01-01T00:00:00Z'
  });
  assert.equal(resQueued.allowed, true);
  assert.equal(await repos.scans.releaseScanReservation('acme', 'scan_r5'), false);
  assert.equal(await repos.scans.releaseScanReservation('beta', 'scan_r5'), true);
  assert.equal(await repos.scans.releaseScanReservation('beta', 'scan_r5'), false);
});
