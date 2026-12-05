# Runbook: Production Deployment & Abuse Response

- **Severity Level**: P1 (Startup / Outage / Credential Compromise) / P2 (Abuse Spike / Redis Degradation / Key Rotation)
- **Owner Team**: Platform Security & SRE On-Call
- **Last Verified**: 2026-12-03

---

## Procedure 1: Fail-Closed Production Startup Refusal (`PRODUCTION_STARTUP_BLOCKED`)

### Symptoms & Alerts
- **Alert Trigger**: Container crash-loop (`Restarting`) or exit code `1` immediately on boot.
- **Log Signature**:
  ```text
  Failed to start server: DeploymentGuardError: Production/network startup blocked by security policy: ...
  ```
- **User-Facing Impact**: `502`/`503` from reverse proxy; `GET /healthz` unreachable.
- **Trigger Conditions** (`core/deployment-guard.js` `validateProductionStartup`): Fires whenever `NODE_ENV=production` or `HOST` is not a loopback address (`127.0.0.1`, `localhost`, `::1`, `[::1]`) and any of the following fail:
  - `SECSCAN_AUTH_ENABLED` is not `1`
  - `SECSCAN_TOKEN_SECRET` is missing or `< 32` characters/bytes
  - `SECSCAN_VAULT_KEY` is missing or `< 32` characters/bytes
  - Neither `DATABASE_URL` nor `PGHOST` + `PGDATABASE` is configured (unless `SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD=1`)

### Triage & Diagnostics
1. Inspect recent startup logs from the container or process:
   ```bash
   docker compose logs --tail=50 secscan
   ```
2. Verify which mandatory production variables are set (printing lengths only, never secret values):
   ```bash
   docker compose exec secscan node -e '
   for (const k of ["NODE_ENV","HOST","SECSCAN_AUTH_ENABLED","SECSCAN_TOKEN_SECRET","SECSCAN_VAULT_KEY","DATABASE_URL","PGHOST","PGDATABASE"]) {
     const v = process.env[k] || "";
     console.log(k, v ? `set (len=${v.length})` : "UNSET");
   }'
   ```

### Mitigation & Recovery Steps

> [!WARNING]
> Never set `SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH=1` in production; `validateProductionStartup` ignores it on non-loopback hosts, and enabling it weakens local boundaries.

1. Generate strong 32-byte (64-hex-character) secrets for `.env` or your secret manager:
   ```bash
   openssl rand -hex 32   # Use output for SECSCAN_TOKEN_SECRET
   openssl rand -hex 32   # Use a distinct output for SECSCAN_VAULT_KEY
   ```
2. Ensure `.env` includes all required production values:
   ```ini
   NODE_ENV=production
   HOST=0.0.0.0
   PORT=4321
   SECSCAN_AUTH_ENABLED=1
   SECSCAN_TOKEN_SECRET=<64-char-hex-secret>
   SECSCAN_VAULT_KEY=<distinct-64-char-hex-secret>
   STORAGE_BACKEND=postgres
   DATABASE_URL=postgres://secscan:<pg-password>@postgres:5432/secscan
   SECSCAN_ALLOWED_HOSTS=scanner.example.com
   SECSCAN_ALLOWED_ORIGINS=https://scanner.example.com
   ```
3. Recreate the service container so updated environment variables take effect:
   ```bash
   docker compose up -d secscan
   ```

### Verification
1. Confirm `/healthz` returns HTTP `200` with `"status": "ok"` and `"authEnabled": true`:
   ```bash
   curl -fsS -H "Host: scanner.example.com" https://scanner.example.com/healthz
   ```
2. Confirm `/api/auth/status` reports `"deployedMode": true` and `"storageBackend": "postgres"`:
   ```bash
   curl -fsS -H "Host: scanner.example.com" https://scanner.example.com/api/auth/status
   ```

---

## Procedure 2: Credential Stuffing / Account Lockout & Abusive Scanning Spikes

### Symptoms & Alerts
- **Alert Trigger**: Surge in HTTP `401` / `429` responses on `POST /api/auth/login` or `POST /api/scan`, or alerts from `rate_limit_events` / `audit_logs`.
- **Automatic Protections Active**:
  - `login` rate-limit preset (`core/cache/rate-limiter.js`): `10` requests per `15` minutes per IP/tenant/identity key.
  - Account exponential lockout (`recordAuthFailure`): locks after `5` failed attempts starting at `60s` (`60s * 2^(failures - 5)`), capped at `15m` (`900s`).
  - `api` preset: `120 req/min`; `scan` preset: `10 req/min`; `ai` preset: `20 req/min`; `verifyDomain` preset: `15 req / 10 min`.

### Triage & Diagnostics
1. Query the hash-chained audit log and verify chain integrity (`GET /api/auth/audit`, requires `admin` role):
   ```bash
   curl -fsS -H "Authorization: Bearer <admin-jwt>" \
     "https://scanner.example.com/api/auth/audit?limit=100"
   ```
   Confirm `integrity.valid` is `true` and inspect denied `user.login`, `auth.token_rejected`, or `session.refresh_reuse_detected` events.
2. Inspect recent `429` throttling events in PostgreSQL:
   ```bash
   docker compose exec postgres psql -U secscan -d secscan -c \
     "SELECT tenant_id, endpoint, reason, COUNT(*) AS hits, MAX(created_at) AS last_seen FROM rate_limit_events WHERE created_at > NOW() - INTERVAL '1 hour' GROUP BY 1,2,3 ORDER BY hits DESC LIMIT 25;"
   ```
3. Check active and daily scan volume per tenant in PostgreSQL:
   ```bash
   docker compose exec postgres psql -U secscan -d secscan -c \
     "SELECT tenant_id, status, COUNT(*) FROM scans WHERE created_at >= DATE_TRUNC('day', NOW() AT TIME ZONE 'UTC') GROUP BY 1,2 ORDER BY 3 DESC;"
   ```

### Mitigation & Recovery Steps

> [!CAUTION]
> Rotating `SECSCAN_TOKEN_SECRET` immediately invalidates **all** active HMAC-SHA256 bearer access tokens across every tenant. Use targeted user/API-key/session revocation first unless a secret leak or multi-tenant compromise is suspected.

1. **Disable a compromised or abusive user** (automatically revokes all their refresh session families in memory and PostgreSQL):
   ```bash
   curl -fsS -X PATCH "https://scanner.example.com/api/auth/users/<user-id>" \
     -H "Authorization: Bearer <admin-jwt>" \
     -H "Content-Type: application/json" \
     -d '{"disabled": true}'
   ```
2. **List and revoke compromised API keys**:
   ```bash
   curl -fsS -H "Authorization: Bearer <admin-jwt>" \
     "https://scanner.example.com/api/auth/api-keys?tenantId=<tenant-id>"

   curl -fsS -X DELETE "https://scanner.example.com/api/auth/api-keys/<key-id>?tenantId=<tenant-id>" \
     -H "Authorization: Bearer <admin-jwt>"
   ```
3. **Revoke a specific compromised session/refresh token** via logout:
   ```bash
   curl -fsS -X POST "https://scanner.example.com/api/auth/logout" \
     -H "Authorization: Bearer <compromised-access-jwt>" \
     -H "Content-Type: application/json" \
     -d '{"refreshToken": "<compromised-refresh-token>"}'
   ```
4. **Tighten tenant scan quotas & domain verification** during an active abuse spike:
   - Lower tenant concurrency/daily limits directly in PostgreSQL (`tenants` table overrides env defaults via `core/deployment-guard.js`):
     ```bash
     docker compose exec postgres psql -U secscan -d secscan -c \
       "UPDATE tenants SET max_concurrent_scans = 1, daily_scan_quota = 10, updated_at = NOW() WHERE tenant_id = '<tenant-id>';"
     ```
   - Set environment guardrails in `.env` and restart `secscan`:
     ```ini
     SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1
     SECSCAN_SCAN_BLACKOUT_UTC=00:00-24:00   # Emergency global scan freeze (or maintenance window e.g. 02:00-04:00)
     SECSCAN_DAILY_SCAN_QUOTA=20
     SECSCAN_MAX_CONCURRENT_SCANS=2
     SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT=2
     ```
     > [!NOTE]
     > `core/deployment-guard.js` reads `SECSCAN_MAX_CONCURRENT_SCANS` (and per-tenant DB column `tenants.max_concurrent_scans`), while `.env.example` / `docker-compose.yml` template `SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT`. Set both or update `tenants.max_concurrent_scans` in PostgreSQL to ensure uniform enforcement.
5. **Global token invalidation (if `SECSCAN_TOKEN_SECRET` is suspected compromised)**:
   - Generate a new `SECSCAN_TOKEN_SECRET` (`openssl rand -hex 32`), update `.env` / secret store, and restart `secscan`.

### Verification
1. Confirm disabled user login returns `403` and revoked API key returns `401`.
2. Confirm `GET /api/auth/audit` shows `integrity.valid === true` and records the remediation actions.

---

## Procedure 3: Redis Outage Failover & Recovery

### Symptoms & Alerts
- **Alert Trigger**: `GET /healthz` returns `200` (if Postgres is healthy) with `"cache": { "l1Entries": <n>, "l2Healthy": false }`, and `GET /api/auth/status` reports `"cacheBackend": "memory"`.
- **Expected Fail-Safe Behavior** (`core/cache/index.js`, `core/cache/redis-cache.js`, `core/cache/rate-limiter.js`):
  - After `3` consecutive Redis failures (`failureThreshold=3`), `RedisCacheAdapter` opens its circuit breaker for `30s` (`cooldownMs=30000`) to avoid `2s` command-timeout stalls.
  - `DistributedRateLimiter` automatically fails safe to per-instance bounded L1 memory buckets (`maxBuckets=10000`) and in-memory auth lockouts (`maxLockoutBuckets=10000`).
  - `CacheManager.isJtiRevoked(jti)` automatically falls back from L1 -> PostgreSQL `revoked_tokens` table, so logged-out/revoked JWTs remain rejected.
  - `DomainVerificationService.isDomainVerified()` fails open to PostgreSQL `verified_targets`.

### Triage & Diagnostics
1. Check `/healthz` and container health:
   ```bash
   curl -fsS -H "Host: scanner.example.com" https://scanner.example.com/healthz
   docker compose ps redis
   docker compose logs --tail=50 redis
   ```
2. Test Redis responsiveness and memory/AOF status inside the container:
   ```bash
   docker compose exec redis sh -c 'redis-cli -a "$REDIS_PASSWORD" ping && redis-cli -a "$REDIS_PASSWORD" info memory | grep -E "used_memory_human|maxmemory_human"'
   ```

### Mitigation & Recovery Steps
1. If Redis crashed or OOM'd, verify `maxmemory` (`256mb` with `allkeys-lru` in `docker-compose.yml`) and restart the Redis container:
   ```bash
   docker compose up -d redis
   ```
2. If `REDIS_URL` or `REDIS_PASSWORD` changed, update `.env` and restart `secscan`:
   ```bash
   docker compose up -d secscan
   ```
3. Wait at least `30s` (`cooldownMs`) for `RedisCacheAdapter` half-open probe to reconnect automatically without restarting `secscan`.

### Verification
1. Confirm `l2Healthy` is `true` in `/healthz` and `cacheBackend` is `"redis+memory"` in `/api/auth/status`:
   ```bash
   curl -fsS -H "Host: scanner.example.com" https://scanner.example.com/healthz
   curl -fsS -H "Host: scanner.example.com" https://scanner.example.com/api/auth/status
   ```

---

## Procedure 4: PostgreSQL Connection Saturation, Migration Lock Recovery & Zero-Downtime Vault Key Rotation

### A. PostgreSQL Pool Saturation & Stuck Migration Lock (`732189401`)

#### Symptoms & Alerts
- **Alert Trigger**: `GET /healthz` returns HTTP `503` with `{"status":"degraded","storage":{"backend":"postgres","ok":false}}`, query timeouts (`DATABASE_STATEMENT_TIMEOUT_MS=15000`), or startup hangs waiting on `pg_advisory_lock(732189401)` (`core/db/migrator.js`).

#### Triage & Diagnostics
1. Check PostgreSQL container health and active connections against `DATABASE_POOL_MAX` (default `20` per `secscan` instance):
   ```bash
   docker compose exec postgres psql -U secscan -d secscan -c \
     "SELECT state, wait_event_type, wait_event, COUNT(*) FROM pg_stat_activity WHERE datname = 'secscan' GROUP BY 1,2,3 ORDER BY 4 DESC;"
   ```
2. Check whether a crashed instance is holding advisory lock `732189401` (migrations) or `732189402` (audit chain):
   ```bash
   docker compose exec postgres psql -U secscan -d secscan -c \
     "SELECT l.pid, a.state, a.application_name, NOW() - a.state_change AS age, l.objid FROM pg_locks l JOIN pg_stat_activity a ON l.pid = a.pid WHERE l.locktype = 'advisory' AND l.objid IN (732189401, 732189402);"
   ```

#### Mitigation & Recovery Steps

> [!WARNING]
> Only terminate a PID holding advisory lock `732189401` after verifying no active migration container is legitimately running (`docker compose ps`).

1. Terminate an orphaned backend holding an advisory lock or stuck in `idle in transaction`:
   ```bash
   docker compose exec postgres psql -U secscan -d secscan -c \
     "SELECT pg_terminate_backend(<orphaned-pid>);"
   ```
2. If total app replicas exceed PostgreSQL `max_connections`, reduce `DATABASE_POOL_MAX` per instance (e.g., from `20` to `10`) or raise Postgres `max_connections`, then restart `secscan`:
   ```bash
   docker compose up -d secscan
   ```

#### Verification
```bash
curl -fsS -H "Host: scanner.example.com" https://scanner.example.com/healthz
```
Confirm HTTP `200` and `"storage": { "backend": "postgres", "ok": true }`.

---

### B. Zero-Downtime Secret Vault Master Key Rotation (`--vault-rotate`)

#### Symptoms & Alerts
- **Trigger**: Scheduled master key rotation or suspected `SECSCAN_VAULT_KEY` exposure.
- **Scope**: Atomically re-encrypts persisted `vault.enc.json` and `system-variables.json` (`sysvar:<tenantId>:<name>` AAD) under the new key.

> [!IMPORTANT]
> Never overwrite `SECSCAN_VAULT_KEY` without placing the retiring key in `SECSCAN_VAULT_PREVIOUS_KEYS` first, or existing secrets become undecryptable.

#### Rotation Steps
1. **Stage previous key & activate new key**: Move the current `SECSCAN_VAULT_KEY` into `SECSCAN_VAULT_PREVIOUS_KEYS` (comma- or newline-separated if multiple), generate a new key (`openssl rand -hex 32`), update `.env`, and deploy/restart `secscan`:
   ```ini
   SECSCAN_VAULT_KEY=<new-64-char-hex-key>
   SECSCAN_VAULT_PREVIOUS_KEYS=<old-vault-key>
   ```
   ```bash
   docker compose up -d secscan
   ```
   Existing secrets remain readable via `SECSCAN_VAULT_PREVIOUS_KEYS`.
2. **Re-encrypt persisted records** via CLI (or `POST /api/vault/reencrypt`):
   ```bash
   docker compose exec secscan node bin/cli.js --vault-rotate --json
   ```
   Verify `"ok": true`, `"failedCount": 0`, and `"canRetirePreviousKeys": true`.
3. **Verify status via API**:
   ```bash
   curl -fsS -H "Authorization: Bearer <admin-or-vault-read-jwt>" \
     "https://scanner.example.com/api/vault/status"
   ```
   Confirm `canRetirePreviousKeys` is `true` and stale record counts are `0`.
4. **Retire the old key**: Clear `SECSCAN_VAULT_PREVIOUS_KEYS=` in `.env` and restart `secscan`:
   ```bash
   docker compose up -d secscan
   ```

---

## Escalation Path

If an incident remains unresolved after 15 minutes or involves suspected `audit_logs` tampering (`integrity.valid === false`):
- **Escalate to**: Security Engineering Lead & Database SRE On-Call (`#secscan-oncall` / `#eng-security-incidents`).
- **Preserve Evidence**: Export `GET /api/auth/audit` and PostgreSQL `rate_limit_events` before rotating keys or truncating containers.
