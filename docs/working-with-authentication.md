# Working with Application Authentication

> Practical developer and operator guide for enabling, configuring, and using Security Scanner's fail-closed multi-tenant authentication, RBAC roles, Web UI Sign-In Gate, cookie + CSRF sessions, rotating refresh tokens, scoped API keys, and Domain Ownership Verification.

> [!NOTE]
> This guide covers authenticating **to the Security Scanner application itself** (`SECSCAN_AUTH_ENABLED=1`). For authenticating the scanner **into a target website you are testing** (`.lsr` login macros, `{{VAR:name}}`, TOTP MFA), see [Authentication, Visual `.lsr` Recorder & Secret Vault](authentication-and-lsr.md). For full request/response schemas, see [Production Deployment & REST API Auth Reference](deployment-and-api-auth.md).

---

## 1. Authentication Modes

| Mode | Trigger | Behavior | Persistence |
| :--- | :--- | :--- | :--- |
| **Local Single-User Mode** | `SECSCAN_AUTH_ENABLED=0` and loopback `HOST` (`127.0.0.1` / `localhost`) with `NODE_ENV !== production` | No login gate; all tabs and local endpoints are immediately accessible (`Local Mode` badge in header). | Local `.secscan-history/` + `node:sqlite` (or PostgreSQL if `DATABASE_URL` is set) |
| **Multi-Tenant Auth Mode (Dev / Staging)** | `SECSCAN_AUTH_ENABLED=1` | Full-screen Web UI Sign-In Gate (`#auth-gate-overlay`), RBAC enforcement on `/api/*`, session revocation, login lockout, and `/api/auth/demo-login` disabled (`404`). | PostgreSQL (`DATABASE_URL`) + Redis (`REDIS_URL`), or in-memory/local fallback in dev |
| **Production Fail-Closed Mode** | `NODE_ENV=production` or non-loopback `HOST` (e.g., `0.0.0.0`) | Server **refuses to start** (`PRODUCTION_STARTUP_BLOCKED`) unless `SECSCAN_AUTH_ENABLED=1`, `SECSCAN_TOKEN_SECRET` (≥ 32 chars), `SECSCAN_VAULT_KEY` (≥ 32 chars), and PostgreSQL (`DATABASE_URL`) are set. | PostgreSQL 17 (required) + Redis 7 (recommended) |

---

## 2. Docker Setup & First-Admin Onboarding (Recommended for Teams & Deployment)

The repository ships a complete 3-service [docker-compose.yml](../docker-compose.yml) stack (**Security Scanner + PostgreSQL 17 + Redis 7**) where Postgres and Redis bind strictly to loopback (`127.0.0.1`) on an isolated internal Docker network (`secscan-net`), and the app container runs as non-root `USER node`.

### Step 1: Create `.env` and Generate Strong Secrets

Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```

Generate 32-byte random secrets for every credential:

**Bash / macOS / Linux:**
```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "REDIS_PASSWORD=$(openssl rand -hex 24)"
echo "SECSCAN_TOKEN_SECRET=$(openssl rand -hex 32)"
echo "SECSCAN_VAULT_KEY=$(openssl rand -hex 32)"
```

**PowerShell (Windows):**
```powershell
'POSTGRES_PASSWORD','REDIS_PASSWORD','SECSCAN_TOKEN_SECRET','SECSCAN_VAULT_KEY' | ForEach-Object {
  $hex = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
  "$_=$hex"
}
```

Populate `.env` with your generated values and initial admin bootstrap credentials:

```dotenv
# Core Network & Deployment Mode
PORT=4321
NODE_ENV=production
SECSCAN_AUTH_ENABLED=1
SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1

# Required if deploying behind a real domain / reverse proxy (leave blank for localhost)
SECSCAN_ALLOWED_HOSTS=secscan.example.com
SECSCAN_ALLOWED_ORIGINS=https://secscan.example.com
SECSCAN_TRUST_PROXY=1

# PostgreSQL 17 & Redis 7 (replace placeholders with generated secrets)
STORAGE_BACKEND=postgres
POSTGRES_DB=secscan
POSTGRES_USER=secscan
POSTGRES_PASSWORD=<generated-postgres-password>
REDIS_PASSWORD=<generated-redis-password>

# Required >= 32-char cryptographic keys (replace with generated secrets)
SECSCAN_TOKEN_SECRET=<generated-token-secret>
SECSCAN_VAULT_KEY=<generated-vault-key>

# Initial Admin Account Bootstrap (created once on first startup)
SECSCAN_DEFAULT_TENANT=default
SECSCAN_ADMIN_EMAIL=admin@example.com
SECSCAN_ADMIN_PASSWORD=<strong-initial-admin-password>

# Optional: Gemini Interactions API (default model: gemini-3.8-flash)
GEMINI_API_KEY=<optional-gemini-api-key>
SECSCAN_GEMINI_MODEL=gemini-3.8-flash
SECSCAN_GEMINI_DEEP_MODEL=gemini-4-argon
```

> [!WARNING]
> Never commit `.env`, `SECSCAN_TOKEN_SECRET`, `SECSCAN_VAULT_KEY`, or `SECSCAN_ADMIN_PASSWORD` to Git. Store them in your secret manager (AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault, or Kubernetes Secrets).

### Step 2: Launch the Docker Stack & Verify Health

```bash
docker compose up -d --build
docker compose ps
```

Wait for `secscan-postgres`, `secscan-redis`, and `security-scanner` to report `healthy`, then verify health and auth status:

```bash
curl -fsS http://127.0.0.1:4321/healthz
curl -fsS http://127.0.0.1:4321/api/auth/status
```

Expected `/healthz` output confirms PostgreSQL and Redis are connected:
```json
{
  "status": "ok",
  "authEnabled": true,
  "storage": { "backend": "postgres", "ok": true },
  "cache": { "l1Entries": 0, "l2Configured": true, "l2Healthy": true }
}
```

### Step 3: Sign In as Admin & Finish Initial Workspace Setup

1. Open `http://127.0.0.1:4321` (or `https://secscan.example.com` behind your TLS reverse proxy).
2. In the **Sign-In Gate (`#auth-gate-overlay`)**, enter:
   - **Tenant ID**: `default` (matching `SECSCAN_DEFAULT_TENANT`)
   - **Email**: your `SECSCAN_ADMIN_EMAIL`
   - **Password**: your `SECSCAN_ADMIN_PASSWORD`
3. Once signed in, click **`🛡️ Access & Domains`** in the top header to complete first-day setup:
   - **Create your daily admin/analyst accounts** (`POST /api/auth/users`) so operators do not share the bootstrap account.
   - **Remove `SECSCAN_ADMIN_PASSWORD` from `.env`** after verifying your persisted admin account in PostgreSQL (`docker compose up -d` restarts cleanly without re-creating the user, and avoids leaving a plaintext admin password in `.env`).
   - **Verify your first owned domain** under **Domain Ownership Verification** (`_secscan-verify.<domain>` DNS TXT or `/.well-known/secscan-verify.txt`) before launching external scans.
   - **Mint scoped API keys** (e.g., `viewer` or `analyst` with expiration) for CI/CD pipelines.

### Step 4: Self-Scan Your Deployment Before Exposing It

Run SecScan's own CLI against your running instance (plus `--repo-audit` on your deployment config) to confirm security headers, auth enforcement, and zero exposed secrets:

```bash
# Audit Docker / IaC / config hygiene locally
docker compose exec secscan node bin/cli.js --repo-audit . --json

# Verify unauthenticated API requests are rejected with 401
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:4321/api/history
# Expected: 401

# Verify demo login is disabled in auth/production mode
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:4321/api/auth/demo-login
# Expected: 404

# Run a quick self-scan against the live instance (over HTTPS in production)
docker compose exec secscan node bin/cli.js http://127.0.0.1:4321 --allow-private --profile api
```

---

## 2B. Running Locally Without Docker (Native Node.js)

If you want to test authentication locally without Docker/Postgres:

**PowerShell:**
```powershell
$env:HOST = '127.0.0.1'
$env:PORT = '4321'
$env:SECSCAN_AUTH_ENABLED = '1'
$env:SECSCAN_TOKEN_SECRET = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
$env:SECSCAN_VAULT_KEY    = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
$env:SECSCAN_DEFAULT_TENANT = 'default'
$env:SECSCAN_ADMIN_EMAIL = 'admin@example.com'
$env:SECSCAN_ADMIN_PASSWORD = '<strong-admin-password>'
$env:SECSCAN_REQUIRE_DOMAIN_VERIFICATION = '1'
node core/server.js
```

**Bash:**
```bash
HOST=127.0.0.1 \
PORT=4321 \
SECSCAN_AUTH_ENABLED=1 \
SECSCAN_TOKEN_SECRET="$(openssl rand -hex 32)" \
SECSCAN_VAULT_KEY="$(openssl rand -hex 32)" \
SECSCAN_DEFAULT_TENANT=default \
SECSCAN_ADMIN_EMAIL=admin@example.com \
SECSCAN_ADMIN_PASSWORD='<strong-admin-password>' \
SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1 \
node core/server.js
```

---

## 3. Signing In via the Web UI

1. Open `http://127.0.0.1:4321` (or your configured HTTPS hostname in `SECSCAN_ALLOWED_HOSTS`).
2. The app checks `GET /api/auth/status` and `GET /api/auth/me`. When unauthenticated, `#auth-gate-overlay` blocks the dashboard (`inert` background).
3. Enter your **Tenant ID** (`default`), **Email**, and **Password** and submit.
4. On success:
   - The server sets two cookies: `secscan_session` (`HttpOnly; SameSite=Strict; Path=/`; `Secure` on HTTPS) and `secscan_csrf` (`SameSite=Strict; Path=/`).
   - Zero tokens or secrets are stored in `localStorage` or `sessionStorage`.
   - The global fetch interceptor (`ui/components/auth-gate.js`) automatically sends `credentials: 'same-origin'`, attaches `X-CSRF-Token` on `POST`/`PUT`/`PATCH`/`DELETE`, and transparently rotates expired access tokens via `POST /api/auth/refresh`.
   - The header displays your principal badge (`email · role @ tenant`), **`🛡️ Access & Domains`** (`#header-admin-access-btn`), and **`🚪 Sign Out`** (`#header-logout-btn`).
5. Clicking **`🚪 Sign Out`** calls `POST /api/auth/logout`, revokes the token `jti` + refresh session family in Redis/PostgreSQL, purges sensitive client state, and re-locks the UI.

---

## 4. Roles & Permissions Matrix (RBAC)

Every `/api/*` route enforces both **granular permissions** and **strict tenant isolation** (`tenantId` match). In multi-replica PostgreSQL deployments, user status (`disabled`), role updates, customizable tenant role policies, and per-user permission overrides are verified live against the database on every request.

| Role | Default Granted Permissions | Typical Usage |
| :--- | :--- | :--- |
| **`admin`** | `*` (all 25 permissions, locked — includes `users:manage`, `audit:read`, `vault:write`, `runners:manage`, `system:doctor:probe`, `admin:manage`) | Manage tenant users, role policies, audit logs, `/api/repo/audit`, CVE sync, blackout overrides, and private CIDR scopes |
| **`analyst`** | `scans:read`, `scans:write`, `reports:read`, `vault:read`, `issues:sync`, `easm:read`, `easm:write`, `targets:verify`, `system:doctor`, `apikeys:manage` | Verify owned domains, launch scans against verified targets, run read-only `🩺 System Doctor` diagnostics, manage own API keys, triage findings, sync issues, and run EASM |
| **`viewer`** | `scans:read`, `reports:read`, `easm:read` | Read-only access to scan results, reports, compliance posture, and EASM dashboards |
| **`runner`** | `runners:poll`, `runners:heartbeat`, `runners:complete` | Outbound VPC runner agents polling and reporting private-network jobs |

> [!TIP]
> **Customizing Permissions Without Changing Code:** Tenant admins can customize default permissions for `analyst`, `viewer`, and `runner` via **Role Policies** (`PUT /api/auth/roles/:role`), grant or revoke individual permissions per user via `allowPermissions` / `denyPermissions` overrides (`PATCH /api/auth/users/:userId`, where **deny always overrides allow**), and restrict API keys to a least-privilege `permissions[]` subset (`POST /api/auth/api-keys`). See the **[🛡️ Granular Permissions & Error Reference](permissions-and-error-reference.md)** for the full 25-permission catalog, `System Doctor` fix steps, and all HTTP `400`–`503` error codes.

---

## 5. Working with the REST API (Tokens, Cookies, Refresh & Logout)

### Option A: Bearer Token Flow (CLI / Scripts / Postman)

```bash
# 1. Sign in and capture access + refresh tokens
curl -sS -X POST http://127.0.0.1:4321/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "default",
    "email": "admin@example.com",
    "password": "<strong-admin-password>"
  }'

# 2. Verify active identity using the returned accessToken
curl -sS http://127.0.0.1:4321/api/auth/me \
  -H "Authorization: Bearer <accessToken>"

# 3. Rotate tokens before accessToken expires (single-use refresh token!)
curl -sS -X POST http://127.0.0.1:4321/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{ "refreshToken": "<refreshToken>" }'

# 4. Log out and revoke the access token JTI immediately
curl -sS -X POST http://127.0.0.1:4321/api/auth/logout \
  -H "Authorization: Bearer <accessToken>" \
  -H "Content-Type: application/json" \
  -d '{ "refreshToken": "<refreshToken>" }'
```

> [!IMPORTANT]
> Refresh tokens are **single-use with atomic reuse detection**. Replaying an already-rotated refresh token revokes the entire session family (`401 Refresh token reuse detected; session family revoked`).

### Option B: Cookie + CSRF Flow (Browsers / `curl -c`)

When authenticating with the `secscan_session` cookie instead of an `Authorization: Bearer` header, state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) **must** include `X-CSRF-Token` matching the `secscan_csrf` cookie:

```bash
# Save cookies on login
curl -sS -c cookies.txt -X POST http://127.0.0.1:4321/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"tenantId":"default","email":"admin@example.com","password":"<strong-admin-password>"}'

# Extract secscan_csrf from cookies.txt and send as X-CSRF-Token on POST
CSRF_TOKEN=$(awk '$6 == "secscan_csrf" {print $7}' cookies.txt)
curl -sS -b cookies.txt -X POST http://127.0.0.1:4321/api/auth/logout \
  -H "X-CSRF-Token: $CSRF_TOKEN"
```

---

## 6. Managing Users, Scoped API Keys & Audit Logs

You can manage all three either from the Web UI (**`🛡️ Access & Domains`** in the top header) or via REST API:

### Create & Disable Users (`admin` only)
```bash
# Create an analyst user
curl -sS -X POST http://127.0.0.1:4321/api/auth/users \
  -H "Authorization: Bearer <adminToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "analyst@example.com",
    "password": "<strong-user-password>",
    "role": "analyst"
  }'

# Demote or disable a user (takes effect immediately across all replicas)
curl -sS -X PATCH http://127.0.0.1:4321/api/auth/users/<userId> \
  -H "Authorization: Bearer <adminToken>" \
  -H "Content-Type: application/json" \
  -d '{ "disabled": true }'
```

### Issue & Revoke Scoped API Keys (CI/CD & Automation)

API keys are stored as SHA-256 hashes only; the raw `secscan_...` secret is shown **once** at creation. A caller can never mint a key with a role higher than their own.

```bash
# Mint a read-only CI API key expiring in 30 days
curl -sS -X POST http://127.0.0.1:4321/api/auth/api-keys \
  -H "Authorization: Bearer <adminToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "github-actions-ci",
    "role": "viewer",
    "expiresInMs": 2592000000
  }'

# Use the API key as a Bearer token
curl -sS http://127.0.0.1:4321/api/history \
  -H "Authorization: Bearer secscan_<generated-key>"

# Revoke immediately
curl -sS -X DELETE http://127.0.0.1:4321/api/auth/api-keys/<keyId> \
  -H "Authorization: Bearer <adminToken>"
```

### Inspect Tamper-Evident Audit Logs (`admin` only)
```bash
curl -sS "http://127.0.0.1:4321/api/auth/audit?limit=50" \
  -H "Authorization: Bearer <adminToken>"
```
Returns tenant-scoped audit entries plus `integrity: { valid: true, entriesChecked: N }` verifying the SHA-256 hash chain (`prevHash -> entryHash`).

---

## 7. Verifying Domain Ownership Before Scanning

When `SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1` (enabled by default in deployed production mode), launching scans or probes against unverified external domains returns `403 DOMAIN_NOT_VERIFIED`.

```bash
# 1. Request a verification challenge (dns_txt or http_well_known)
curl -sS -X POST http://127.0.0.1:4321/api/targets/verify/challenge \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{ "domain": "example.com", "method": "dns_txt" }'

# 2. Publish the returned token at ONE of:
#    - DNS TXT record:  _secscan-verify.example.com  ->  secscan-verify=<32-hex>
#    - HTTPS file:      https://example.com/.well-known/secscan-verify.txt

# 3. Trigger verification check (verified apex domains also cover subdomains like app.example.com)
curl -sS -X POST http://127.0.0.1:4321/api/targets/verify/check \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{ "domain": "example.com", "method": "dns_txt" }'
```

---

## 8. Deploying Behind a Reverse Proxy (Host & Origin Allowlist)

By default, the server rejects any `Host` or `Origin` header outside `localhost` / `127.0.0.1` / `[::1]` to prevent DNS rebinding and CSRF. When deploying on a real domain, set exact allowlists (no wildcards):

```bash
SECSCAN_ALLOWED_HOSTS=secscan.example.com
SECSCAN_ALLOWED_ORIGINS=https://secscan.example.com
SECSCAN_TRUST_PROXY=1
```

---

## 9. Troubleshooting Auth & Guardrail Errors

| HTTP Status | Error / Code | Cause | Resolution |
| :--- | :--- | :--- | :--- |
| Startup exit | `PRODUCTION_STARTUP_BLOCKED` | Missing `SECSCAN_AUTH_ENABLED=1`, ≥ 32-char `SECSCAN_TOKEN_SECRET`, ≥ 32-char `SECSCAN_VAULT_KEY`, or `DATABASE_URL` in production/non-loopback mode | Set the required env vars in `.env` / secret manager and restart |
| `401 Unauthorized` | `Missing or invalid Authorization Bearer token` / `Session token revoked` | Unauthenticated request, expired access token, revoked `jti`, or disabled user | Refresh via `POST /api/auth/refresh` or sign in again at `POST /api/auth/login` |
| `403 Forbidden` | `Forbidden: Invalid Origin or Host header` | Accessing server through a domain not listed in `SECSCAN_ALLOWED_HOSTS` / `SECSCAN_ALLOWED_ORIGINS` | Add the exact hostname and HTTPS origin to `SECSCAN_ALLOWED_HOSTS` and `SECSCAN_ALLOWED_ORIGINS` |
| `403 Forbidden` | `CSRF token mismatch` | Cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` missing matching `X-CSRF-Token` header | Read `secscan_csrf` cookie and send it in `X-CSRF-Token` (or use `Authorization: Bearer`) |
| `403 Forbidden` | `DOMAIN_NOT_VERIFIED` | External scan target has not completed ownership verification | Verify the domain (or its apex domain) via `/api/targets/verify/challenge` + `/check` |
| `403 Forbidden` | `PRIVATE_TARGET_FORBIDDEN` / `CLOUD_IMDS_BLOCKED` | Non-admin attempted `allowPrivate: true` outside tenant `allowedCidrs`, or target resolved to Cloud IMDS (`169.254.169.254`, etc.) | Configure tenant `allowedCidrs` (admin) for authorized internal ranges; Cloud IMDS is unconditionally blocked |
| `423 Locked` | `SCAN_BLACKOUT_WINDOW` | Current UTC time falls inside `SECSCAN_SCAN_BLACKOUT_UTC` | Wait until `nextAllowedAt` or have an `admin` explicitly pass `overrideBlackout: true` |
| `429 Too Many Requests` | Login lockout / `CONCURRENT_SCAN_LIMIT` / `DAILY_SCAN_QUOTA_EXCEEDED` | Repeated failed logins (exponential backoff after 5 failures) or tenant rate/scan quota reached | Respect `Retry-After`; see [Runbook: Deployment & Abuse Response](runbooks/deployment-and-abuse-response.md) |
| `503 Service Unavailable` | `REVOCATION_STORE_UNAVAILABLE` / `QUOTA_STORE_UNAVAILABLE` | PostgreSQL unreachable during authoritative JTI revocation or scan quota reservation (fail-closed) | Restore PostgreSQL connectivity and confirm `GET /healthz` reports `storage.ok: true` |
