# Production Deployment, Authentication & Anti-Abuse REST API Reference

Guide for deploying Security Scanner v2.8 in production with **PostgreSQL 17**, **Redis 7**, fail-closed **Multi-Tenant RBAC**, **Domain Ownership Verification**, and **Host/Origin** protections, plus complete endpoint specifications.

---

## 1. Production Deployment Checklist

### Environment Variables (Verified Against `.env.example` & Runtime Guards)

> [!CAUTION]
> When `NODE_ENV=production` or `HOST` is non-loopback (e.g. `0.0.0.0` in `Dockerfile`), `validateProductionStartup()` (`core/deployment-guard.js`) **refuses to start** (`PRODUCTION_STARTUP_BLOCKED`) unless `SECSCAN_AUTH_ENABLED=1`, `SECSCAN_TOKEN_SECRET` (`>= 32` chars/bytes), `SECSCAN_VAULT_KEY` (`>= 32` chars/bytes), and PostgreSQL (`DATABASE_URL` or `PGHOST` + `PGDATABASE`) are configured.

| Variable | Type | Required in Prod | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `HOST` | string | No | `127.0.0.1` (`0.0.0.0` in Docker) | Bind interface; non-loopback triggers deployed-mode checks |
| `PORT` | integer | No | `4321` | HTTP listener port |
| `NODE_ENV` | string | Yes (`production`) | `development` | `production` enables strict secret validation and fail-closed startup |
| `SECSCAN_AUTH_ENABLED` | `0` \| `1` | Yes (`1`) | `0` (`1` in `Dockerfile`) | Enables RBAC middleware, sessions, and API key enforcement |
| `SECSCAN_TOKEN_SECRET` | string | Yes (`>= 32` chars) | - | HMAC-SHA256 signing key for session JWTs (`openssl rand -hex 32`) |
| `SECSCAN_VAULT_KEY` | string | Yes (`>= 32` chars) | - | AES-256-GCM Secret Vault master key (`openssl rand -hex 32`) |
| `SECSCAN_VAULT_PREVIOUS_KEYS` | string | No | `""` | Comma/newline-separated prior vault keys for zero-downtime `--vault-rotate` |
| `SECSCAN_DEFAULT_TENANT` | string | No | `default` | Initial tenant organization ID created on startup |
| `SECSCAN_ADMIN_EMAIL` | string | Recommended | `""` | Initial `admin` account email bootstrapped on startup |
| `SECSCAN_ADMIN_PASSWORD` | string | Recommended | `""` | Initial `admin` password (`scrypt` hashed; required with `SECSCAN_ADMIN_EMAIL`) |
| `SECSCAN_SESSION_TTL_MS` | integer | No | `900000` (`.env.example`) | Access token lifetime hint in ms (`AuthRbacStore` default: `3600000`) |
| `SECSCAN_REFRESH_TTL_MS` | integer | No | `604800000` (7 days) | Rotating refresh token lifetime in ms |
| `STORAGE_BACKEND` | enum | No | `auto` (`postgres` in Compose) | `postgres` \| `local` \| `auto` |
| `DATABASE_URL` | string | Yes (unless `PGHOST`+`PGDATABASE`) | - | PostgreSQL URI (`postgres://user:pass@host:5432/secscan`) |
| `DATABASE_SSL` | enum | Recommended (`verify-full`) | `false` | `false` \| `require` \| `verify-full` (`verify-full` enforces CA/hostname validation) |
| `DATABASE_POOL_MAX` | integer | No | `20` | Max `pg` pool connections per instance (`1`–`500`) |
| `DATABASE_IDLE_TIMEOUT_MS` | integer | No | `30000` | Idle PG client close timeout in ms |
| `DATABASE_CONNECT_TIMEOUT_MS` | integer | No | `5000` | PG connection acquisition timeout in ms |
| `DATABASE_STATEMENT_TIMEOUT_MS` | integer | No | `15000` | PG statement timeout in ms |
| `SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD` | `0` \| `1` | No | `0` | Explicit override to run without PostgreSQL in production (not recommended) |
| `REDIS_URL` | string | Recommended | `""` | Redis 7 connection URI (`redis://:pass@host:6379/0` or `rediss://` for TLS) |
| `SECSCAN_CACHE_L1_MAX_ENTRIES` | integer | No | `1000` | Bounded L1 LRU cache entry limit |
| `SECSCAN_CACHE_L1_MAX_MB` | integer | No | `64` | Bounded L1 LRU memory limit in MiB |
| `SECSCAN_ALLOWED_HOSTS` | string | Yes (behind proxy) | `""` | Comma/newline exact `host[:port]` allowlist (NO wildcards `*`, schemes, or paths) |
| `SECSCAN_ALLOWED_ORIGINS` | string | If cross-origin UI | `""` | Comma/newline exact `http(s)://host[:port]` allowlist (NO wildcards or trailing `/`) |
| `SECSCAN_TRUST_PROXY` | `0` \| `1` | No | `0` | Trust `X-Forwarded-For` / `X-Forwarded-Proto` from reverse proxy |
| `SECSCAN_REQUIRE_DOMAIN_VERIFICATION` | `0` \| `1` | No | Auto (`1` when deployed+auth) | Require DNS TXT or `.well-known` domain ownership proof before active scanning |
| `SECSCAN_MAX_CONCURRENT_SCANS` | integer | No | `3` | Active scan limit read by `enforceScanDeploymentGuardrails()` (overridden by DB `tenants.max_concurrent_scans`) |
| `SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT` | integer | No | `3` | Compose / `.env.example` tenant concurrency setting |
| `SECSCAN_DAILY_SCAN_QUOTA` | integer | No | `50` | Daily scan limit per tenant (overridden by DB `tenants.daily_scan_quota`) |
| `SECSCAN_SCAN_BLACKOUT_UTC` | string | No | `""` | Optional UTC blackout windows (e.g. `Mon-Fri 13:00-17:00, daily 02:00-04:00`) |
| `GEMINI_API_KEY` | string | No | `""` | Google Gemini API key for `@google/genai` Interactions API |
| `SECSCAN_GEMINI_MODEL` | string | No | `gemini-3.8-flash` | Default Gemini Interactions model |
| `SECSCAN_GEMINI_DEEP_MODEL` | string | No | `gemini-4-argon` | Deep reasoning / attack-path synthesis model |
| `SECSCAN_GEMINI_FAST_MODEL` | string | No | `gemini-3.5-flash-lite` | Low-latency classification/summary model |

### Reverse Proxy, Host/Origin Allowlist & TLS Hardening

1. **Terminate TLS at your reverse proxy** (Nginx, Caddy, Envoy, or cloud ALB) and forward `Host`, `X-Forwarded-Proto: https`, and `X-Forwarded-For`. Setting `X-Forwarded-Proto: https` in deployed mode causes `secscan_session`, `secscan_refresh`, and `secscan_csrf` cookies to include the `; Secure` attribute.
2. **Configure `SECSCAN_ALLOWED_HOSTS` strictly**: `isHostAndOriginAllowed()` (`core/deployment-guard.js`) rejects any request whose `Host` header does not match loopback or an exact entry in `SECSCAN_ALLOWED_HOSTS` (DNS rebinding protection). Wildcards (`*.example.com`), schemes, paths, and userinfo are rejected at startup.
3. **Configure `SECSCAN_ALLOWED_ORIGINS` when hosting UI/API on separate origins**: Must be exact `https://app.example.com` origins without trailing slashes.

### PostgreSQL 17 & Redis 7 Quickstart (Docker Compose)

> [!NOTE]
> The repository's `docker-compose.yml` sets `NODE_ENV=development` and `command: ["node", "--watch", "core/server.js"]` for local live-reload development. For production, run the `Dockerfile` image (`NODE_ENV=production`, `SECSCAN_AUTH_ENABLED=1`, `CMD ["node", "core/server.js"]`) with strong generated credentials.

1. Copy `.env.example` to `.env` and populate strong secrets:
   ```bash
   cp .env.example .env
   openssl rand -hex 32   # Set SECSCAN_TOKEN_SECRET
   openssl rand -hex 32   # Set SECSCAN_VAULT_KEY
   openssl rand -hex 32   # Set POSTGRES_PASSWORD and REDIS_PASSWORD
   ```
2. Start PostgreSQL 17, Redis 7, and the scanner stack:
   ```bash
   docker compose up -d --build
   ```
3. Verify liveness and auth configuration:
   ```bash
   curl -fsS http://127.0.0.1:4321/healthz
   curl -fsS http://127.0.0.1:4321/api/auth/status
   ```

---

## 2. REST API Endpoint Specifications

All JSON error payloads follow `{"error": "<message>"}` (with optional `"code"` and `"retryAfterSec"` fields). Rate-limited endpoints return `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` on `429`.

### `GET` `/healthz` & `GET` `/api/health`

Returns server liveness, auth activation state, PostgreSQL/local storage health, and L1/L2 Redis cache telemetry.

- **Authentication**: Public (exempt from bearer auth even when `SECSCAN_AUTH_ENABLED=1`)
- **Required Scope**: None
- **Rate Limit**: Exempt

#### Request
*No query parameters or body.*

**Example Request:**
```bash
curl -fsS -H "Host: scanner.example.com" "https://scanner.example.com/healthz"
```

#### Responses

**`200 OK`**
```json
{
  "status": "ok",
  "authEnabled": true,
  "storage": {
    "backend": "postgres",
    "ok": true
  },
  "cache": {
    "l1Entries": 14,
    "l2Healthy": true
  }
}
```

**`503 Service Unavailable`** *(Database health check failed)*
```json
{
  "status": "degraded",
  "authEnabled": true,
  "storage": {
    "backend": "postgres",
    "ok": false
  },
  "cache": {
    "l1Entries": 14,
    "l2Healthy": true
  }
}
```

---

### `GET` `/api/auth/status`

Returns authentication mode, deployed mode status, domain verification enforcement, and active storage/cache backends.

- **Authentication**: Public
- **Required Scope**: None
- **Rate Limit**: Exempt

**Example Request:**
```bash
curl -fsS -H "Host: scanner.example.com" "https://scanner.example.com/api/auth/status"
```

#### Responses

**`200 OK`**
```json
{
  "authEnabled": true,
  "deployedMode": true,
  "requireDomainVerification": true,
  "storageBackend": "postgres",
  "cacheBackend": "redis+memory"
}
```

---

### `POST` `/api/auth/login`

Authenticates a tenant user via `email` or `userId` and `password`, clears auth failure counters on success, and issues a signed HMAC-SHA256 access token, a rotating refresh token (`secscan_rt_*`), a CSRF token, and `HttpOnly; SameSite=Strict` cookies (`secscan_session`, `secscan_refresh`, `secscan_csrf`).

- **Authentication**: Public
- **Required Scope**: None
- **Rate Limit**: `login` preset (`10` requests / `15` min per IP/tenant/identity) + exponential account lockout (`5` failures -> `60s` to `15m`)

#### Request

**Headers:**
| Header | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `Content-Type` | string | Yes | `application/json` |

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `email` | string | Conditional | User email (required if `userId` omitted) | `"admin@example.com"` |
| `userId` | string | Conditional | User ID (required if `email` omitted) | `"usr_a1b2c3"` |
| `password` | string | Yes | Account password | `"correct-horse-battery-staple"` |
| `tenantId` | string | Conditional | Required if credentials match multiple tenants | `"default"` |

**Example Request:**
```bash
curl -i -X POST "https://scanner.example.com/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "admin@example.com",
    "password": "<password>",
    "tenantId": "default"
  }'
```

#### Responses

**`200 OK`** *(Also sets `Set-Cookie: secscan_session=...; HttpOnly; SameSite=Strict; Path=/; Secure`, `secscan_refresh=...; Path=/api/auth`, `secscan_csrf=...`)*
```json
{
  "token": "<jwt-access-token>",
  "accessToken": "<jwt-access-token>",
  "refreshToken": "secscan_rt_<hex>",
  "csrfToken": "<48-hex-csrf-token>",
  "expiresIn": 3600,
  "userId": "usr_a1b2c3d4e5f6",
  "tenantId": "default",
  "email": "admin@example.com",
  "role": "admin"
}
```

**Error Status Codes:**
| Status | Cause | Remediation |
| :--- | :--- | :--- |
| `400 Bad Request` | Missing `email`/`userId` or `password`, or ambiguous multi-tenant credentials | Supply `email`/`userId`, `password`, and explicit `tenantId` |
| `401 Unauthorized` | Invalid credentials | Verify credentials; repeated failures trigger lockout |
| `403 Forbidden` | User account is disabled | Contact tenant admin to re-enable account |
| `429 Too Many Requests` | `login` rate limit or account lockout active | Wait for `Retry-After` seconds before retrying |
| `503 Service Unavailable` | `SECSCAN_AUTH_ENABLED` is `0` | Enable enterprise auth (`SECSCAN_AUTH_ENABLED=1`) |

---

### `POST` `/api/auth/refresh`

Rotates a `secscan_rt_*` refresh token and mints a fresh access token + refresh token pair. If a previously used or revoked refresh token is replayed, **the entire session family is revoked immediately** (`session.refresh_reuse_detected`).

- **Authentication**: Public (validates refresh token in body or `secscan_refresh` cookie + `X-CSRF-Token` double-submit header)
- **Required Scope**: None
- **Rate Limit**: `login` preset (`10` requests / `15` min per IP)

#### Request

**Headers:**
| Header | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `Content-Type` | string | No | `application/json` |
| `X-CSRF-Token` | string | Conditional | Required when authenticating via `secscan_refresh` cookie without body `refreshToken`; must match `secscan_csrf` cookie |

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `refreshToken` | string | Conditional | Refresh token (required if `secscan_refresh` cookie not sent) | `"secscan_rt_<hex>"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/auth/refresh" \
  -H "Content-Type: application/json" \
  -d '{
    "refreshToken": "secscan_rt_<hex>"
  }'
```

#### Responses

**`200 OK`**
```json
{
  "token": "<new-jwt-access-token>",
  "accessToken": "<new-jwt-access-token>",
  "refreshToken": "secscan_rt_<new-hex>",
  "csrfToken": "<new-csrf-token>",
  "expiresIn": 3600,
  "userId": "usr_a1b2c3d4e5f6",
  "tenantId": "default",
  "role": "admin"
}
```

**Error Status Codes:**
| Status | Cause | Remediation |
| :--- | :--- | :--- |
| `400 Bad Request` | Missing `refreshToken` or non-object body | Provide `refreshToken` in JSON body or `secscan_refresh` cookie |
| `401 Unauthorized` | Invalid, expired, or reused refresh token (family revoked) | Re-authenticate via `POST /api/auth/login` |
| `403 Forbidden` | Missing/invalid `X-CSRF-Token` (cookie mode) or disabled user | Send matching `X-CSRF-Token` header or contact admin |
| `429 Too Many Requests` | Refresh rate limit exceeded | Wait for `Retry-After` seconds |
| `503 Service Unavailable` | Auth disabled | Enable `SECSCAN_AUTH_ENABLED=1` |

---

### `POST` `/api/auth/logout`

Revokes the caller's access token `jti` (stored in L1, L2 Redis, and PostgreSQL `revoked_tokens`), revokes the refresh token's session family, and clears `secscan_session`, `secscan_refresh`, and `secscan_csrf` cookies.

- **Authentication**: Bearer Token (`Authorization: Bearer <JWT>`) or Session Cookie (`secscan_session` + `X-CSRF-Token`)
- **Required Scope**: Authenticated (`permission: null`)
- **Rate Limit**: `api` preset (`120 req/min`)

#### Request

**Headers:**
| Header | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `Authorization` | string | Conditional | `Bearer <access-jwt>` (or `secscan_session` cookie + `X-CSRF-Token`) |
| `Content-Type` | string | No | `application/json` |

**Body Schema:** *(Optional)*
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `refreshToken` | string | No | Explicit refresh token to revoke in addition to cookie/access token | `"secscan_rt_<hex>"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/auth/logout" \
  -H "Authorization: Bearer <access-jwt>" \
  -H "Content-Type: application/json" \
  -d '{"refreshToken": "secscan_rt_<hex>"}'
```

#### Responses

**`200 OK`**
```json
{
  "loggedOut": true
}
```

**Error Status Codes:**
| Status | Cause | Remediation |
| :--- | :--- | :--- |
| `401 Unauthorized` | Missing, invalid, or already-revoked token | None needed if session already invalidated |
| `403 Forbidden` | Cookie mode without valid `X-CSRF-Token` | Include `X-CSRF-Token` header matching `secscan_csrf` |
| `503 Service Unavailable` | Auth disabled | Enable `SECSCAN_AUTH_ENABLED=1` |

---

### `GET` `/api/auth/me`

Returns the currently authenticated principal (`userId`, `keyId`, `tenantId`, `role`, `authType`) or `local-single-user` mode status when auth is disabled.

- **Authentication**: Bearer Token (`<JWT>` or `secscan_*` API key) or Session Cookie (when auth enabled)
- **Required Scope**: Authenticated (`permission: null`)
- **Rate Limit**: `api` preset (`120 req/min`)

**Example Request:**
```bash
curl -fsS -H "Authorization: Bearer <access-jwt>" \
  "https://scanner.example.com/api/auth/me"
```

#### Responses

**`200 OK`**
```json
{
  "authenticated": true,
  "mode": "rbac",
  "userId": "usr_a1b2c3d4e5f6",
  "keyId": null,
  "tenantId": "default",
  "role": "admin",
  "authType": "session",
  "principal": {
    "authType": "session",
    "userId": "usr_a1b2c3d4e5f6",
    "tenantId": "default",
    "role": "admin",
    "jti": "jti_..."
  }
}
```

---

### `GET` `/api/auth/users`

Lists users scoped to the caller's tenant (or `tenantId` query parameter for admins).

- **Authentication**: Bearer Token or Session Cookie
- **Required Scope**: `admin:manage` (`admin` role)
- **Rate Limit**: `api` preset (`120 req/min`)

**Query Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `tenantId` | query | string | No | Target tenant ID (defaults to caller's `tenantId`) |

**Example Request:**
```bash
curl -fsS -H "Authorization: Bearer <admin-jwt>" \
  "https://scanner.example.com/api/auth/users?tenantId=default"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "users": [
    {
      "userId": "usr_a1b2c3d4e5f6",
      "tenantId": "default",
      "email": "admin@example.com",
      "role": "admin",
      "disabled": false,
      "createdAt": "2026-12-03T12:00:00.000Z"
    }
  ]
}
```

---

### `POST` `/api/auth/users`

Creates a new tenant user with `scrypt` password hashing and persists to PostgreSQL when enabled.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `admin:manage`
- **Rate Limit**: `api` preset (`120 req/min`)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `email` | string | No | User email (unique per tenant) | `"analyst@example.com"` |
| `userId` | string | No | Custom ID (`[A-Za-z0-9._-]{1,128}`); auto-generated `usr_*` if omitted | `"analyst-1"` |
| `password` | string | No | Cleartext password (hashed via `scrypt`, max 1024 chars) | `"strong-passphrase"` |
| `role` | enum | No | `admin` \| `analyst` \| `viewer` \| `runner` (default: `viewer`) | `"analyst"` |
| `tenantId` | string | No | Tenant ID (defaults to caller's `tenantId`) | `"default"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/auth/users" \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "analyst@example.com",
    "password": "<strong-password>",
    "role": "analyst"
  }'
```

#### Responses

**`201 Created`**
```json
{
  "user": {
    "userId": "usr_91f4c2a1b0e8",
    "tenantId": "default",
    "email": "analyst@example.com",
    "role": "analyst",
    "disabled": false,
    "createdAt": "2026-12-03T12:05:00.000Z"
  }
}
```

**Error Status Codes (`GET|POST|PATCH /api/auth/users`):**
| Status | Cause | Remediation |
| :--- | :--- | :--- |
| `400 Bad Request` | Invalid `role`, invalid `userId`, or missing `role`/`disabled` in `PATCH` | Supply valid RBAC role (`admin`, `analyst`, `viewer`, `runner`) |
| `403 Forbidden` | Caller lacks `admin:manage` or attempted cross-tenant access | Authenticate as tenant `admin` |
| `404 Not Found` | Target `userId` does not exist (`PATCH`) | Verify `userId` via `GET /api/auth/users` |
| `409 Conflict` | Duplicate `userId` or `email` in tenant (`POST`) | Choose a unique `email` or `userId` |
| `503 Service Unavailable` | Auth disabled | Enable `SECSCAN_AUTH_ENABLED=1` |

---

### `PATCH` `/api/auth/users/:userId`

Updates a user's `role` and/or `disabled` flag. Setting `disabled: true` immediately revokes all active refresh session families for that user.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `admin:manage`
- **Rate Limit**: `api` preset (`120 req/min`)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `role` | enum | Conditional | `admin` \| `analyst` \| `viewer` \| `runner` (at least one of `role` or `disabled` required) | `"viewer"` |
| `disabled` | boolean | Conditional | `true` disables user and revokes sessions | `true` |
| `tenantId` | string | No | Target tenant ID | `"default"` |

**Example Request:**
```bash
curl -X PATCH "https://scanner.example.com/api/auth/users/usr_91f4c2a1b0e8" \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{"disabled": true}'
```

#### Responses

**`200 OK`**
```json
{
  "user": {
    "userId": "usr_91f4c2a1b0e8",
    "tenantId": "default",
    "email": "analyst@example.com",
    "role": "analyst",
    "disabled": true,
    "createdAt": "2026-12-03T12:05:00.000Z"
  }
}
```

---

### `GET` `/api/auth/api-keys`

Lists API key metadata (`keyId`, `prefix`, `role`, `expiresAt`, `revokedAt`). Non-admins only see keys belonging to their own `userId`.

- **Authentication**: Bearer Token or Session Cookie
- **Required Scope**: `scans:write` (`admin` or `analyst`)
- **Rate Limit**: `api` preset (`120 req/min`)

**Example Request:**
```bash
curl -fsS -H "Authorization: Bearer <jwt>" \
  "https://scanner.example.com/api/auth/api-keys"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "apiKeys": [
    {
      "keyId": "key_4a7d1e9f2c0b",
      "tenantId": "default",
      "userId": "usr_91f4c2a1b0e8",
      "role": "analyst",
      "name": "ci-pipeline",
      "prefix": "secscan_9f1a2b3c",
      "createdAt": "2026-12-03T12:10:00.000Z",
      "expiresAt": null,
      "revokedAt": null
    }
  ]
}
```

---

### `POST` `/api/auth/api-keys`

Mints a SHA-256 hashed API key (`secscan_<hex>`). The raw `apiKey` value is returned **once** on creation. Callers cannot delegate a role higher than their own (`ALLOWED_DELEGATED_ROLES`), and only `admin` may create keys for another `userId`.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `scans:write`
- **Rate Limit**: `api` preset (`120 req/min`)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `name` | string | No | Display label (default: `"api-key"`, max 128 chars) | `"ci-pipeline"` |
| `role` | enum | No | Must not exceed caller role (defaults to caller's role) | `"analyst"` |
| `userId` | string | No | Target user ID (`admin` only for other users) | `"usr_91f4c2a1b0e8"` |
| `expiresAt` | string\|number | No | ISO-8601 timestamp or epoch ms | `"2027-01-01T00:00:00Z"` |
| `expiresInMs` | integer | No | Relative expiry duration in ms | `2592000000` |
| `tenantId` | string | No | Target tenant ID | `"default"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/auth/api-keys" \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "github-actions-ci",
    "role": "analyst",
    "expiresInMs": 2592000000
  }'
```

#### Responses

**`201 Created`**
```json
{
  "apiKey": {
    "keyId": "key_4a7d1e9f2c0b",
    "tenantId": "default",
    "userId": "usr_91f4c2a1b0e8",
    "role": "analyst",
    "name": "github-actions-ci",
    "prefix": "secscan_9f1a2b3c",
    "apiKey": "secscan_<48-hex-chars>",
    "createdAt": "2026-12-03T12:10:00.000Z",
    "expiresAt": "2027-01-02T12:10:00.000Z"
  }
}
```

---

### `DELETE` `/api/auth/api-keys/:keyId`

Revokes an API key. Non-admins may only revoke their own keys.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `scans:write`
- **Rate Limit**: `api` preset (`120 req/min`)

**Example Request:**
```bash
curl -X DELETE "https://scanner.example.com/api/auth/api-keys/key_4a7d1e9f2c0b" \
  -H "Authorization: Bearer <jwt>"
```

#### Responses

**`200 OK`**
```json
{
  "revoked": {
    "keyId": "key_4a7d1e9f2c0b",
    "tenantId": "default",
    "revokedAt": "2026-12-03T12:15:00.000Z"
  }
}
```

**Error Status Codes (`GET|POST|DELETE /api/auth/api-keys`):**
| Status | Cause | Remediation |
| :--- | :--- | :--- |
| `400 Bad Request` | Invalid `keyId`, `expiresAt`, or `expiresInMs` | Provide valid identifier and timestamp/duration |
| `403 Forbidden` | Role escalation attempt or revoking another user's key as non-admin | Request an `admin` or lower delegated `role` |
| `404 Not Found` | `keyId` or `userId` not found | Check `GET /api/auth/api-keys` |
| `503 Service Unavailable` | Auth disabled | Enable `SECSCAN_AUTH_ENABLED=1` |

---

### `GET` `/api/auth/audit`

Returns tenant-scoped audit log entries and verifies the SHA-256 hash chain (`prevHash` -> `entryHash`).

- **Authentication**: Bearer Token or Session Cookie
- **Required Scope**: `admin:manage`
- **Rate Limit**: `api` preset (`120 req/min`)

**Query Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `tenantId` | query | string | No | Tenant ID (defaults to caller's `tenantId`) |
| `limit` | query | integer | No | `1`–`500` entries (default: `100`) |
| `offset` | query | integer | No | Pagination offset (default: `0`) |

**Example Request:**
```bash
curl -fsS -H "Authorization: Bearer <admin-jwt>" \
  "https://scanner.example.com/api/auth/audit?limit=50&offset=0"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "entries": [
    {
      "seq": 1,
      "timestamp": "2026-12-03T12:00:00.000Z",
      "tenantId": "default",
      "actorId": "usr_a1b2c3d4e5f6",
      "actorRole": "admin",
      "action": "user.login",
      "resource": "user:usr_a1b2c3d4e5f6",
      "outcome": "allowed",
      "statusCode": 200,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "entryHash": "<64-hex-sha256>"
    }
  ],
  "integrity": {
    "valid": true,
    "entriesChecked": 1
  }
}
```

---

### `GET` `/api/targets/verify`

Lists all domain ownership verification challenges and verified domains for the caller's tenant.

- **Authentication**: Bearer Token or Session Cookie (when auth enabled)
- **Required Scope**: `targets:verify` (`admin` or `analyst`)
- **Rate Limit**: `api` preset (`120 req/min`)

**Example Request:**
```bash
curl -fsS -H "Authorization: Bearer <jwt>" \
  "https://scanner.example.com/api/targets/verify"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "targets": [
    {
      "id": "vt_7c8e9a1b2d3f",
      "tenantId": "default",
      "domain": "app.example.com",
      "method": "dns_txt",
      "status": "verified",
      "verifiedAt": "2026-12-03T12:20:00.000Z",
      "expiresAt": "2027-01-02T12:20:00.000Z"
    }
  ]
}
```

---

### `POST` `/api/targets/verify/challenge`

Generates a `secscan-verify=<32-hex>` challenge token (30-day default TTL) for a public FQDN. Rejects IP literals, wildcards, `localhost`, and metadata hostnames.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `targets:verify`
- **Rate Limit**: `verifyDomain` preset (`15` requests / `10` min per tenant/IP)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `domain` | string | Yes | Public FQDN or `http(s)://` URL (no IPs, wildcards, or localhost) | `"app.example.com"` |
| `method` | enum | No | `"dns_txt"` (default) \| `"http_well_known"` | `"dns_txt"` |
| `tenantId` | string | No | Target tenant ID | `"default"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/targets/verify/challenge" \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "app.example.com",
    "method": "dns_txt"
  }'
```

#### Responses

**`201 Created`**
```json
{
  "challenge": {
    "id": "vt_7c8e9a1b2d3f",
    "tenantId": "default",
    "domain": "app.example.com",
    "method": "dns_txt",
    "challengeToken": "secscan-verify=<32-hex>",
    "token": "secscan-verify=<32-hex>",
    "status": "pending",
    "expiresAt": "2027-01-02T12:20:00.000Z",
    "dnsRecordName": "_secscan-verify.app.example.com",
    "dnsRecordType": "TXT",
    "dnsRecordValue": "secscan-verify=<32-hex>",
    "wellKnownUrl": "https://app.example.com/.well-known/secscan-verify.txt",
    "wellKnownBody": "secscan-verify=<32-hex>"
  }
}
```

---

### `POST` `/api/targets/verify/check`

Actively probes `_secscan-verify.<domain>` TXT records (`dns_txt`) or `https://<domain>/.well-known/secscan-verify.txt` (`http_well_known`, via SSRF-checked pinned-IP dialer with redirects disabled and a `16 KiB` body cap) and marks the domain verified on match. Verified apex domains also authorize subdomains for that tenant.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `targets:verify`
- **Rate Limit**: `verifyDomain` preset (`15` requests / `10` min per tenant/IP)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `domain` | string | Yes | Previously challenged FQDN | `"app.example.com"` |
| `method` | enum | No | Override challenge method (`"dns_txt"` \| `"http_well_known"`) | `"dns_txt"` |
| `tenantId` | string | No | Target tenant ID | `"default"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/targets/verify/check" \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "app.example.com",
    "method": "dns_txt"
  }'
```

#### Responses

**`200 OK`**
```json
{
  "target": {
    "id": "vt_7c8e9a1b2d3f",
    "tenantId": "default",
    "domain": "app.example.com",
    "method": "dns_txt",
    "status": "verified",
    "verifiedAt": "2026-12-03T12:22:00.000Z",
    "expiresAt": "2027-01-02T12:22:00.000Z",
    "verified": true
  },
  "verified": true
}
```

---

### `DELETE` `/api/targets/verify/:domain`

Deletes a domain verification record and invalidates cached verification state for that tenant.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `targets:verify`
- **Rate Limit**: `api` preset (`120 req/min`)

**Example Request:**
```bash
curl -X DELETE "https://scanner.example.com/api/targets/verify/app.example.com" \
  -H "Authorization: Bearer <jwt>"
```

#### Responses

**`200 OK`**
```json
{
  "deleted": true,
  "tenantId": "default",
  "domain": "app.example.com"
}
```

**Error Status Codes (`/api/targets/verify*`):**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `INVALID_DOMAIN` / `INVALID_METHOD` | IP literal, wildcard, localhost, or invalid DNS label | Provide a public FQDN and `dns_txt` or `http_well_known` |
| `400 Bad Request` | `CHALLENGE_EXPIRED` / `VERIFICATION_FAILED` / `VERIFICATION_BODY_TOO_LARGE` | Expired token, missing TXT/`.well-known` token, redirect returned, or body `> 16 KiB` | Create a new challenge, publish exact token without redirects |
| `403 Forbidden` | `SSRF_BLOCKED` | Domain resolved to private/metadata IP during `.well-known` check | Ensure domain resolves to a public non-reserved IP |
| `404 Not Found` | `CHALLENGE_NOT_FOUND` | No challenge exists for `(tenantId, domain)` | Call `POST /api/targets/verify/challenge` first |
| `429 Too Many Requests` | `RATE_LIMITED` | Exceeded `15 req / 10 min` (`verifyDomain` preset) | Wait for `Retry-After` seconds |

---

## 3. LIVE REST API Endpoints

The following four endpoints are fully implemented, RBAC-guarded, rate-limited, and wired into `core/server.js`:

---

### `POST` `/api/ai/attack-paths`

Synthesizes multi-step attack chains from scan findings or scan IDs, evaluating exploitability, impact, and prioritized defensive break-points.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `scans:read`
- **Rate Limit**: `ai` preset (`30 req/min`)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `findings` | array \| object | Conditional | Scan findings array or scan result object (required unless `scanId` is supplied) | `[{"type": "sqli", "severity": "HIGH"}]` |
| `scanId` | string | Conditional | Stored scan ID to load findings and target from history | `"scan_9f1a2b3c"` |
| `target` | string | No | Target FQDN or URL override | `"app.example.com"` |
| `stack` | string \| array | No | Technology stack hint(s) | `"node,postgres"` |
| `audience` | enum | No | Target audience persona (`"technical"` \| `"executive"` \| `"developer"`, default: `"technical"`) | `"executive"` |
| `useLlm` | boolean | No | Enable LLM enrichment via Gemini Interactions API (`true` by default when `llmPool` configured; set `false` for 100% offline deterministic rules) | `true` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/ai/attack-paths" \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "scanId": "scan_9f1a2b3c",
    "audience": "technical",
    "useLlm": true
  }'
```

#### Responses

**`200 OK`**
```json
{
  "mode": "llm-enriched",
  "audience": "technical",
  "provider": "google",
  "model": "gemini-4-argon",
  "target": "app.example.com",
  "totalFindingsAnalyzed": 5,
  "attackPaths": [
    {
      "chainId": "CHAIN-01",
      "title": "SQL Injection to RCE via File Write",
      "severity": "CRITICAL",
      "steps": ["SQLi on /search", "Database user DBA privilege", "Into outfile write web shell"],
      "likelihood": "HIGH",
      "impact": "CRITICAL"
    }
  ],
  "highestRiskChain": "CHAIN-01",
  "summary": "Critical escalation path identified from public SQLi endpoint.",
  "prioritizedBreakPoints": ["Patch parameterized query on /search"]
}
```

**Error Status Codes (`POST /api/ai/attack-paths`):**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `INVALID_AUDIENCE` / `INVALID_FINDINGS` | Invalid `audience` enum or missing `findings`/`scanId` | Supply valid `audience` and findings array or `scanId` |
| `401 Unauthorized` | `UNAUTHORIZED` | Missing or invalid bearer token / session cookie | Provide valid credentials |
| `403 Forbidden` | `FORBIDDEN` / `CROSS_TENANT_DENIED` | Lacks `scans:read` scope or attempting cross-tenant `scanId` access | Authenticate with appropriate role and tenant access |
| `423 Locked` | `SCAN_BLACKOUT` | Request blocked by active scan blackout window | Wait until blackout window closes |
| `429 Too Many Requests` | `RATE_LIMITED` | Exceeded `30 req/min` (`ai` rate limit preset) | Wait for `Retry-After` seconds |

---

### `POST` `/api/repo/audit`

Performs static analysis on a local repository directory (up to `500` files, `512 KiB` max/file, symlink-safe) for hardcoded secrets and IaC misconfigurations.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `admin:manage`
- **Rate Limit**: `api` preset (`120 req/min`)
- **Root Confinement**: In production or when `SECSCAN_AUTH_ENABLED=1`, `SECSCAN_REPO_AUDIT_ROOT` **must** be explicitly configured or the endpoint fails closed with `403` (`REPO_AUDIT_ROOT_NOT_CONFIGURED`). Even in local development mode, `repoPath` is strictly confined inside `SECSCAN_REPO_AUDIT_ROOT` (or `process.cwd()` when unset) via `fs.realpathSync` containment.

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `repoPath` | string | Yes | Relative or within-root path to repository directory (strictly confined inside `SECSCAN_REPO_AUDIT_ROOT`; `SECSCAN_REPO_AUDIT_ROOT` must be explicitly configured in auth/production mode) | `"./my-repo"` |
| `maxFiles` | integer | No | Maximum files to scan (capped at `2000`, default `500`) | `200` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/repo/audit" \
  -H "Authorization: Bearer <admin-jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "repoPath": "./services/api",
    "maxFiles": 250
  }'
```

#### Responses

**`200 OK`**
```json
{
  "repoPath": "/app/services/api",
  "filesScanned": 128,
  "truncated": false,
  "findings": [
    {
      "id": "SEC-SECRET-01",
      "severity": "HIGH",
      "category": "hardcoded-secret",
      "message": "Potential AWS Access Key ID detected",
      "file": "config.js",
      "line": 14
    }
  ],
  "summary": {
    "totalFindings": 1,
    "high": 1,
    "medium": 0,
    "low": 0
  }
}
```

**Error Status Codes (`POST /api/repo/audit`):**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `INVALID_REPO_PATH` | Missing `repoPath`, file instead of directory, or invalid options | Provide a valid directory path |
| `401 Unauthorized` | `UNAUTHORIZED` | Missing or invalid bearer token | Authenticate successfully |
| `403 Forbidden` | `FORBIDDEN` / `REPO_AUDIT_ROOT_NOT_CONFIGURED` / `REPO_AUDIT_PATH_FORBIDDEN` / `REPO_AUDIT_SYMLINK_FORBIDDEN` | Caller lacks `admin:manage` role, `SECSCAN_REPO_AUDIT_ROOT` is unset in auth/production mode, path traversal (`..`), symlink attack, or path outside configured root | Authenticate as `admin`, configure `SECSCAN_REPO_AUDIT_ROOT`, and provide a within-root directory path |
| `404 Not Found` | `ENOENT` | Repository directory does not exist | Verify path existence |
| `429 Too Many Requests` | `RATE_LIMITED` | Exceeded `120 req/min` (`api` rate limit preset) | Wait for `Retry-After` seconds |

---

### `POST` `/api/policy/validate-config`

Strictly validates `secscan.yml` configurations or Git diff route changes against security guardrails and schema constraints.

- **Authentication**: Bearer Token or Session Cookie (`+ X-CSRF-Token`)
- **Required Scope**: `scans:read`
- **Rate Limit**: `api` preset (`120 req/min`)

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `yaml` | string | Conditional | Raw YAML configuration string (required if `config` and `gitDiff` omitted) | `"version: '2.8'\napp: secscan"` |
| `config` | object | Conditional | Parsed configuration JSON object | `{"version": "2.8"}` |
| `gitDiff` | string | Conditional | Git diff text for route change extraction and policy matching | `"diff --git a/server.js b/server.js"` |

**Example Request:**
```bash
curl -X POST "https://scanner.example.com/api/policy/validate-config" \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{
    "yaml": "version: \\"2.8\\"\napp: security-scanner"
  }'
```

#### Responses

**`200 OK`**
```json
{
  "valid": true,
  "config": {
    "version": "2.8",
    "app": "security-scanner"
  }
}
```

**Error Status Codes (`POST /api/policy/validate-config`):**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `INVALID_CONFIG_SYNTAX` / `CONFIG_VALIDATION_ERROR` | Malformed YAML, prototype pollution attempt, forbidden tags (`!!`), or schema violation | Correct YAML syntax and conform to schema rules |
| `401 Unauthorized` | `UNAUTHORIZED` | Missing or invalid bearer token | Provide valid credentials |
| `403 Forbidden` | `FORBIDDEN` | Lacks `scans:read` scope | Authenticate with required scope |
| `429 Too Many Requests` | `RATE_LIMITED` | Exceeded `120 req/min` (`api` rate limit preset) | Wait for `Retry-After` seconds |

---

### `GET` `/api/policy/status`

Returns current scan policy status, including active blackout windows, domain verification requirements, deployed mode state, and concurrency/daily quotas.

- **Authentication**: Bearer Token or Session Cookie
- **Required Scope**: `scans:read`
- **Rate Limit**: `api` preset (`120 req/min`)

**Query Parameters:**
*None*

**Example Request:**
```bash
curl -fsS -H "Authorization: Bearer <jwt>" \
  "https://scanner.example.com/api/policy/status"
```

#### Responses

**`200 OK`**
```json
{
  "blackoutConfigured": false,
  "blackoutStatus": {
    "blocked": false,
    "activeWindow": null,
    "nextAllowedAt": null,
    "windows": []
  },
  "requireDomainVerification": true,
  "deployedMode": true,
  "maxConcurrentScansPerTenant": 3,
  "dailyScanQuota": 50
}
```

**Error Status Codes (`GET /api/policy/status`):**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `401 Unauthorized` | `UNAUTHORIZED` | Missing or invalid bearer token | Provide valid credentials |
| `403 Forbidden` | `FORBIDDEN` | Lacks `scans:read` scope | Authenticate with required scope |
| `429 Too Many Requests` | `RATE_LIMITED` | Exceeded `120 req/min` (`api` rate limit preset) | Wait for `Retry-After` seconds |
