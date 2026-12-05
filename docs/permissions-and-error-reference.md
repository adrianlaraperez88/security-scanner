# 🛡️ Granular Permissions & Error Reference

> Complete reference for Security Scanner's 25-permission zero-trust RBAC catalog, 3-layer permission evaluation (`tenantRolePolicy ∪ allowPermissions \ denyPermissions`), role policy & per-user override APIs, `System Doctor` troubleshooting, and HTTP `400`–`503` authentication/guardrail error remediation.

---

## 1. Quick Fix: `System Doctor error: Permission denied: admin:manage` (and `PERMISSION_DENIED`)

### Why This Happened Historically

In earlier builds, `GET /api/system/doctor` and `POST /api/system/doctor` were gated behind the coarse `admin:manage` permission. Whenever an `analyst` or `viewer` operator clicked **`🩺 System Doctor`** in the Web UI or called `/api/system/doctor`, the server rejected the request with:

```json
{
  "error": "Permission denied: admin:manage",
  "code": "PERMISSION_DENIED",
  "requiredPermission": "admin:manage",
  "role": "analyst"
}
```

### How Granular RBAC Resolves It

`/api/system/doctor` is now split into two least-privilege permissions (`core/server.js`):

| Operation | Required Permission | Default Roles |
| :--- | :--- | :--- |
| `GET /api/system/doctor` (read-only preflight checks) | `system:doctor` | `admin`, `analyst` |
| `POST /api/system/doctor` with `{"probeWrites": false}` | `system:doctor` | `admin`, `analyst` |
| `POST /api/system/doctor` with `{"probeWrites": true}` (or omitted) | `system:doctor:probe` | `admin` only |

Every `403 PERMISSION_DENIED` response now includes structured remediation metadata (`requiredPermission`, `role`, and `hint`):

```json
{
  "error": "Permission denied: system:doctor",
  "code": "PERMISSION_DENIED",
  "requiredPermission": "system:doctor",
  "role": "viewer",
  "hint": "Ask a tenant administrator to grant 'system:doctor' to your role or user account."
}
```

### Step-by-Step Resolution by Principal Type

#### 1. `analyst` Users
- **Read-only diagnostics (`GET /api/system/doctor` / `🩺 System Doctor` modal):** `analyst` now holds `system:doctor` by default—no action required.
- **Active disk write probes (`POST /api/system/doctor` with `probeWrites: true`):** Still requires `system:doctor:probe`. Either:
  - Pass `{"probeWrites": false}` for non-mutating diagnostics, or
  - Have a tenant `admin` grant `system:doctor:probe` to the specific analyst via **Per-User Overrides** (`PATCH /api/auth/users/:userId`) or globally via **Role Policies** (`PUT /api/auth/roles/analyst`).

#### 2. `viewer` Users
`viewer` does not include `system:doctor` by default. Enable it either globally for all `viewer` users in the tenant or for a single user:

- **Option A — Global `viewer` Role Policy (Web UI or API):**
  - **Web UI:** Open **`🛡️ Access & Domains` → Role Policies**, select `viewer`, enable `system:doctor`, and save.
  - **REST API:**
    ```bash
    curl -sS -X PUT "http://127.0.0.1:4321/api/auth/roles/viewer" \
      -H "Authorization: Bearer <adminToken>" \
      -H "Content-Type: application/json" \
      -d '{
        "tenantId": "default",
        "permissions": ["scans:read", "reports:read", "easm:read", "system:doctor"]
      }'
    ```
- **Option B — Single User Override (Web UI or API):**
  - **Web UI:** Open **`🛡️ Access & Domains` → Users & Audit Log → Per-User Overrides**, add `system:doctor` to **Allow Permissions** for that user, and save.
  - **REST API:**
    ```bash
    curl -sS -X PATCH "http://127.0.0.1:4321/api/auth/users/<userId>" \
      -H "Authorization: Bearer <adminToken>" \
      -H "Content-Type: application/json" \
      -d '{
        "tenantId": "default",
        "allowPermissions": ["system:doctor"]
      }'
    ```

#### 3. Scoped API Keys
Mint a least-privilege API key scoped strictly to `system:doctor` (requires the issuing user and target role to already hold `system:doctor`):

```bash
curl -sS -X POST "http://127.0.0.1:4321/api/auth/api-keys" \
  -H "Authorization: Bearer <adminOrAnalystToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "default",
    "name": "health-doctor-readonly",
    "role": "analyst",
    "permissions": ["system:doctor"],
    "expiresInMs": 2592000000
  }'
```

---

## 2. Permission Evaluation Model (3-Layer Zero-Trust RBAC)

Effective permissions are computed dynamically on every request by `resolveEffectivePermissions()` in `core/auth-rbac.js`:

```text
effectivePermissions =
  ((tenantRolePolicy[role] ?? ROLE_PERMISSIONS[role]) ∪ user.allowPermissions)
  \ user.denyPermissions
  [∩ apiKey.permissions  (when authenticating via a scoped API key)]
```

```mermaid
flowchart LR
    R["Layer 1: Base Role Policy<br/>admin: all 25 (*)<br/>analyst/viewer/runner: tenantRolePolicy[role] or ROLE_PERMISSIONS[role]"] --> U["Layer 2: Per-User Allow<br/>∪ user.allowPermissions<br/>(wildcard '*' rejected)"]
    U --> D["Layer 3: Per-User Deny<br/>\\ user.denyPermissions<br/>(Deny-Overrides-Allow)"]
    D --> K{"Scoped API Key?"}
    K -->|No| E["Effective Permissions Set"]
    K -->|Yes| I["∩ apiKey.permissions<br/>(Least-privilege intersection)"]
    I --> E
```

### Core Security Invariants

1. **Deny-Overrides-Allow:** `denyPermissions` is always applied *after* `allowPermissions`. If a permission appears in both `allowPermissions` and `denyPermissions`, **deny wins**.
2. **`admin` Role Lock (`*` / `ADMIN_ROLE_LOCKED`):** The `admin` role always resolves to all 25 catalog permissions (`['*']` in `ROLE_PERMISSIONS.admin`) and is absent from `EDITABLE_ROLES` (`['analyst', 'viewer', 'runner']`). Calling `PUT /api/auth/roles/admin` or `DELETE /api/auth/roles/admin` fails with `400 ADMIN_ROLE_LOCKED`.
3. **Last-Admin Lockout Protection (`CANNOT_LOCK_OUT_LAST_ADMIN`):** `updateUserPersisted()` refuses to disable, demote (`role !== 'admin'`), or deny `users:manage` / `admin:manage` on the **last active `admin`** in a tenant, returning `400 CANNOT_LOCK_OUT_LAST_ADMIN`.
4. **No Wildcard or Unknown Permissions (`INVALID_PERMISSION`):** `validatePermissionList()` rejects non-arrays, arrays exceeding 200 items, control characters, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), unknown permission IDs, and `'*'` in role policies, user overrides, and API key scopes.
5. **No API Key Escalation (`PERMISSION_ESCALATION_DENIED`):** An API key can never include a permission not held by both the caller and the resolved target user/role. Furthermore, for API keys whose delegated `role` differs from the owning user's live `role`, the user's `allowPermissions` are not inherited—while `user.denyPermissions` **still applies**.
6. **Live Cross-Replica PostgreSQL Enforcement:** In multi-replica deployments, `createAuthMiddleware()` calls `resolveLiveUserAsync()` and `resolveLiveRolePolicyAsync()` on **every** authenticated request. Disabling a user, changing their role, updating `allowPermissions`/`denyPermissions`, or editing a tenant Role Policy takes effect immediately across all replicas without waiting for access token expiration.

> [!IMPORTANT]
> **UX Hiding (`data-require-perm`) Is Not a Security Boundary:** Hiding or disabling tabs and buttons in the Web UI (`data-require-perm`) only improves operator ergonomics by removing unreachable controls. All security enforcement happens server-side in `createAuthMiddleware()`, `resolveApiRbacPolicy()`, and `requirePrincipalAuthz()` in `core/server.js` and `core/auth-rbac.js`.

---

## 3. Complete Granular Permission Catalog

All **25** permissions defined in `PERMISSION_CATALOG` (`core/auth-rbac.js`):

| Category | Permission ID | Dangerous | Default Roles | Backend Endpoints (`core/server.js`) | Web UI Visibility / Controls (`data-require-perm`) |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Diagnostics** | `system:doctor` | No | `admin`, `analyst` | `GET /api/system/doctor`, `POST /api/system/doctor` (`probeWrites: false`) | Header **`🩺 System Doctor`** (`#btn-open-system-doctor`) & modal preflight |
| **Diagnostics** | `system:doctor:probe` | Yes | `admin` | `POST /api/system/doctor` (`probeWrites: true` or omitted) | System Doctor active filesystem write/unlink probe |
| **Diagnostics** | `system:pc-audit` | Yes | `admin` | `GET /api/system/pc-audit` | Local host PC OS & listening-port audit action |
| **Scanning & Targets** | `scans:read` | No | `admin`, `analyst`, `viewer` | `GET /api/history`, `GET /api/scan/:id`, `GET /api/scan/:id/stream`, `GET /api/target-systems`, `GET /api/findings/triage`, `GET /api/oast/workbench/*`, `GET /api/runners`, `GET /api/runners/jobs*`, `POST /api/sbom/correlate`, `POST /api/ci/diff`, `POST /api/ai/attack-paths`, `POST /api/policy/validate-config`, `GET /api/policy/status`, `POST /api/diff`, `POST /api/tools/decode`, `POST /api/tools/compare`, `GET /api/traffic/*` | Read-only scan tabs: **Scan Results & Evidence**, **Saved Scans**, **Tasks & Sessions**, **Dual-Graph Explorer**, **Traffic & Replay**, **Past Scans & Compare**, **Checks & System Guardrails** |
| **Scanning & Targets** | `scans:write` | No | `admin`, `analyst` | `POST /api/scan`, `POST /api/tasks`, `POST /api/tasks/:id/intents/:nodeId/cancel`, `POST /api/real-ip`, `POST /api/system/diagnose-target`, `POST\|PUT\|DELETE /api/target-systems*`, `POST\|DELETE /api/findings/triage`, `POST /api/oast/workbench/*`, `POST /api/runners/jobs`, `POST /api/templates/run`, `POST /api/intruder/run`, `POST /api/autorize/run`, `POST /api/asm/rbac-audit` | **New Scan** launch, **Diagnose Target**, **Saved Scans** create/clone/run/delete, **Triage**, **Intruder/Autorize/OAST Workbench** mutating actions |
| **Scanning & Targets** | `targets:verify` | No | `admin`, `analyst` | `GET /api/targets/verify`, `POST /api/targets/verify/challenge`, `POST /api/targets/verify/check`, `DELETE /api/targets/verify/:domain` | **`🛡️ Access & Domains` → Domain Verification** tab |
| **Scanning & Targets** | `reports:read` | No | `admin`, `analyst`, `viewer` | `GET\|POST /api/reports/executive`, `POST /api/report/html`, `POST /api/reports/review`, `GET\|POST /api/compliance/summary`, `GET /api/scan/:id/export` | HTML/SARIF/Executive report exports, VDP Review, & Compliance Summary controls |
| **Scanning & Targets** | `issues:sync` | No | `admin`, `analyst` | `POST /api/issues/sync` | Tab 10 **DevSecOps & Enterprise → Issue Tracker Sync** (`Jira` / `Linear` / `GitHub`) |
| **Scanning & Targets** | `easm:read` | No | `admin`, `analyst`, `viewer` | `POST /api/easm/diff` | Tab 10 **DevSecOps & Enterprise → EASM Surface Drift Monitor** |
| **Scanning & Targets** | `easm:write` | No | `admin`, `analyst` | Reserved policy gate for mutating EASM asset-scan workflows | Tab 10 EASM mutating asset actions |
| **Scanning & Targets** | `repo:audit` | Yes | `admin` | `POST /api/repo/audit` (also requires `SECSCAN_REPO_AUDIT_ROOT` in auth/deployed mode) | Local repository IaC & secrets audit controls |
| **Secrets & LSR** | `vault:read` | No | `admin`, `analyst` | `GET /api/vault/secrets`, `GET /api/vault/status`, `GET /api/auth/variables`, `GET /api/auth/sequences`, `GET /api/auth/sessions`, `POST /api/auth/otp-preview` | Tab 4 **`🔐 Login & LSR Studio`** & Tab 10 Vault rotation status (read-only metadata) |
| **Secrets & LSR** | `vault:write` | Yes | `admin` | `POST\|DELETE /api/vault/secrets`, `POST /api/vault/reencrypt`, `POST\|PUT\|DELETE /api/auth/variables*`, `POST\|DELETE /api/auth/sequences*`, `DELETE /api/auth/sessions/:id`, `POST /api/auth/record-session`, `POST /api/auth/macro-test` | Creating/updating/deleting Vault secrets, System Variables, `.lsr` sequences, & Vault key rotation |
| **Enterprise & Admin** | `users:manage` | Yes | `admin` | `GET /api/auth/roles`, `PUT\|DELETE /api/auth/roles/:role`, `GET\|POST /api/auth/users`, `PATCH /api/auth/users/:userId` | **`🛡️ Access & Domains` → Users & Audit Log / Role Policies / Per-User Overrides** |
| **Enterprise & Admin** | `audit:read` | No | `admin` | `GET /api/auth/audit` | **`🛡️ Access & Domains` → Tamper-Evident SHA-256 Audit Log** |
| **Enterprise & Admin** | `apikeys:manage` | No | `admin`, `analyst` | `GET\|POST /api/auth/api-keys`, `DELETE /api/auth/api-keys/:keyId` (non-admins see/manage only their own keys) | **`🛡️ Access & Domains` → API Keys** |
| **Enterprise & Admin** | `guard:manage` | Yes | `admin` | `GET\|PUT /api/guard/settings` | Tab 9 **`🛡️ System Guardrails & Multi-LLM Pool`** (scope, intercept, noise governor) |
| **Enterprise & Admin** | `llm:manage` | Yes | `admin` | `GET /api/llm/pool`, `POST /api/llm/profiles`, `POST /api/llm/profiles/:id/reset`, `DELETE /api/llm/profiles/:id`, `POST /api/llm/posture-check` | Tab 9 **`🛡️ System Guardrails & Multi-LLM Pool`** (LLM profiles & 9-probe posture check) |
| **Enterprise & Admin** | `cves:sync` | No | `admin` | `PUT\|POST /api/cves/db-sync/schedule`, `POST /api/cves/db-sync/run` (plus custom feed URLs in auth/deployed mode) | Tab 9 **`🎯 CVE vs DB & Coverage Audit`** external sync controls |
| **Enterprise & Admin** | `scaffold:write` | Yes | `admin` | `POST /api/checks/scaffold`, `POST /api/cves/labs/scaffold` | Tab 9 **`✨ New Check Builder`** (`#btn-view-catalog-builder`) & CVE Lab scaffolder |
| **Enterprise & Admin** | `runners:manage` | Yes | `admin` | `POST /api/runners/register` | Tab 10 VPC Runner registration |
| **Enterprise & Admin** | `admin:manage` | Yes | `admin` | Legacy super-permission retained for backwards compatibility (`admin` holds `*`) | N/A (superseded by granular permissions) |
| **VPC Runners** | `runners:poll` | No | `admin`, `runner` | `POST /api/runners/poll` (HMAC-SHA256 runner signature auth) | None (headless `--runner-agent` CLI) |
| **VPC Runners** | `runners:heartbeat` | No | `admin`, `runner` | `POST /api/runners/heartbeat` (HMAC-SHA256 runner signature auth) | None (headless `--runner-agent` CLI) |
| **VPC Runners** | `runners:complete` | No | `admin`, `runner` | `POST /api/runners/complete` (HMAC-SHA256 runner signature auth) | None (headless `--runner-agent` CLI) |

---

## 4. Managing Permissions via Web UI & REST API

### Web UI Administration (`🛡️ Access & Domains`)

Signed-in users click **`🛡️ Access & Domains`** (`#header-admin-access-btn`) in the top header:
- **Domain Verification** (`targets:verify`): Create and verify DNS TXT / `.well-known` domain challenges.
- **API Keys** (`apikeys:manage`): Mint and revoke scoped API keys (selecting role and optional subset of `permissions[]`).
- **Role Policies** (`users:manage`): View factory defaults and toggle individual permissions per editable role (`analyst`, `viewer`, `runner`), or reset a role to defaults.
- **Users & Audit Log** (`users:manage` + `audit:read`): Create users, assign roles, edit per-user **Allow Permissions** / **Deny Permissions** overrides, enable/disable accounts, and verify the SHA-256 audit hash chain.

---

### `GET` `/api/auth/me`

Returns the active principal's authentication mode, identity, role, per-user overrides, and resolved `permissions` array.

- **Authentication**: Bearer Token (`Bearer <accessToken>` or `Bearer <apiKey>`) or `secscan_session` Cookie
- **Required Permission**: None (any authenticated principal; returns local-admin all-permissions snapshot when `SECSCAN_AUTH_ENABLED=0`)

#### Request

**Headers:**
| Header | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `Authorization` | string | Yes (unless cookie) | `Bearer <token>` |

**Example Request:**
```bash
curl -sS "http://127.0.0.1:4321/api/auth/me" \
  -H "Authorization: Bearer <accessToken>"
```

#### Responses

**`200 OK`**
```json
{
  "authenticated": true,
  "mode": "multi-tenant",
  "permissions": ["easm:read", "reports:read", "scans:read", "system:doctor"],
  "allowPermissions": ["system:doctor"],
  "denyPermissions": [],
  "userId": "usr_a1b2c3d4",
  "keyId": null,
  "tenantId": "default",
  "role": "viewer",
  "authType": "session"
}
```

---

### `GET` `/api/auth/permissions`

Returns the full 25-item `PERMISSION_CATALOG`, `ROLES`, `EDITABLE_ROLES`, `ROLE_PERMISSIONS` defaults, current tenant role policies, and the caller's resolved `permissions`.

- **Authentication**: Bearer Token or `secscan_session` Cookie
- **Required Permission**: None (any authenticated principal)

#### Request

**Query Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `tenantId` | query | string | No | Defaults to caller's `tenantId` (cross-tenant access is rejected with `403`) |

**Example Request:**
```bash
curl -sS "http://127.0.0.1:4321/api/auth/permissions?tenantId=default" \
  -H "Authorization: Bearer <accessToken>"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "catalog": [
    {
      "id": "system:doctor",
      "category": "Diagnostics",
      "label": "Read System Doctor",
      "description": "Run non-mutating system diagnostics and health checks.",
      "defaultRoles": ["admin", "analyst"]
    }
  ],
  "roles": ["admin", "analyst", "viewer", "runner"],
  "editableRoles": ["analyst", "viewer", "runner"],
  "defaultRolePermissions": {
    "admin": ["*"],
    "analyst": ["apikeys:manage", "easm:read", "easm:write", "issues:sync", "reports:read", "scans:read", "scans:write", "system:doctor", "targets:verify", "vault:read"],
    "viewer": ["easm:read", "reports:read", "scans:read"],
    "runner": ["runners:complete", "runners:heartbeat", "runners:poll"]
  },
  "tenantRolePolicies": {
    "admin": ["*"],
    "analyst": ["apikeys:manage", "easm:read", "easm:write", "issues:sync", "reports:read", "scans:read", "scans:write", "system:doctor", "targets:verify", "vault:read"],
    "viewer": ["easm:read", "reports:read", "scans:read"],
    "runner": ["runners:complete", "runners:heartbeat", "runners:poll"]
  },
  "permissions": ["easm:read", "reports:read", "scans:read"]
}
```

---

### `GET` `/api/auth/roles`

Lists all tenant role policies (both customized and default) for a tenant.

- **Authentication**: Bearer Token or `secscan_session` Cookie
- **Required Permission**: `users:manage`

#### Request

**Query Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `tenantId` | query | string | No | Target tenant identifier (defaults to caller's `tenantId`) |

**Example Request:**
```bash
curl -sS "http://127.0.0.1:4321/api/auth/roles?tenantId=default" \
  -H "Authorization: Bearer <adminToken>"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "editableRoles": ["analyst", "viewer", "runner"],
  "roles": [
    {
      "tenantId": "default",
      "role": "viewer",
      "editable": true,
      "customized": true,
      "permissions": ["easm:read", "reports:read", "scans:read", "system:doctor"],
      "defaultPermissions": ["easm:read", "reports:read", "scans:read"]
    }
  ],
  "policies": {
    "admin": ["*"],
    "analyst": ["apikeys:manage", "easm:read", "easm:write", "issues:sync", "reports:read", "scans:read", "scans:write", "system:doctor", "targets:verify", "vault:read"],
    "viewer": ["easm:read", "reports:read", "scans:read", "system:doctor"],
    "runner": ["runners:complete", "runners:heartbeat", "runners:poll"]
  }
}
```

---

### `PUT` `/api/auth/roles/:role`

Replaces a tenant's customizable role policy (`analyst`, `viewer`, or `runner`) and persists it to PostgreSQL. `admin` is locked and cannot be edited.

- **Authentication**: Bearer Token or `secscan_session` Cookie + `X-CSRF-Token`
- **Required Permission**: `users:manage`

#### Request

**Path Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `role` | path | enum | Yes | Editable role: `analyst` \| `viewer` \| `runner` |

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `permissions` | string[] | Yes | Non-wildcard permission IDs from `PERMISSION_CATALOG` (max 200) | `["scans:read", "reports:read", "system:doctor"]` |
| `tenantId` | string | No | Target tenant ID (defaults to caller's `tenantId`) | `"default"` |

**Example Request:**
```bash
curl -sS -X PUT "http://127.0.0.1:4321/api/auth/roles/viewer" \
  -H "Authorization: Bearer <adminToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "default",
    "permissions": ["scans:read", "reports:read", "easm:read", "system:doctor"]
  }'
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "rolePolicy": {
    "tenantId": "default",
    "role": "viewer",
    "editable": true,
    "customized": true,
    "permissions": ["easm:read", "reports:read", "scans:read", "system:doctor"],
    "defaultPermissions": ["easm:read", "reports:read", "scans:read"],
    "updatedBy": "usr_admin",
    "updatedAt": "2026-12-04T23:00:00.000Z"
  }
}
```

**Error Status Codes:**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `ADMIN_ROLE_LOCKED` | Attempted to modify `admin` role | Only `analyst`, `viewer`, and `runner` are editable |
| `400 Bad Request` | `INVALID_PERMISSION` | Missing `permissions`, unknown ID, or `'*'` wildcard | Pass valid permission IDs from `GET /api/auth/permissions` |
| `403 Forbidden` | `PERMISSION_DENIED` | Caller lacks `users:manage` | Authenticate as an active tenant `admin` |

---

### `DELETE` `/api/auth/roles/:role`

Resets a customized tenant role policy (`analyst`, `viewer`, or `runner`) back to factory defaults (`ROLE_PERMISSIONS[role]`).

- **Authentication**: Bearer Token or `secscan_session` Cookie + `X-CSRF-Token`
- **Required Permission**: `users:manage`

#### Request

**Path & Query Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `role` | path | enum | Yes | Editable role: `analyst` \| `viewer` \| `runner` |
| `tenantId` | query | string | No | Target tenant identifier (defaults to caller's `tenantId`) |

**Example Request:**
```bash
curl -sS -X DELETE "http://127.0.0.1:4321/api/auth/roles/viewer?tenantId=default" \
  -H "Authorization: Bearer <adminToken>"
```

#### Responses

**`200 OK`**
```json
{
  "tenantId": "default",
  "rolePolicy": {
    "tenantId": "default",
    "role": "viewer",
    "editable": true,
    "customized": false,
    "permissions": ["easm:read", "reports:read", "scans:read"],
    "defaultPermissions": ["easm:read", "reports:read", "scans:read"],
    "updatedBy": "usr_admin",
    "updatedAt": "2026-12-04T23:05:00.000Z"
  }
}
```

---

### `POST` `/api/auth/users`

Creates a tenant user with an optional `allowPermissions` / `denyPermissions` override pair.

- **Authentication**: Bearer Token or `secscan_session` Cookie + `X-CSRF-Token`
- **Required Permission**: `users:manage`

#### Request

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `email` | string | Yes (or `userId`) | User email address | `"qa-viewer@example.com"` |
| `password` | string | Yes | 8–1024 characters (`scrypt` hashed) | `"<strong-user-password>"` |
| `role` | enum | No | `admin` \| `analyst` \| `viewer` \| `runner` (Default: `viewer`) | `"viewer"` |
| `allowPermissions` | string[] | No | Extra permissions unioned onto role policy | `["system:doctor"]` |
| `denyPermissions` | string[] | No | Permissions subtracted after union (overrides allow) | `["easm:read"]` |
| `tenantId` | string | No | Target tenant ID (defaults to caller's `tenantId`) | `"default"` |

**Example Request:**
```bash
curl -sS -X POST "http://127.0.0.1:4321/api/auth/users" \
  -H "Authorization: Bearer <adminToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "default",
    "email": "qa-viewer@example.com",
    "password": "<strong-user-password>",
    "role": "viewer",
    "allowPermissions": ["system:doctor"],
    "denyPermissions": []
  }'
```

#### Responses

**`201 Created`**
```json
{
  "user": {
    "userId": "usr_7f8e9d10",
    "tenantId": "default",
    "email": "qa-viewer@example.com",
    "role": "viewer",
    "disabled": false,
    "allowPermissions": ["system:doctor"],
    "denyPermissions": [],
    "effectivePermissions": ["easm:read", "reports:read", "scans:read", "system:doctor"],
    "createdAt": "2026-12-04T23:10:00.000Z"
  }
}
```

---

### `PATCH` `/api/auth/users/:userId`

Updates a user's `role`, `disabled` status, `allowPermissions`, or `denyPermissions`. Enforces Last-Admin Lockout Protection and persists immediately across all PostgreSQL replicas.

- **Authentication**: Bearer Token or `secscan_session` Cookie + `X-CSRF-Token`
- **Required Permission**: `users:manage`

#### Request

**Path Parameters:**
| Parameter | In | Type | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `userId` | path | string | Yes | Target user identifier |

**Body Schema (at least one updatable field required):**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `role` | enum | No | `admin` \| `analyst` \| `viewer` \| `runner` | `"analyst"` |
| `disabled` | boolean | No | Immediately revokes active sessions when `true` | `false` |
| `allowPermissions` | string[] | No | Replaces the user's allow override list | `["system:doctor", "targets:verify"]` |
| `denyPermissions` | string[] | No | Replaces the user's deny override list (overrides allow) | `["scans:write"]` |
| `tenantId` | string | No | Target tenant ID (defaults to caller's `tenantId`) | `"default"` |

**Example Request:**
```bash
curl -sS -X PATCH "http://127.0.0.1:4321/api/auth/users/<userId>" \
  -H "Authorization: Bearer <adminToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "default",
    "allowPermissions": ["system:doctor"],
    "denyPermissions": ["easm:read"]
  }'
```

#### Responses

**`200 OK`**
```json
{
  "user": {
    "userId": "usr_7f8e9d10",
    "tenantId": "default",
    "email": "qa-viewer@example.com",
    "role": "viewer",
    "disabled": false,
    "allowPermissions": ["system:doctor"],
    "denyPermissions": ["easm:read"],
    "effectivePermissions": ["reports:read", "scans:read", "system:doctor"]
  }
}
```

**Error Status Codes:**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `CANNOT_LOCK_OUT_LAST_ADMIN` | Patch disables/demotes or denies `users:manage`/`admin:manage` on the sole active `admin` | Create or promote a second active `admin` first |
| `400 Bad Request` | `INVALID_PERMISSION` | Invalid permission string or `'*'` in `allowPermissions`/`denyPermissions` | Supply valid IDs from `PERMISSION_CATALOG` |
| `400 Bad Request` | `INVALID_DISABLED_FLAG` | Non-boolean `disabled` value (e.g. `"false"` or `1`) | Pass an explicit JSON boolean (`true` or `false`) |
| `403 Forbidden` | `PERMISSION_ESCALATION_DENIED` | Attempted self-elevation, modifying `admin` without super-admin rights, or granting permissions caller lacks | Operate within caller's own granted permissions or authenticate as a full `admin` |

---

### `POST` `/api/auth/api-keys`

Mints a SHA-256-hashed API key optionally restricted to a least-privilege `permissions[]` subset. The raw `secscan_...` secret is returned **once** on creation.

- **Authentication**: Bearer Token or `secscan_session` Cookie + `X-CSRF-Token`
- **Required Permission**: `apikeys:manage`

#### Request

**Body Schema:**
| Field | Type | Required | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `name` | string | No | Human-readable label (Default: `"api-key"`) | `"ci-sarif-reader"` |
| `role` | enum | No | Cannot exceed caller's role (`ALLOWED_DELEGATED_ROLES`) | `"viewer"` |
| `permissions` | string[] | No | Optional least-privilege subset; intersected with role/user permissions | `["scans:read", "reports:read"]` |
| `userId` | string | No | Target user (`admin` only; non-admins mint for themselves) | `"usr_7f8e9d10"` |
| `expiresInMs` | number | No | Relative TTL in milliseconds | `2592000000` |
| `expiresAt` | string \| number | No | ISO-8601 timestamp or epoch ms | `"2027-01-01T00:00:00Z"` |
| `tenantId` | string | No | Target tenant ID | `"default"` |

**Example Request:**
```bash
curl -sS -X POST "http://127.0.0.1:4321/api/auth/api-keys" \
  -H "Authorization: Bearer <adminOrAnalystToken>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "default",
    "name": "ci-sarif-reader",
    "role": "viewer",
    "permissions": ["scans:read", "reports:read"],
    "expiresInMs": 2592000000
  }'
```

#### Responses

**`201 Created`**
```json
{
  "apiKey": {
    "keyId": "key_12ab34cd56ef",
    "tenantId": "default",
    "userId": "usr_7f8e9d10",
    "role": "viewer",
    "name": "ci-sarif-reader",
    "prefix": "secscan_a1b2c3d4",
    "permissions": ["reports:read", "scans:read"],
    "expiresAt": "2027-01-03T23:15:00.000Z",
    "apiKey": "secscan_<generated-secret-shown-once>"
  }
}
```

**Error Status Codes:**
| Status | Error Code | Cause | Remediation |
| :--- | :--- | :--- | :--- |
| `403 Forbidden` | `PERMISSION_ESCALATION_DENIED` | Requested `permissions[]` includes a permission not held by caller or target user/role | Remove the escalated permission or have an authorized admin grant it first |
| `400 Bad Request` | `INVALID_PERMISSION` | Unknown permission ID or `'*'` in `permissions[]` | Use valid IDs from `GET /api/auth/permissions` |

---

## 5. Complete Authentication, Permission & Guardrail Error Reference

| HTTP Status | `code` | `error` Message Pattern | Root Cause | Concrete Remediation |
| :--- | :--- | :--- | :--- | :--- |
| Process exit (`500`) | `PRODUCTION_STARTUP_BLOCKED` | `Production/network startup blocked by security policy: ...` | Started with `NODE_ENV=production` or non-loopback `HOST` without `SECSCAN_AUTH_ENABLED=1`, `>= 32`-char `SECSCAN_TOKEN_SECRET`, `>= 32`-char `SECSCAN_VAULT_KEY`, or PostgreSQL (`DATABASE_URL` / `PGHOST`+`PGDATABASE`). | Configure all required environment variables in `.env` / secret manager (or bind `HOST=127.0.0.1` in non-production) and restart. |
| `400 Bad Request` | `INVALID_PERMISSION` | `Unknown permission "..."` / `Wildcard permission "*" is not allowed` / `permissions array is required` | Caller sent an unknown permission ID, `'*'`, non-array, >200 items, or control characters to `/api/auth/roles/:role`, `/api/auth/users`, or `/api/auth/api-keys`. | Fetch valid IDs from `GET /api/auth/permissions` and retry with exact permission strings. |
| `400 Bad Request` | `INVALID_DISABLED_FLAG` | `disabled must be a boolean` | `PATCH /api/auth/users/:userId` received a non-boolean `disabled` field (such as `"false"`). | Pass a JSON boolean (`true` or `false`). |
| `400 Bad Request` | `ADMIN_ROLE_LOCKED` | `Role "admin" cannot be modified; editable roles: analyst, viewer, runner` | Called `PUT /api/auth/roles/admin` or `DELETE /api/auth/roles/admin`. | `admin` is locked to `*`. Edit `analyst`, `viewer`, or `runner` instead. |
| `400 Bad Request` | `CANNOT_LOCK_OUT_LAST_ADMIN` | `Cannot remove users:manage or disable the last active admin in this tenant` | `PATCH /api/auth/users/:userId` attempted to disable, demote, or deny `users:manage`/`admin:manage` on the only active `admin`. | Create or promote another active `admin` user in the tenant before modifying the original admin. |
| `401 Unauthorized` | — | `Missing or invalid Authorization Bearer token` | Request lacked `Authorization: Bearer <token>` and `secscan_session` cookie. | Sign in via `POST /api/auth/login` or pass a valid `Bearer <accessToken>` / `Bearer secscan_<apiKey>`. |
| `401 Unauthorized` | — | `Session token expired` / `Session token revoked` / `API key revoked` / `API key expired` | Access token TTL elapsed, `jti` was revoked on logout, or API key expired/was revoked. | Rotate via `POST /api/auth/refresh`, re-authenticate at `POST /api/auth/login`, or mint a new API key. |
| `401 Unauthorized` | — | `Refresh token reuse detected; session family revoked` | A single-use refresh token was replayed after already being rotated. | Potential token theft or concurrent uncoordinated refresh; re-authenticate with `POST /api/auth/login`. |
| `401 Unauthorized` | — | `User account disabled` | The user account was disabled in PostgreSQL (`disabled: true`); enforced live across all replicas. | Re-enable the user via `PATCH /api/auth/users/:userId` (`{"disabled": false}`) if authorized. |
| `403 Forbidden` | `PERMISSION_DENIED` | `Permission denied: <perm>` | Principal's resolved permissions lack `requiredPermission` for the route or operation (`POST /api/system/doctor` with `probeWrites: true`, etc.). | Check `requiredPermission` and `hint` in the JSON body; grant the permission via **Role Policies**, **Per-User Overrides**, or mint an API key with the required scope. |
| `403 Forbidden` | `PERMISSION_ESCALATION_DENIED` | `API key cannot include permission "<perm>" not held by caller or target role` | `POST /api/auth/api-keys` requested a `permissions[]` entry that the caller or target user/role does not hold. | Limit `permissions[]` to permissions held by both caller and target role/user, or have an `admin` grant the permission first. |
| `403 Forbidden` | — | `Invalid or missing CSRF token` | Cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` lacked `X-CSRF-Token` matching the `secscan_csrf` cookie. | Read `secscan_csrf` and send it in the `X-CSRF-Token` header, or authenticate with `Authorization: Bearer`. |
| `403 Forbidden` | — | `Forbidden: Invalid Origin or Host header` | Request `Host` or `Origin` header is not in `SECSCAN_ALLOWED_HOSTS` / `SECSCAN_ALLOWED_ORIGINS`. | Add the exact hostname and HTTPS origin (no wildcards) to `SECSCAN_ALLOWED_HOSTS` and `SECSCAN_ALLOWED_ORIGINS` and restart. |
| `403 Forbidden` | — | `Cross-tenant access denied` | `tenantId` in query, `X-Tenant-Id` header, body, or resource ownership does not match the authenticated principal's tenant. | Target only resources belonging to your authenticated `tenantId`. |
| `403 Forbidden` | `DOMAIN_NOT_VERIFIED` | `Target domain "<host>" is not verified for tenant "<tenant>". Complete DNS TXT or /.well-known/secscan-verify.txt verification first.` | `SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1` is active and the target domain (or its apex domain) has not been verified. | Complete verification via **`🛡️ Access & Domains` → Domain Verification** (`POST /api/targets/verify/challenge` + `/check`). |
| `403 Forbidden` | `PRIVATE_TARGET_FORBIDDEN` | `Scanning private/internal targets (allowPrivate) is restricted to admins or tenant allowedCidrs in deployed mode` | Non-admin requested `allowPrivate: true` (RFC1918/loopback) outside the tenant's configured `allowedCidrs`. | Have an `admin` run the scan, configure the authorized CIDR in the tenant's `allowedCidrs`, or use a VPC Runner Agent (`--runner-agent`). |
| `403 Forbidden` | `CLOUD_IMDS_BLOCKED` | `Cloud metadata or forbidden target "<host>" is unconditionally blocked` | Target hostname or resolved IP points to cloud instance metadata (`169.254.169.254`, `metadata.google.internal`, link-local/ULA). | Unconditionally blocked even for `admin` with `allowPrivate: true`; remove metadata/reserved targets. |
| `403 Forbidden` | `REPO_AUDIT_ROOT_NOT_CONFIGURED` | `Repository auditing is disabled unless SECSCAN_REPO_AUDIT_ROOT is explicitly configured` | Called `POST /api/repo/audit` in auth/deployed/production mode without `SECSCAN_REPO_AUDIT_ROOT` set on the server. | Set `SECSCAN_REPO_AUDIT_ROOT=/safe/repos` in the server environment (ensure `repoPath` stays inside it; `..` traversal returns `403 REPO_AUDIT_PATH_FORBIDDEN`). |
| `423 Locked` | `SCAN_BLACKOUT_WINDOW` | `Scan blocked during configured UTC blackout window` | Current UTC time falls inside `SECSCAN_SCAN_BLACKOUT_UTC`. | Wait until `nextAllowedAt` returned in the `423` payload, or have an `admin` pass `"overrideBlackout": true`. |
| `429 Too Many Requests` | `CONCURRENT_SCAN_LIMIT` | `Maximum concurrent scans reached (<N>). Please wait for an existing scan to finish.` | Active running/queued scans for the tenant reached `maxConcurrentScans` (`SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT`). | Wait for an active scan to finish (check status via `GET /api/scan/:id` or `GET /api/scan/:id/stream`), or raise the tenant's `maxConcurrentScans`. |
| `429 Too Many Requests` | `DAILY_SCAN_QUOTA_EXCEEDED` | `Daily scan quota reached (<N> scans/day for tenant "<tenant>").` | Tenant reached its UTC daily scan limit (`dailyScanQuota` / `SECSCAN_DAILY_SCAN_QUOTA`). | Wait until the next UTC day (`00:00Z`) or ask an operator to raise the tenant's `dailyScanQuota`. |
| `429 Too Many Requests` | — | `Too many failed login attempts. Account temporarily locked.` / `Rate limit exceeded` | Repeated login failures triggered exponential lockout, or API/AI endpoint rate limit exceeded. | Wait `retryAfterSec` / `Retry-After` seconds before retrying. |
| `503 Service Unavailable` | `REVOCATION_STORE_UNAVAILABLE` | `Revocation store unavailable` | PostgreSQL/authoritative revocation store is unreachable during JTI revocation check or logout revocation (fail-closed). | Restore PostgreSQL connectivity and verify `GET /healthz` returns `storage.ok: true`. |
| `503 Service Unavailable` | `QUOTA_STORE_UNAVAILABLE` | `Scan quota store unavailable` | PostgreSQL is unreachable while reserving a tenant scan slot or checking daily/concurrent scan quotas (fail-closed). | Restore PostgreSQL connectivity and verify `GET /healthz` returns `storage.ok: true`. |
| `503 Service Unavailable` | `AUTH_STORE_UNAVAILABLE` | `User store unavailable` | PostgreSQL user repository is unreachable during an authoritative user update / last-admin check (fail-closed). | Restore PostgreSQL connectivity and verify `GET /healthz` returns `storage.ok: true`. |
