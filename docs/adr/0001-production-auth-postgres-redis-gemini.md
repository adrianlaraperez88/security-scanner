# ADR-0001: Fail-Closed Production Auth, Dual-Mode PostgreSQL 17 + Redis 7 Persistence, Anti-Abuse Guardrails, and Gemini Interactions API

- **Status**: Accepted
- **Date**: 2026-12-03
- **Deciders**: Security Scanner Architecture & Platform Engineering

## Context & Problem Statement

Security Scanner originally targeted single-operator localhost execution (`127.0.0.1:4321`) backed by embedded `node:sqlite` + `FTS5` and flat JSON state files under `.secscan-history/`. While this zero-infrastructure footprint remains ideal for local CLI and desktop workbench usage, containerizing and deploying the platform in shared or internet-facing environments exposed five architectural gaps:

1. **Unauthenticated Container Default & Fail-Open Risk**: Binding `HOST=0.0.0.0` in Docker with `SECSCAN_AUTH_ENABLED=0` allowed unauthenticated access to scan execution, traffic replay, and configuration endpoints if an operator forgot to enable RBAC or configure cryptographic secrets.
2. **In-Memory RBAC & Ephemeral Sessions**: Organizations, users, API keys, and JTI revocations lived primarily in process memory or local JSON, preventing horizontal scale, multi-instance token revocation, refresh-token reuse detection, and durable audit trails.
3. **Flat JSON & Single-Writer SQLite Scaling Limits**: Concurrent multi-tenant scans, triage rules, target systems, and hash-chained audit logs suffered write contention and lacked relational foreign-key isolation or connection pooling.
4. **Abuse, SSRF & DNS-Rebinding Exposure**: Exposing an active web scanner as a service without `Host`/`Origin` allowlists, domain ownership proof, tenant concurrency/daily quotas, blackout windows, or adaptive target backoff created risks of DNS rebinding, CSRF, unauthorized third-party scanning, and cloud metadata (IMDS) probing.
5. **Deprecated Gemini `:generateContent` Integration**: Legacy `gemini-2.5-flash` `:generateContent` REST calls lacked official SDK structured-output schema enforcement, model deprecation upgrades, and stateful/stateless `store: false` interaction controls.

## Decision Drivers

- **Fail-Closed Deployed Posture**: Prevent `NODE_ENV=production` or non-loopback (`HOST != 127.0.0.1/localhost/::1`) servers from booting without authentication, strong secrets (`>= 32` characters/bytes), and durable persistence.
- **Zero-Infra Local Ergonomics Preserved**: Keep `npm run ui` and CLI scans working out-of-the-box on localhost without requiring PostgreSQL or Redis.
- **Multi-Instance Consistency & Graceful Degradation**: Enforce distributed rate limiting, account lockouts, and token revocation across replicas while surviving transient Redis outages without blocking legitimate traffic or losing revocations.
- **Defense-in-Depth Against Scanner Abuse**: Verify target domain ownership before active scanning in deployed mode, strictly block Cloud IMDS (`169.254.169.254` / metadata hostnames), and bound scan rates and maintenance windows.
- **Forward-Compatible AI Synthesis**: Standardize Gemini integration on `@google/genai` Interactions API (`client.interactions.create`) with automatic deprecation upgrades and deterministic offline playbooks.

## Considered Options

1. **Option 1 — Local-Only Hardening**: Keep `node:sqlite` + JSON files, add basic HTTP Basic/Bearer checks in front of `core/server.js`, use process-local `Map` rate limits, and retain legacy Gemini REST calls.
   - *Rejected*: Cannot synchronize JTI revocations, refresh-token families, or sliding-window rate limits across multiple container replicas; lacks relational audit/quota enforcement; retains deprecated LLM endpoint patterns.
2. **Option 2 — Dual-Mode Architecture (PostgreSQL 17 + Redis 7 + Fail-Closed Auth/Guardrails + Gemini Interactions API)**: Introduce `STORAGE_BACKEND=postgres|local|auto`, a two-tier L1 LRU + L2 Redis cache/rate-limiter with Postgres fallback, fail-closed `validateProductionStartup()`, `DomainVerificationService`, `AdaptiveThrottleGuard`, and `@google/genai` Interactions API.
   - *Chosen*: Satisfies both zero-infra localhost usage and production multi-tenant deployment requirements with deterministic fallbacks.

## Decision Outcome

**Chosen Option**: **Option 2** across four integrated subsystems:

1. **Fail-Closed Production Startup & Multi-Tenant RBAC (`core/deployment-guard.js`, `core/auth-rbac.js`, `Dockerfile`)**:
   - `Dockerfile` sets `NODE_ENV=production`, `HOST=0.0.0.0`, `PORT=4321`, and `SECSCAN_AUTH_ENABLED=1` by default.
   - `validateProductionStartup()` refuses startup (`PRODUCTION_STARTUP_BLOCKED`) in `NODE_ENV=production` or on non-loopback `HOST` unless `SECSCAN_AUTH_ENABLED=1`, `SECSCAN_TOKEN_SECRET` (`>= 32` chars/bytes), `SECSCAN_VAULT_KEY` (`>= 32` chars/bytes), and PostgreSQL (`DATABASE_URL` or `PGHOST` + `PGDATABASE`, unless `SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD=1`) are configured.
   - `AuthRbacStore` issues HMAC-SHA256 access tokens, `HttpOnly; SameSite=Strict` session/refresh cookies (`secscan_session`, `secscan_refresh`) paired with double-submit `secscan_csrf` / `X-CSRF-Token`, rotating refresh tokens (`secscan_rt_*`) with family-wide revocation on reuse, SHA-256 hashed API keys (`secscan_*`), and a canonical-JSON SHA-256 hash-chained audit log (`audit_logs`).
2. **Dual-Mode PostgreSQL 17 & Redis 7 / Bounded L1 Cache (`core/db/`, `core/cache/`)**:
   - `createDatabaseLayer()` (`STORAGE_BACKEND=postgres|local|auto`) runs transactional, advisory-locked SQL migrations (`pg_advisory_lock(732189401)` in `core/db/migrations/001_initial_schema.sql`) and exposes tenant-scoped repositories for `tenants`, `users`, `sessions`, `revoked_tokens`, `api_keys`, `verified_targets`, `scans`, `target_systems`, `findings_triage`, `vault_secrets`, `audit_logs`, and `rate_limit_events`.
   - `CacheManager` pairs `BoundedLruCache` (L1) with `RedisCacheAdapter` (`ioredis`, L2, circuit breaker tripping after 3 consecutive failures for 30s cooldown) and `DistributedRateLimiter` (atomic Lua sorted-set sliding windows and exponential-backoff auth lockouts).
   - `isJtiRevoked(jti)` checks L1 -> L2 Redis -> PostgreSQL `revoked_tokens`, ensuring revocations remain enforced even during Redis outages or cold L1 restarts.
3. **Deployment & Anti-Abuse Guardrails (`core/deployment-guard.js`, `core/domain-verification.js`, `core/scan-policy.js`, `core/config-as-code.js`)**:
   - `isHostAndOriginAllowed()` rejects wildcard/malformed `Host` and `Origin` headers against `SECSCAN_ALLOWED_HOSTS` and `SECSCAN_ALLOWED_ORIGINS` (plus loopback).
   - `enforceScanDeploymentGuardrails()` enforces unconditional Cloud IMDS hard-blocks, restricts `allowPrivate` in deployed mode to `admin` or tenant `allowed_cidrs`, enforces per-tenant concurrent and daily scan quotas, and requires `DomainVerificationService` proof (`_secscan-verify.<domain>` DNS TXT or `https://<domain>/.well-known/secscan-verify.txt` via pinned-IP dialer) when `SECSCAN_REQUIRE_DOMAIN_VERIFICATION=1` (or by default in authenticated deployed mode).
   - `parseBlackoutWindows()` / `isInsideBlackoutWindow()` and `AdaptiveThrottleGuard` enforce UTC scan maintenance blackouts and per-host 429/502/503/504/p95-latency backoff.
4. **Gemini Interactions API (`core/llm-provider.js`, `core/ai-advisor.js`)**:
   - Migrated Gemini requests to `@google/genai` `client.interactions.create` with `store: false`, sanitized JSON `response_format` schemas, and models `gemini-3.8-flash` (`SECSCAN_GEMINI_MODEL`), `gemini-4-argon` (`SECSCAN_GEMINI_DEEP_MODEL`), and `gemini-3.5-flash-lite` (`SECSCAN_GEMINI_FAST_MODEL`).
   - `resolveGeminiModel()` automatically upgrades deprecated `gemini-1.0*`, `gemini-1.5*`, `gemini-2.0*`, and `gemini-2.5*` model strings to `gemini-3.8-flash` with a one-time console warning.

### Positive Consequences

- Production containers fail closed if misconfigured, preventing accidental unauthenticated exposure.
- Multi-replica deployments share rate limits, auth lockouts, verified domains, and token revocations via Redis 7 and PostgreSQL 17.
- Local single-user development (`npm run ui`, `node bin/cli.js`) remains zero-infrastructure when `NODE_ENV !== 'production'` and `HOST=127.0.0.1`.
- AI remediation and attack-path synthesis retain 100% deterministic offline playbooks when no LLM key is present.

### Negative Consequences & Mitigations

- **Increased Deployment Configuration Surface**: Production operators must provision PostgreSQL 17, optional Redis 7, and 32+ character secrets. -> *Mitigation*: Provided `.env.example`, `docker-compose.yml` healthchecked services, automated startup migrations, and [Deployment & API Auth Guide](../deployment-and-api-auth.md).
- **Per-Instance Rate-Limit Drift During Redis Outage**: When `RedisCacheAdapter` circuit breaker opens, `DistributedRateLimiter` falls back to per-process L1 sliding windows. -> *Mitigation*: Bounded L1 memory maps (`maxBuckets=10000`) prevent OOM, `revoked_tokens` still hits PostgreSQL, and automatic 30s half-open probes restore Redis L2 seamlessly.
- **Unmounted Phase 1 Library Endpoints**: `synthesizeAttackPaths`, `scanRepoIacAndSecrets`, `validateSecScanConfig`, and `scan-policy` functions exist as tested core modules but do not yet expose dedicated HTTP routes in `core/server.js`. -> *Mitigation*: Tracked explicitly as `TODO` in [Deployment & API Auth Guide](../deployment-and-api-auth.md).

## References

- [core/deployment-guard.js](../../core/deployment-guard.js)
- [core/auth-rbac.js](../../core/auth-rbac.js)
- [core/domain-verification.js](../../core/domain-verification.js)
- [core/db/migrations/001_initial_schema.sql](../../core/db/migrations/001_initial_schema.sql)
- [core/cache/index.js](../../core/cache/index.js)
- [core/cache/rate-limiter.js](../../core/cache/rate-limiter.js)
- [core/cache/redis-cache.js](../../core/cache/redis-cache.js)
- [core/llm-provider.js](../../core/llm-provider.js)
- [core/scan-policy.js](../../core/scan-policy.js)
- [core/config-as-code.js](../../core/config-as-code.js)
- [docker-compose.yml](../../docker-compose.yml)
- [Dockerfile](../../Dockerfile)
