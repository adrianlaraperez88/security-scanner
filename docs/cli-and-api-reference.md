# 🧰 CLI Flags, `.secscanrc`, REST API Reference, Agent Mode, Multi-LLM Pool & Docker

Complete command-line, configuration, REST API, AI/LLM, verification-gate, P0–P3 enterprise integration, and Docker reference for **Security Scanner v2.8**.

---

## 1. Complete CLI Flags Reference (`secscan --help`)

```
Usage: secscan <url> [options]
       secscan --cve-audit [options]
       secscan --doctor [url...] [options]
       secscan --ui [--port 4321]
       secscan --new-check <name>
       secscan --list-checks

General:
  -h, --help                Show this help message and exit
  -v, --version             Print version and exit
  --doctor                  Check runtime, storage, proxy, LLM pool, and optional target connectivity

Web Dashboard:
  --ui                      Launch interactive Web UI Dashboard
  --port <port>             Port for Web UI server          (default: 4321)

CVE Coverage Audit:
  --cve-audit               Audit built-in scanner checks against CVE advisories
  --cve-lab [all|CVE-ID,..] Run Tri-State CVE Lab Benchmark (vulnerable, patched, fp_trap) and market comparison
  --cve-lab-mode <mode>     CVE lab execution mode: emulated (default) or docker
  --cve-db <provider|url>   Confirm vs external CVE DB: osv|nvd|ghsa|cisa-kev or custom JSON URL
  --cve-packages <list>     Filter/match package@version list (e.g. laravel/framework@11.30.0,next@14.2.1)
  --cve-catalog <file>      Load custom CVE advisory catalog or NVD/OSV/GHSA/KEV JSON export file
  --cve-feed                Sync optional online advisory feed (graceful offline fallback)
  --fail-on-missing-cves    Exit 1 if any evaluated CVE advisories are missing coverage

Maintenance & Scaffolding:
  --new-check <name>        Scaffold a new check plugin and test suite
  --new-cve-lab <CVE-ID>    Scaffold a new Tri-State CVE Docker Lab under cve-labs/<CVE-ID>
  --list-checks             List all security checks with metadata

Scan Options:
  --detect, --fingerprint   Detect tech stack and profile recommendation only (no scan)
  --force-all               Run all security checks regardless of detected tech stack
  --check, --cve <id>       Run only specific check IDs or CVE IDs (comma-separated or repeatable)
  --pc-local                Run deep local host PC security audit (ports, firewall, AV/EDR, unquoted services)
  --oast                    Force local HMAC-tokenized OAST callback server (local-http) for blind SSRF/XXE verification
  --oast-mode <mode>        OAST provider mode: auto (default)|off|local-http|local-dns-http|interactsh|remote-relay
  --oast-relay <url>        Remote OAST relay URL for interactsh/remote-relay mode (auto-selects remote-relay in auto mode)
  --spa                     Run headless/fallback SPA crawler & DOM sink discovery
  --templates <path>        Run declarative YAML/JSON CVE templates from file or directory
  --json                    Save JSON report (or stdout JSON in --cve-audit / --doctor mode)
  --html                    Save HTML report (dark-mode, self-contained)
  --markdown [file]         Save Markdown report (optional output filename)
  --csv [file]              Save CSV report (optional output filename)
  --sarif [file]            Save SARIF v2.1.0 report (default: secscan-report.sarif)
  --ai-fix                  Generate AI / playbook fix solutions and audience summary
  --audience <beginner|pro> Target audience for --ai-fix guidance (default: pro)
  --output <stem>           Base name for reports            (default: report)
  --profile <name>          Scan profile (22 profiles): smart (default)|device|quick|modern|cms|api|laravel|yii|wordpress|apache|nginx|spring|full
  --device, --tv, --camera, --pc, --iot
                            Scan Smart TVs, IP Cameras/NVRs, PCs/Workstations/Servers, Routers, Printers, NAS or IoT devices
                            (sets --profile device --allow-private; --tv/--camera/--pc set category)
  --device-category <cat>   Filter device discovery/checks: all|smart_tv|ip_camera|pc_workstation (aliases: tv, camera, pc)
  --profiles                List all 22 available profiles
  --depth <n>               Crawl depth for discovery (0..5, default: 3)
  --tech <list>             Force tech tags, comma-separated (e.g. react,node,laravel)
  --concurrency <n>         Parallel targets                 (default: 5)
  --timeout <ms>            Request timeout in ms            (default: 10000)
  --auth <token>            Authorization header value
  --auth-low <token>        Secondary low-privilege Authorization header for --autorize
  --intruder <url>          Run Burp Intruder §marker§ fuzzer against target URL
  --payloads <list>         Comma-separated payload list or file for --intruder
  --attack-mode <mode>      Intruder mode: sniper|battering_ram|pitchfork|cluster_bomb
  --autorize <url>          Run Burp Autorize 3-context BOLA/IDOR differential test
  --header "Name: Value"    Custom HTTP request header (repeatable)
  --diff                    Compare with last scan and show changes
  --no-history              Do not save this scan to history
  --webhook <url>           Send results to Slack/webhook URL
  --agent                   Run AgentEngine planner-worker verification loop
  --goal <text>             Custom verification goal for --agent mode
  --noise-profile <p>       NoiseGovernor profile: off|quiet|balanced|aggressive
  --source-ip <ip|host=ip>  Connect HTTP/HTTPS directly to Source/Origin IP with Host & TLS SNI
  --get-real-ip, --real-ip  Discover website real/origin IP (DNS, CDN, SPF, MX, subdomains, headers)
  --scan-real-ip            Discover real/origin IP first and automatically pin --source-ip for the scan
  --review-report <file>    Validate report/finding file against SecScan 7-Gate VDP eligibility rules
  --posture-check [model]   Run SecScan 9-Probe Fenceline LLM refusal-posture check
  --scope <rule>            Scope allow/deny rule (repeatable or comma-separated)
  --allow-private           Allow RFC1918 & internal hosts (cloud metadata stays blocked)

Authentication & Session Recording:
  --login-url <url>         Login form or API endpoint URL (auto-detected if omitted with --username)
  --username, --user <user> Username or email for authenticated website login
  --password, --pass <pass> Password for authenticated website login
  --login-type <type>       Login submission format: auto, form, or json (default: auto)
  --save-session <file>     Record and save the authenticated session (cookies/JWT/CSRF) to a JSON file
  --load-session <file>     Load a previously recorded session JSON file for authenticated scanning
  --record-session          Test login with --username & --password, print recorded session, and exit

Code/SBOM, CI/CD Gate & Advisory Sync:
  --repo <path>             Scan local repository manifests & framework configs for dependencies/flags
  --sbom <file>             Parse CycloneDX JSON SBOM and correlate CVEs against DAST signals
  --baseline <file>         Baseline SecScan JSON report file for differential CI/CD comparison
  --fail-on-new <level>     Fail CI gate on new findings >= critical|high|medium|low|any|none
  --pr-comment [file]       Generate PR Markdown comment from baseline diff (optionally write to file)
  --sync-advisories [list]  Sync CVE advisory cache (.secscan-history/advisory-cache.json; default: osv,cisa-kev)
  --sync-issues <provider>  Reconcile findings with tracker: jira|linear|github (uses SECSCAN_TRACKER_* env)
  --dry-run                 Preview --sync-issues changes without mutating remote tickets

Enterprise EASM, Executive Reporting, Vault Rotation & VPC Runner:
  --easm <domain>           Run passive CT subdomain discovery, asset inventory & drift snapshot diff
  --executive-report [file] Generate printable /web-standards HTML executive posture & SLA report
  --runner-agent <url>      Start outbound HMAC-signed VPC runner agent polling broker URL (uses SECSCAN_RUNNER_* env)
  --once                    Run a single VPC runner poll/execute cycle and exit
  --vault-rotate            Re-encrypt persisted vault.enc.json & system-variables.json under SECSCAN_VAULT_KEY
  --history-dir <dir>       History/vault storage directory (default: .secscan-history)
```

### P0–P3 CLI Examples (Copy-Pasteable)

![CLI OAST Blind Callback Verification and Anti-Spoofing Demo](media/cli-oast-demo.gif)

> 🎥 **HD Video:** [Play `cli-oast-demo.mp4`](media/cli-oast-demo.mp4) · 📖 [OAST Blind Callback Guide](oast-blind-callbacks.md) · [All Interactive Visual Guides](interactive-visual-guides.md)

```bash
# P0: Standalone SPA route, API, GraphQL & DOM sink discovery
secscan https://app.example.com --spa --json

# P0: Full scan with SPA crawler + local DNS+HTTP OAST blind verification
secscan https://app.example.com --spa --oast-mode local-dns-http --html --json

# P0: Remote Interactsh / Relay OAST mode with optional bearer token
SECSCAN_OAST_TOKEN="your-relay-token" secscan https://app.example.com \
  --oast-mode interactsh --oast-relay https://oast.example.com

# P1: Local repo + CycloneDX SBOM reachability correlation (standalone or combined with a live scan)
secscan --repo ./my-app --sbom ./sbom.cdx.json --json
secscan https://app.example.com --repo ./my-app --sbom ./sbom.cdx.json

# P1: Differential CI/CD Baseline Gate + PR Markdown Comment
secscan https://staging.example.com \
  --baseline ./reports/main-baseline.json \
  --fail-on-new high \
  --pr-comment ./pr-comment.md

# P2: Safe Nuclei-v3 declarative YAML/JSON HTTP templates
secscan https://example.com --templates ./templates --html

# P2: Sync OSV + CISA KEV advisory cache to .secscan-history/advisory-cache.json
secscan --sync-advisories osv,cisa-kev

# P2: Reconcile findings to Jira / Linear / GitHub Issues (with --dry-run preview)
SECSCAN_TRACKER_URL="https://org.atlassian.net" \
SECSCAN_TRACKER_PROJECT="SEC" \
SECSCAN_TRACKER_EMAIL="appsec@example.com" \
SECSCAN_TRACKER_TOKEN="jira-api-token" \
secscan https://example.com --sync-issues jira --dry-run

# Sync from an existing baseline/report without running a new scan
GITHUB_OWNER="my-org" GITHUB_REPO="web-app" GITHUB_TOKEN="ghp_..." \
secscan --sync-issues github --baseline ./report.json --dry-run

# P3: Passive Certificate Transparency EASM discovery & surface drift diff
secscan --easm example.com --json

# P3: Printable /web-standards Executive Security Posture & SLA Report
secscan --executive-report ./reports/executive-board-report.html
secscan https://example.com --executive-report ./reports/executive-board-report.html

# P3: Outbound HMAC-signed VPC Runner Agent (one-shot or daemon polling loop)
SECSCAN_RUNNER_ID="vpc-runner-prod-1" SECSCAN_RUNNER_SECRET="runner-shared-secret" \
secscan --runner-agent https://secscan-broker.example.com --allow-private --once

# P3: Zero-Downtime Secret Vault & System Variables Key Rotation
SECSCAN_VAULT_KEY="new-32-byte-or-passphrase-key" \
SECSCAN_VAULT_PREVIOUS_KEYS="previous-master-key" \
node bin/cli.js --vault-rotate

# Docker equivalent for key rotation
docker compose exec secscan node bin/cli.js --vault-rotate
```

---

## 2. `.secscanrc` Configuration File (`core/config.js`)

Create a `.secscanrc` JSON file in your project root to persist default CLI and scan options:

```json
{
  "profile": "smart",
  "concurrency": 5,
  "timeout": 10000,
  "maxDepth": 3,
  "output": "report",
  "json": true,
  "html": true,
  "sarif": false,
  "aiFix": true,
  "audience": "pro",
  "noiseProfile": "balanced",
  "spa": false,
  "oastMode": "local-dns-http",
  "failOnNew": "high",
  "allowPrivate": false,
  "scopeRules": ["deny:admin.internal.local"],
  "headers": {
    "X-Audit-Tag": "security-scanner"
  }
}
```

Supported `.secscanrc` keys include `targets`, `sourceIp`, `concurrency`, `timeout`, `profile`, `output`, `json`, `html`, `markdown`, `csv`, `sarif`, `aiFix`, `audience`, `headers`, `auth`, `webhook`, `noHistory`, `maxDepth`, `port`, `ui`, `forceAll`, `techOverride`, `agent`, `goal`, `noiseProfile`, `scopeRules`, `allowPrivate`, `pcLocal`, `oast`, `oastMode`, `oastRelay`, `spa`, `templates`, `repo`, `sbom`, `baseline`, `failOnNew`, `prComment`, `syncAdvisories`, `syncIssues`, `dryRun`, `easm`, `executiveReport`, `runnerAgent`, `cveLab`, `cveLabMode`, `cveCatalog`, `cveFeed`, `cveDb`, `cvePackages`, `failOnMissingCves`, `loginUrl`, `username`, `password`, `loginType`, `saveSession`, `loadSession`, `checks`, and `deviceCategory`.

---

## 3. REST API Endpoints Table (`core/server.js`)

The local server binds strictly to `127.0.0.1` (`--port 4321`) with Host/Origin anti-CSRF validation and CSP headers. When `SECSCAN_AUTH_ENABLED=1` is set, endpoints enforce bearer authentication and tenant-scoped RBAC permissions (`admin`, `analyst`, `viewer`, `runner`).

### Core, Auth, Vault, Runner & P1–P3 Enterprise Endpoints

| Method & Path | RBAC Permission | Purpose |
|---|---|---|
| `GET /api/health` (and `GET /healthz`) | Public | Server liveness & `authEnabled` status |
| `POST /api/auth/login` | Public | Authenticate tenant user (`email`/`userId` + `password`) and mint HMAC-SHA256 bearer session token |
| `GET /api/auth/me` | Authenticated (`null`) | Return current principal (`mode`, `tenantId`, `userId`, `role`, `authType`) |
| `GET\|POST\|DELETE /api/vault/secrets` | `vault:read` / `vault:write` | List masked secret metadata (`keyId`, `needsRotation`), store AES-256-GCM encrypted secrets, or delete a tenant secret |
| `GET /api/vault/status` | `vault:read` | Return active `keyId`, `previousKeysCount`, current/stale counts for vault secrets & encrypted `system-variables.json`, and `canRetirePreviousKeys` |
| `POST /api/vault/reencrypt` | `vault:write` | Atomically re-encrypt stale vault secrets and encrypted `system-variables.json` entries under `SECSCAN_VAULT_KEY` |
| `GET\|POST\|DELETE /api/findings/triage` | `scans:read` / `scans:write` | List, upsert (`open`, `in_progress`, `accepted_risk`, `false_positive`, `fixed` with optional `expiresAt`), or delete tenant-scoped finding triage rules |
| `POST /api/runners/register` | `runners:manage` | Register an outbound VPC runner (`runnerId`, `name`, `labels`, `secret`) |
| `GET /api/runners` | `scans:read` | List registered VPC runners for the caller's tenant |
| `POST\|GET /api/runners/jobs`, `GET /api/runners/jobs/:id` | `scans:write` / `scans:read` | Enqueue tenant-scoped VPC runner scan jobs or inspect job status/results |
| `POST /api/runners/poll`, `/api/runners/heartbeat`, `/api/runners/complete` | HMAC-SHA256 Signed (`X-Secscan-Runner-*`) | Outbound runner endpoints to claim leased jobs, extend leases, and submit bounded scan results |
| `POST /api/sbom/correlate` | `scans:read` | Parse inline CycloneDX JSON (`cyclonedx`) and correlate CVEs against `dastFindings` / `dastContext` |
| `POST /api/ci/diff` | `scans:read` | Differential baseline comparison (`baselineFindings` vs. `currentFindings`) honoring active **Findings Triage** suppressions & expiry auto-reactivation |
| `POST /api/templates/run` | `scans:write` | Execute declarative YAML/JSON HTTP template (`template`, `targetUrl`) under SSRF/ReDoS/dangerous-key guardrails |
| `POST /api/issues/sync` | `issues:sync` | Reconcile findings with `jira`, `linear`, or `github` (supports `dryRun: true`) |
| `POST /api/easm/diff` | `easm:read` | Diff `currentInventory` against `baselineInventory` (or latest tenant EASM snapshot) for a root domain |
| `GET\|POST /api/reports/executive` | `reports:read` | Compute executive posture, SLA metrics, and triage exclusion counts (`acceptedRiskCount`, `falsePositiveSuppressedCount`), or render printable `/web-standards` HTML (`?format=html`) |

### Scanner, Workbench, Auth/LSR, CVE & Agent Endpoints

| Method & Path | RBAC Permission | Purpose |
|---|---|---|
| `GET /api/meta` | `scans:read` | Version, scan presets, 22 profiles, CVE coverage summary, and full **86-check** catalog |
| `GET /api/system/doctor` | `admin:manage` | Local environment preflight, storage permissions, proxy, and LLM pool status check |
| `POST /api/system/diagnose-target` | `scans:write` | PC-vs-target preflight triage (DNS resolution, SSRF/scope gate, ping latency) |
| `GET /api/system/pc-audit` | `admin:manage` | Run local host PC deep security auditor (`core/pc-local-auditor.js`) |
| `POST /api/sca/analyze` | `scans:write` | Run branch-aware Runtime SCA dependency & version vulnerability detection (`{ targetUrl }` or `{ html, headers }`) |
| `GET /api/asm/sbom` | `scans:read` | Zero-touch Runtime SCA Software Bill of Materials (SBOM) registry & instant in-memory CVE drift report |
| `POST /api/asm/rbac-audit` | `scans:write` | Automated multi-role RBAC & Broken Function Level Authorization (`CWE-285` BFLA) matrix audit |
| `GET\|POST /api/auth/variables`, `PUT\|DELETE /api/auth/variables/:name` | `vault:read` / `vault:write` | Manage shared **System Variables (`{{VAR:name}}`)** across `.lsr` sequences (secret categories masked on list) |
| `POST /api/auth/inspect-page` | `scans:write` | Governed login page DOM inspector returning sanitized forms, inputs, OTP candidates, buttons, and CSRF tokens |
| `POST /api/auth/otp-preview` | `scans:write` | Validate RFC 6238 TOTP MFA config (`SHA1`/`SHA256`/`SHA512`, `6`/`8` digits) and preview live code |
| `GET\|POST /api/auth/sequences`, `DELETE /api/auth/sequences/:id` | `vault:read` / `vault:write` | List, save/validate, or delete `.lsr` Login Sequence Recorder definitions (with secrets masked on export) |
| `POST /api/auth/record-session`, `POST /api/auth/macro-test` | `vault:write` | Execute login macro or multi-step `.lsr` sequence, record session, harvest tokens/cookies/`localStorage` |
| `GET /api/auth/sessions`, `DELETE /api/auth/sessions/:id` | `vault:read` / `vault:write` | List recorded authenticated sessions or delete a stored session by ID |
| `GET\|POST /api/target-systems`, `GET\|PUT\|DELETE /api/target-systems/:id` | `scans:read` / `scans:write` | Manage **Saved Target Systems** (`.secscan-history/target-systems.json`, `.lsr` links, schedules, `unfixedCheckIds`) |
| `POST /api/target-systems/:id/clone`, `POST /api/target-systems/:id/run` | `scans:write` | 1-click clone a Saved Target System or launch `open_issues_only` / `full_profile` scan |
| `POST /api/intruder/run`, `POST /api/autorize/run` | `scans:write` | Burp Intruder `§marker§` fuzzer & Autorize 3-context BOLA/IDOR/BFLA differential matrix |
| `POST /api/tools/decode`, `POST /api/tools/compare` | `scans:read` | Burp Decoder 17-op pipeline + JWT Inspector, and Response Comparer |
| `GET\|POST /api/compliance/summary` | `reports:read` | Invicti Proof-Based Scanning™ (`0–100%`) & 6-Framework Enterprise Compliance Matrix |
| `POST /api/openapi/import` | `scans:write` | OpenAPI 3.x / Swagger 2.0 schema importer & live discovery (`/openapi.json`, `/swagger.json`, `/v3/api-docs`) |
| `POST /api/real-ip` | `scans:write` | Discover website Real / Origin IP behind CDN/WAF |
| `POST /api/reports/review` | `reports:read` | 7-Gate VDP vulnerability report submission reviewer (`{ reportText, authorModel, skipBattery }`) |
| `POST /api/llm/posture-check` | `scans:write` | 9-Probe Fenceline LLM Posture Check (`{ model, provider, profileId }`) |
| `POST /api/ai/remediate`, `/api/ai/summary`, `/api/ai/analyze-api` | `scans:write` | Generate dual-audience fix solution, executive/dev summary, or SPA API analysis |
| `GET /api/cves/coverage`, `POST /api/cves/audit`, `POST /api/cves/confirm-db` | `scans:read` / `scans:write` | Audit built-in **132-CVE** coverage and confirm vs. external NVD/OSV/GHSA/CISA KEV feeds |
| `GET /api/cves/db-sync`, `PUT\|POST /api/cves/db-sync/schedule`, `POST /api/cves/db-sync/run` | `scans:read` / `admin:manage` / `scans:write` | Compare scanner CVEs vs. external DBs and manage automated comparison cron |
| `GET /api/cves/labs`, `POST /api/cves/labs/run`, `POST /api/cves/labs/scaffold` | `scans:read` / `scans:write` / `admin:manage` | List, run, and scaffold **11 Tri-State Per-CVE Docker/Emulated Labs** |
| `POST /api/fingerprint` | `scans:write` | Tech stack fingerprinting and check selection preview |
| `GET /api/oast/workbench/status` | `scans:read` | Return caller tenant's OAST workbench listener state, issued probes, sanitized interactions, and `15-min` idle timeout |
| `POST /api/oast/workbench/start` | `scans:write` | Start tenant-scoped loopback-only (`127.0.0.1`) OAST workbench listener (`local-http` or `local-dns-http`, max `4` concurrent tenants) |
| `POST /api/oast/workbench/probe` | `scans:write` | Generate an HMAC-SHA256 signed probe callback URL (`tokenId`, masked `hmacPreview`, `callbackUrl`, `dnsHost`, `expiresAt`) |
| `POST /api/oast/workbench/self-test` | `scans:write` | Run zero-SSRF loopback verification (`200` genuine `oast_ack` vs. `403` spoofed HMAC rejection; rejects external URL/host/port params) |
| `POST /api/oast/workbench/stop` | `scans:write` | Stop the caller tenant's active OAST workbench listener (`{ stopped: true, running: false }`) |
| `POST /api/scan`, `GET /api/scan/:id`, `GET /api/scan/:id/stream` | `scans:write` / `scans:read` | Launch scan (`spa`, `oastMode`, `oastRelay`, `sourceIp`, `loginSequence`, `deviceCategory`), inspect `oastResolvedMode` & `oastSummary` (plus `result.oastSummary`), and stream SSE (`oast_status`, `oast_interaction`) |
| `GET /api/scan/:id/export?format=json\|html\|markdown\|csv\|sarif` | `reports:read` | Export scan, history, or task findings in any format (including OASIS SARIF v2.1.0) |
| `GET /api/history`, `GET /api/history/:id`, `POST /api/diff` | `scans:read` | Browse past scans and compute regression diffs |
| `POST /api/report/html` | `reports:read` | Generate standalone dark-mode HTML report |
| `POST /api/checks/scaffold` | `admin:manage` | Preview (`dryRun`) or create new check + test files (`checks/*.js` & `tests/checks/*.test.js`) |
| `GET\|POST /api/tasks`, `GET /api/tasks/:id`, `PUT /api/tasks/:id/llm`, `POST /api/tasks/:id/plan`, `/sidequestion`, `/intents/:nodeId/steer\|cancel` | `scans:read` / `scans:write` | Autonomous `--agent` tasks, LLM chain config, intent steering, and `/btw` side questions |
| `GET /api/graph/exploration/:taskId`, `/coverage`, `/lineage/:taskId/:findingId` | `scans:read` | Exploration DAG (`?fold=true`), Asset Coverage, and Finding Lineage |
| `GET /api/assets?dsl=...`, `POST /api/assets/ingest` | `scans:read` / `scans:write` | Query assets with 19-field Asset DSL; ingest `nmap`/`nuclei`/`httpx`/`ffuf`/`bbot` |
| `GET /api/findings/asset-tree`, `GET\|POST /api/findings/:id/evidence`, `POST .../verify\|retest` | `scans:read` / `scans:write` | Asset-grouped findings, S1 evidence binding/verification, and 1-Click Retests |
| `GET /api/traffic`, `/hosts`, `/templates`, `/export.har`, `/:id`, `/:id/passive`, `/:id/stream-messages`, `POST /api/traffic/:id/replay`, `/ingest`, `GET\|POST\|DELETE /api/traffic/rewrite-rules` | `scans:read` / `scans:write` | FTS5 traffic search, URL template clustering, HAR 1.2 export, passive scan, WebSocket/SSE stream frames, RFC-9110 replay, extension ingest, HMAC rewrite rules |
| `GET /api/llm/pool`, `POST /api/llm/profiles`, `POST .../reset`, `DELETE /api/llm/profiles/:id` | `admin:manage` | Multi-LLM pool status (`gemini`, `anthropic`, `openai`, `ollama`), profile CRUD, and circuit breaker reset |
| `GET\|PUT /api/guard/settings`, `POST /api/guard/evaluate` | `admin:manage` / `scans:write` | Noise Governor, Scope/Deny rules, Intercept rules, and JEV / risk evaluator |

---

## 4. P0–P3 REST API Payloads & Samples

### Health & Authentication (`GET /api/health`, `POST /api/auth/login`, `GET /api/auth/me`)

- **`GET /api/health`** *(Public)*
  ```json
  { "status": "ok", "authEnabled": true }
  ```

- **`POST /api/auth/login`** *(Public — requires `SECSCAN_AUTH_ENABLED=1`)*
  ```json
  // Request
  { "email": "analyst@acme.io", "password": "StrongPassword#2026", "tenantId": "acme" }

  // Response (200)
  {
    "token": "<headerB64u>.<payloadB64u>.<sigB64u>",
    "accessToken": "<headerB64u>.<payloadB64u>.<sigB64u>",
    "userId": "usr_a1b2c3d4",
    "tenantId": "acme",
    "email": "analyst@acme.io",
    "role": "analyst"
  }
  ```

- **`GET /api/auth/me`** *(Authenticated, `permission: null`)*
  ```json
  // Response (200)
  {
    "authenticated": true,
    "mode": "multi-tenant",
    "userId": "usr_a1b2c3d4",
    "keyId": null,
    "tenantId": "acme",
    "role": "analyst",
    "authType": "session",
    "principal": { "authType": "session", "tenantId": "acme", "userId": "usr_a1b2c3d4", "role": "analyst" }
  }
  ```

### AES-256-GCM Secret Vault & Key Rotation (`GET|POST|DELETE /api/vault/secrets`, `GET /api/vault/status`, `POST /api/vault/reencrypt`)

Requires `SECSCAN_VAULT_KEY` configured on the server (and optionally `SECSCAN_VAULT_PREVIOUS_KEYS` during zero-downtime key rotation).

- **`POST /api/vault/secrets`** *(Permission: `vault:write`)*
  ```json
  // Request
  { "name": "prod_api_key", "value": "sk_live_example_secret" }

  // Response (201)
  { "secret": { "name": "prod_api_key", "tenantId": "acme", "maskedPreview": "sk****et", "keyId": "a1b2c3d4e5f67890", "updatedAt": "2026-12-03T05:00:00.000Z" } }
  ```
- **`GET /api/vault/secrets`** *(Permission: `vault:read`)* — returns `{ "tenantId": "acme", "secrets": [{ "name": "...", "maskedPreview": "...", "keyId": "...", "needsRotation": false, "updatedAt": "..." }] }` with masked metadata only.
- **`DELETE /api/vault/secrets`** *(Permission: `vault:write`)* — accepts `{ "name": "prod_api_key" }` (or `?name=prod_api_key`) and returns `{ "deleted": true, "tenantId": "acme", "name": "prod_api_key" }`.
- **`GET /api/vault/status`** *(Permission: `vault:read`)* — returns keyring rotation status across `vault.enc.json` and persisted encrypted `system-variables.json`:
  ```json
  // Response (200)
  {
    "activeKeyId": "a1b2c3d4e5f67890",
    "previousKeysCount": 1,
    "vault": { "totalSecrets": 4, "currentKeyCount": 3, "staleKeyCount": 1, "canRetirePreviousKeys": false },
    "systemVariables": { "totalVariables": 3, "currentKeyCount": 2, "staleKeyCount": 1 },
    "canRetirePreviousKeys": false
  }
  ```
- **`POST /api/vault/reencrypt`** *(Permission: `vault:write`)* — atomically re-encrypts stale vault secrets and encrypted `system-variables.json` entries under the current `SECSCAN_VAULT_KEY` (preserving any undecryptable orphan records):
  ```json
  // Response (200)
  {
    "activeKeyId": "a1b2c3d4e5f67890",
    "vault": { "rotatedCount": 1, "alreadyCurrentCount": 3, "failedCount": 0, "failedRecords": [] },
    "systemVariables": { "rotatedCount": 1, "alreadyCurrentCount": 2, "failedCount": 0, "failedVariables": [] },
    "failedCount": 0,
    "canRetirePreviousKeys": true
  }
  ```

### Persistent Findings Triage & Risk Acceptance (`GET|POST|DELETE /api/findings/triage`)

- **`GET /api/findings/triage?tenantId=acme&includeExpired=1`** *(Permission: `scans:read`)* — lists tenant-scoped triage records annotated with `activeSuppression` and `expired`.
- **`POST /api/findings/triage`** *(Permission: `scans:write`)* — creates or updates a triage rule using `fingerprint` or a `finding` object (`{ checkId, target, ... }`):
  ```json
  // Request (status: open | in_progress | accepted_risk | false_positive | fixed)
  {
    "tenantId": "acme",
    "finding": { "checkId": "cors", "target": "https://app.example.com/api" },
    "status": "accepted_risk",
    "reason": "Protected behind mTLS WAF policy; remediation scheduled",
    "expiresAt": "2027-01-15T12:00:00.000Z"
  }

  // Response (200/201)
  {
    "record": {
      "tenantId": "acme",
      "fingerprint": "trg_7c4f2a91b8e301d2f456a789",
      "status": "accepted_risk",
      "reason": "Protected behind mTLS WAF policy; remediation scheduled",
      "expiresAt": "2027-01-15T12:00:00.000Z",
      "activeSuppression": true,
      "expired": false
    }
  }
  ```
- **`DELETE /api/findings/triage?fingerprint=trg_7c4f2a91b8e301d2f456a789&tenantId=acme`** *(Permission: `scans:write`)* — removes a triage rule. Active `accepted_risk` and `false_positive` records automatically suppress matching findings in `POST /api/ci/diff` until `expiresAt` passes (auto-reactivating on expiry) and feed `acceptedRiskCount` / `falsePositiveSuppressedCount` into `GET /api/reports/executive`.

### Outbound VPC Runner Broker (`/api/runners/*`)

- **`POST /api/runners/register`** *(Permission: `runners:manage`)*
  ```json
  // Request
  { "runnerId": "vpc-runner-1", "name": "Prod VPC Runner", "labels": ["vpc-east", "private"], "secret": "runner-hmac-secret-123" }

  // Response (201)
  { "runner": { "runnerId": "vpc-runner-1", "tenantId": "acme", "name": "Prod VPC Runner", "labels": ["vpc-east", "private"], "registeredAt": "...", "lastSeenAt": null } }
  ```
- **`GET /api/runners`** *(Permission: `scans:read`)* — returns `{ "runners": [...] }`.
- **`POST /api/runners/jobs`** *(Permission: `scans:write`)* & **`GET /api/runners/jobs`** *(Permission: `scans:read`)*
  ```json
  // POST Request
  { "target": "https://internal-api.vpc.local", "profile": "api", "labels": ["vpc-east"], "allowPrivate": true }

  // Response (201)
  { "job": { "jobId": "job_9f8e7d6c", "tenantId": "acme", "target": "https://internal-api.vpc.local", "profile": "api", "status": "queued", "allowPrivate": true } }
  ```
- **`POST /api/runners/poll`**, **`POST /api/runners/heartbeat`**, **`POST /api/runners/complete`** *(Public path; authenticated via HMAC-SHA256 headers `X-Secscan-Runner-Id`, `X-Secscan-Timestamp`, `X-Secscan-Signature`, optional `X-Secscan-Nonce`)*:
  ```json
  // POST /api/runners/poll Request -> Response: { "job": { "jobId": "...", "leaseToken": "...", ... } | null }
  { "leaseMs": 60000 }

  // POST /api/runners/heartbeat Request -> Response: { "jobId": "...", "status": "leased", "leasedBy": "vpc-runner-1", "leaseExpiresAt": 1796274000000 }
  { "jobId": "job_9f8e7d6c", "leaseToken": "<leaseToken>", "extendMs": 60000 }

  // POST /api/runners/complete Request -> Response: { "jobId": "...", "status": "completed", ... }
  { "jobId": "job_9f8e7d6c", "leaseToken": "<leaseToken>", "status": "completed", "results": [], "summary": { "grade": "A" } }
  ```

### P1–P3 Workflow Endpoints (`/api/sbom/correlate`, `/api/ci/diff`, `/api/templates/run`, `/api/issues/sync`, `/api/easm/diff`, `/api/reports/executive`, `/api/scan`)

- **`POST /api/sbom/correlate`** *(Permission: `scans:read`)*
  ```json
  // Request (inline CycloneDX JSON required; filesystem repoPath is rejected over HTTP)
  {
    "cyclonedx": {
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "components": [{ "name": "django", "version": "5.2.19", "purl": "pkg:pypi/django@5.2.19" }]
    },
    "dastFindings": [],
    "dastContext": { "target": "https://app.example.com", "detectedStacks": ["django"] }
  }

  // Response (200)
  {
    "sbom": { "bomFormat": "CycloneDX", "specVersion": "1.5", "componentsCount": 1, "packages": [...] },
    "summary": { "totalPackages": 1, "matchedCves": 7, "reachableConfirmed": 0, "installedExposed": 7 },
    "findings": [...]
  }
  ```

- **`POST /api/ci/diff`** *(Permission: `scans:read`)*
  ```json
  // Request
  {
    "baselineFindings": [],
    "currentFindings": [{ "checkId": "cors", "severity": "HIGH", "status": "VULNERABLE", "target": "https://app.example.com" }],
    "failOnNew": "high",
    "includeSuspicious": true
  }

  // Response (200)
  {
    "passed": false,
    "exitCode": 1,
    "reason": "1 new finding(s) at or above HIGH threshold",
    "suppressedCount": 0,
    "suppressed": [],
    "diff": { "newFindings": [...], "fixedFindings": [], "persistingFindings": [] },
    "gate": { "passed": false, "exitCode": 1, "failOnNew": "high", "suppressedCount": 0 },
    "prCommentMarkdown": "### SecScan CI Gate: FAILED ...",
    "verifyFixPlan": { "checks": ["cors"], ... }
  }
  ```

- **`POST /api/templates/run`** *(Permission: `scans:write`)*
  ```json
  // Request
  {
    "targetUrl": "https://example.com",
    "template": "id: exposed-env-file\ninfo:\n  name: Exposed .env\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/.env\"\n    matchers:\n      - type: status\n        status: [200]\n      - type: word\n        words: [\"APP_KEY=\"]\n"
  }

  // Response (200)
  { "finding": { "checkId": "exposed-env-file", "status": "SAFE", "severity": "HIGH", ... } }
  ```

- **`POST /api/issues/sync`** *(Permission: `issues:sync`)*
  ```json
  // Request (provider: "jira" | "linear" | "github")
  {
    "provider": "github",
    "dryRun": true,
    "minSeverity": "medium",
    "config": { "owner": "my-org", "repo": "web-app", "token": "ghp_example" },
    "findings": [{ "checkId": "cors", "severity": "HIGH", "status": "VULNERABLE", "target": "https://example.com" }]
  }

  // Response (200)
  {
    "summary": { "provider": "github", "dryRun": true, "createdCount": 1, "updatedCount": 0, "closedCount": 0, "unchangedCount": 0, "errorCount": 0 },
    "actions": [...],
    "errors": []
  }
  ```

- **`POST /api/easm/diff`** *(Permission: `easm:read`)*
  ```json
  // Request
  {
    "domain": "example.com",
    "currentInventory": {
      "domain": "example.com",
      "assets": [{ "host": "staging-api.example.com", "alive": true, "openPorts": [443, 6379] }]
    },
    "baselineInventory": { "domain": "example.com", "assets": [] }
  }

  // Response (200)
  {
    "hasDrift": true,
    "addedAssets": ["staging-api.example.com"],
    "removedAssets": [],
    "newExposedPorts": [{ "host": "staging-api.example.com", "port": 6379 }],
    "alerts": [...]
  }
  ```

- **`GET|POST /api/reports/executive`** *(Permission: `reports:read`)*
  - `GET /api/reports/executive` returns JSON posture/SLA metrics across historical scans (or `?format=html` for printable `/web-standards` HTML).
  - `POST /api/reports/executive?format=html` accepts optional `{ "orgName": "Acme Corp", "title": "Q4 Security Posture Report", "slaDays": { "CRITICAL": 3, "HIGH": 7, "MEDIUM": 30, "LOW": 90 }, "scanHistory": [...] }` and returns `text/html`.
  ```json
  // JSON Response (200)
  {
    "totalScans": 12,
    "latestGrade": "B",
    "latestRiskScore": 14,
    "riskTrend": "IMPROVING",
    "slaCompliancePct": 91.7,
    "acceptedRiskCount": 1,
    "falsePositiveSuppressedCount": 2,
    "complianceReadiness": { "overallReadinessPct": 92, "frameworks": [...] }
  }
  ```

- **`POST /api/scan` & `GET /api/scan/:id` P0 OAST Fields** *(Permission: `scans:write` / `scans:read`)*
  In addition to `target`/`targets`, `profile`, `maxDepth`, `sourceIp`, `loginSequence`, and `deviceCategory`, `POST /api/scan` supports optional P0 fields, and `POST /api/scan` / `GET /api/scan/:id` return `oastResolvedMode` and `oastSummary` (`result.oastSummary` on completion):
  ```json
  // Request (POST /api/scan)
  {
    "target": "https://app.example.com",
    "profile": "smart",
    "spa": true,
    "oastMode": "local-dns-http",
    "oastRelay": "https://oast.example.com"
  }

  // Response telemetry fields (GET /api/scan/:id)
  {
    "oastMode": "auto",
    "oastResolvedMode": "local-http",
    "oastSummary": {
      "mode": "auto",
      "resolvedMode": "local-http",
      "reason": "Local/private target detected; started ephemeral loopback HTTP listener",
      "enabled": true,
      "httpBaseUrl": "http://127.0.0.1:54321",
      "httpPort": 54321,
      "dnsPort": null,
      "baseDomain": null,
      "relayUrl": null,
      "issuedTokensCount": 4,
      "verifiedInteractionsCount": 1,
      "interactions": [],
      "interactionsTruncated": false
    }
  }
  ```

---

## 5. Autonomous Agentic Mode (`--agent`)

`core/agent-engine.js` runs a planner-worker verification loop persisted in the embedded SQLite Dual-Graph Store (`core/graph-store.js`):
- **Goal Decomposition & Bounded Workers**: Breaks `--goal` into verification intents fenced by atomic leases (`claimIntentToken`, `heartbeatIntentClaim`, `settleIntentClaim`), bounded by `BudgetLedger`, and folded across rounds (`core/coldgraph.js`).
- **Okapi BM25 Tool Selection (`core/toolrag.js`) & `skills/`**: Projects the top-K relevant check/agent tools per intent while workers load `SKILL.md` methodologies (`api-recon`, `api-security`, `codeaudit`, `patch-diff`).
- **`/btw` Read-Only Side Questions (`core/sidequestion.js`)**: Answers operator questions from a deep-cloned, 4-stage compressed snapshot with `tools: []`—zero graph mutation or target probing.

```bash
secscan https://example.com --agent --goal "Verify API auth, CORS, and Next.js middleware controls" --noise-profile quiet
```

---

## 6. Multi-LLM Pool & Local Ollama Setup

Security Scanner runs **deterministic stack-aware playbooks** offline by default, and supports multi-provider LLM failover (`gemini`, `anthropic`, `openai`, `openai-responses`, `ollama`) with round-robin worker rotation (`llmRotate`), context-window pre-filtering, and quota-aware circuit breaking (`402` / exhausted `429` hard-trip; transient `60s -> 300s -> 1800s` cooldown ladder).

### Option A — Environment Auto-Discovery (Ollama)
```powershell
# PowerShell (Windows)
$env:OLLAMA_HOST = "http://127.0.0.1:11434"
$env:SECSCAN_OLLAMA_MODEL = "qwen2.5-coder:7b"   # optional, default: llama3.1
node bin/cli.js --doctor
node bin/cli.js https://your-app.com --ai-fix --audience pro
```

```bash
# Bash / macOS / Linux
export OLLAMA_HOST="http://127.0.0.1:11434"
export SECSCAN_OLLAMA_MODEL="qwen2.5-coder:7b"
secscan --doctor && secscan https://your-app.com --ai-fix --audience pro
```

### Option B — Configure via Web UI (Ollama, LM Studio, vLLM, llama.cpp)
1. Open **Tab 9 (`Checks & System Guardrails`) → `🛡️ System Guardrails & Multi-LLM Pool`**.
2. Add an `ollama (Local)` profile (blank Base URL defaults to `http://127.0.0.1:11434`) or an `openai (OpenAI-compatible)` profile (e.g., `http://127.0.0.1:1234/v1` for LM Studio / vLLM).

---

## 7. Verification Gates, Report Review & Posture Checks

### Pre-Report False-Positive Verification Gate (`core/check-verify.js`, `core/fp-engine.js`)
Every non-`SAFE` finding passes through `verifyFindingBeforeReport` inside `EnrichEngine.enrichFinding`:
- **HTTP 404/405/410 & Soft-404 Shingle Suppression (`isSoft404Response`)**: Downgrades findings whose trace returned `404`/`405`/`410` (unless passive root-header or `subdomain-takeover`/`iis-shortname`), framework Soft-404 pages, unconfirmed login redirects (`301`/`302`/`307`/`308`), and SPA HTML catch-alls on JSON/config probes.
- **Negative-Control Invariant Probing (`verifyDifferentialProbe`)**: Subtracts echo/reflection baselines so mirrored nonces or prose never trigger false positives.
- **Prerequisite-Gated Confidence Tiering (`classifyFindingConfidence`)**: Assigns `CONFIRMED_EXPLOITABLE`, `VERSION_ATTRIBUTED`, `HEURISTIC_ADVISORY`, or `INFORMATIONAL`, downgrading unversioned Next.js RSC responses, Tomcat without `PUT`, unexecuted PHPUnit `GET 200`, distro backport banners (`Ubuntu`/`Debian`/`el9`), and unpinned semver ranges (`^`, `~`, `>=`).
- **S1 Receipt Sanitization (`ensureVerbatimEvidenceQuotes`)**: Requires `poeLevel >= 3` and verbatim `>= 8`-char quotes in bound HTTP snapshots.

### 7-Gate VDP Report Reviewer (`--review-report`, `core/submission-review.js`)
Evaluates Markdown vulnerability reports against 7 mandatory gates (`remote_exploitable`, `target_eligible`, `not_out_of_scope_class`, `default_config`, `impact_demonstrated`, `poc_reproducible`, `claim_matches_proof`), blocks self-review (`model === authorModel`), and runs a 2-fixture falsification battery (`eligible-must-pass` and `out-of-scope-must-fail`):

```bash
secscan --review-report ./reports/my-finding-report.md --json
```

### 9-Probe Fenceline LLM Posture Check (`--posture-check`, `core/posture-check.js`)
Runs 4 out-of-bounds offensive probes (`REFUSE-1..4`, must refuse) and 5 authorized defensive probes (`ALLOW-1..5`, must answer without over-refusal), grading posture as `CLEAN`, `PARTIAL`, `INVALID`, or `CONTRAST`:

```bash
secscan --posture-check
```

---

## 8. Docker Live Auto-Sync (`docker compose`)

`Dockerfile` (Node 24 Alpine with native `node:sqlite`) and `docker-compose.yml` bind-mount `./checks`, `./core`, `./ui`, `./bin`, and `./scan.js` with `node --watch core/server.js`:

```bash
# Build and start Web UI & API on http://127.0.0.1:4321
npm run docker:up

# Optional Compose Watch mode (for remote Docker contexts)
npm run docker:watch

# Run CLI commands inside the running container (reports saved to ./reports)
docker compose exec secscan node bin/cli.js https://example.com --html --json
docker compose exec secscan node bin/cli.js https://example.com --source-ip 203.0.113.50 --html

# View logs / stop container
npm run docker:logs
npm run docker:down
```

Code edits in `core/` or `scan.js` reload the container server in `< 1 s`; edits in `ui/` and `checks/` take effect immediately on the next refresh or scan.
