# 🛡️ Security Scanner v2.8 — Autonomous Security Platform, Enterprise Suite & Burp/Invicti Workbench

An autonomous web security verification platform, Burp-class interactive workbench, Enterprise AppSec suite, and CLI scanner built on **Node.js v24 ESM** with dual-mode persistence (**PostgreSQL 17 + Redis 7 / Bounded L1 LRU Cache** for multi-tenant production, or zero-infra embedded **`node:sqlite` + `FTS5`** locally), fail-closed production auth & anti-abuse guardrails, and **Gemini Interactions API** (`@google/genai` with `gemini-3.8-flash` & `gemini-4-argon`).

- **88 Built-in Security Checks** across CVEs (including `cve-django-2026`), injection, WebSocket CSWSH (`websocket-security`), concurrency/TOCTOU (`race-condition`), modern web, APIs, AI/LLM, supply chain, cloud, headers, CMS, Yii 1/2, and LAN/OS targets
- **132 Curated CVE Advisories** (`110` Web/Runtime + `22` OS/Edge across `21` ecosystems) — including **100% 2026 Django security coverage** (**33 CVEs** across all 10 monthly releases Feb–Dec 2026, including `CVE-2026-124827`, `CVE-2026-87890`, `CVE-2026-15307`, `CVE-2026-115868`, `CVE-2026-125673`, `CVE-2026-132092`)
- **11 Tri-State Docker CVE Labs** (including `CVE-2026-124827`) + **`cve-labs/django-2026-live`** multi-version real-Django (`5.2.16` vs. `5.2.19` vs. `5.2.20`) Docker validation harness
- **11-Tab Web UI Dashboard** (including **Tab 10: `🏢 DevSecOps & Enterprise`** and **Tab 11: `📚 Docs & Guides`**) & **22 Scan Profiles** (`smart`, `quick`, `api`, `modern`, `device`, `ops`, `nginx`, `apache`, `spring`, `laravel`, `yii`, `python`, `wordpress`, `full`, etc.)
- **Fail-Closed Production Posture & Dual-Mode Infrastructure**: `NODE_ENV=production` and non-loopback hosts enforce `SECSCAN_AUTH_ENABLED=1`, `Host`/`Origin` allowlists, Domain Ownership Verification (`dns_txt` / `.well-known`), UTC blackout windows, adaptive `429`/`p95` backoff, and **`<1s` Docker Live Auto-Sync** (`docker compose`)

---

## 🎬 Interactive Visual Walkthroughs (1 Demo per Functionality)

> 🖼️ **Full Gallery:** Open [**🎬 Interactive Visual Guides & Video Gallery**](docs/interactive-visual-guides.md) to watch all **9 dedicated GIF + HD MP4 walkthroughs** with step-by-step takeaways.

| Tab 1: New Scan, Tech Detection, Origin IP & 22 Profiles | OAST Blind Callbacks, Self-Test & Live Telemetry |
|---|---|
| ![New Scan and Profiles](docs/media/01-new-scan-and-profiles.gif)<br/>🎥 [Watch HD Video (`01-new-scan-and-profiles.mp4`)](docs/media/01-new-scan-and-profiles.mp4) | ![OAST Blind Callbacks](docs/media/02-oast-blind-callbacks.gif)<br/>🎥 [Watch HD Video (`02-oast-blind-callbacks.mp4`)](docs/media/02-oast-blind-callbacks.mp4) · [CLI Demo (`cli-oast-demo.mp4`)](docs/media/cli-oast-demo.mp4) |

| Tab 4: Visual `.lsr` Recorder, `{{VAR:name}}` & TOTP MFA | Tab 10: DevSecOps & Enterprise P0–P3 Suite |
|---|---|
| ![Login and LSR Studio](docs/media/05-login-lsr-studio.gif)<br/>🎥 [Watch HD Video (`05-login-lsr-studio.mp4`)](docs/media/05-login-lsr-studio.mp4) | ![Enterprise P0-P3 Suite](docs/media/08-enterprise-p0-p3-suite.gif)<br/>🎥 [Watch HD Video (`08-enterprise-p0-p3-suite.mp4`)](docs/media/08-enterprise-p0-p3-suite.mp4) |

**More Per-Functionality Demos (GIF + HD MP4):**
- **Tab 2 — Scan Results, Runtime SCA, Menus/Forms & S1 Evidence:** [GIF](docs/media/03-scan-results-and-evidence.gif) · [HD MP4](docs/media/03-scan-results-and-evidence.mp4)
- **Tab 3 — Saved Target Systems, 1-Click Clone, Schedules & Verify Open Issues:** [GIF](docs/media/04-saved-scans-and-schedules.gif) · [HD MP4](docs/media/04-saved-scans-and-schedules.mp4)
- **Tabs 5–7 — Agent Tasks, Dual-Graph Explorer & Burp Traffic Workbench:** [GIF](docs/media/06-traffic-burp-workbench.gif) · [HD MP4](docs/media/06-traffic-burp-workbench.mp4)
- **Tabs 8–9 — Past Scans Diff, 86 Checks, 132-CVE DB Audit & Guardrails:** [GIF](docs/media/07-checks-cve-audit-guardrails.gif) · [HD MP4](docs/media/07-checks-cve-audit-guardrails.mp4)
- **CLI — OAST Blind Callback Verification & Anti-Spoofing:** [GIF](docs/media/cli-oast-demo.gif) · [HD MP4](docs/media/cli-oast-demo.mp4)

---

## 📚 Documentation Hub (Detailed Guides by Menu & Feature)

| Guide | What It Covers |
|---|---|
| **[🎬 Interactive Visual Guides & Video Gallery](docs/interactive-visual-guides.md)** | Complete feature-by-feature gallery indexing all **8 Web UI workflow GIFs/HD MP4s** plus the **CLI OAST demo**, with learning takeaways and direct links to deep-dive docs |
| **[📡 OAST Blind Callback Mode — Interactive Guide (GIFs & Videos)](docs/oast-blind-callbacks.md)** | Complete visual guide to **Out-of-Band Blind SSRF/XXE verification**, smart **`auto`** default mode (auto-enables `local-http` on localhost/private targets, `off` on public targets unless relay URL is set), `local-dns-http` UDP DNS + HTTP listener, `interactsh`, `remote-relay`, HMAC-SHA256 anti-spoofing, and interactive GIF/MP4 demos |
| **[🔐 Authentication, Visual `.lsr` Recorder, System Variables, RBAC & Secret Vault](docs/authentication-and-lsr.md)** | Dedicated **🔐 Login & LSR Studio** tab (`#tab-login-lsr`), **Top Token/Cookie/LocalStorage Harvester & Local Store Checker** (`#top-auth-token-bar`), **System Variables (`{{VAR:name}}`)**, `#lsr-recorder-backdrop` modal, **Top Failure Diagnostics Banner** (all 9 codes), interactive **Visual `Play` Preview**, 6 action types, RFC 6238 TOTP MFA, plus **P3 Multi-Tenant RBAC (`core/auth-rbac.js`)**, **AES-256-GCM Secret Vault** (`/api/vault/secrets`), & **Zero-Downtime Key Rotation** (`SECSCAN_VAULT_PREVIOUS_KEYS`, `/api/vault/status`, `/api/vault/reencrypt`, `--vault-rotate`) |
| **[🖥️ 10-Tab Web UI Dashboard, Menus & Workbenches](docs/web-ui-guide.md)** | Walkthrough of the Header & `🩺 System Doctor` modal plus all **10 tabs**: `New Scan` (including P0 `#opt-spa-crawl`, `#opt-oast-mode`, `#opt-oast-relay`), `Scan Results & Evidence`, `Saved Scans`, `Login & LSR Studio`, `Tasks & Sessions`, `Dual-Graph Explorer`, `Traffic & Replay`, `Past Scans & Compare`, `Checks & System Guardrails`, and **Tab 10: `🏢 DevSecOps & Enterprise`** (`#tab-enterprise-suite`) |
| **[📘 User Manual, Saved Target Systems & Enterprise Workflows](docs/USER_MANUAL.md)** | Step-by-step operator manual for **Saved Target Systems, 1-Click Configuration Cloner, Scheduled Fix Verification (`Verify Open Issues Only`)**, P0–P3 enterprise workflows (SPA/OAST, SBOM correlation & CI PR gate, YAML templates, issue sync, VPC runners, EASM drift), and **Executive Posture & SLA Board Reports** |
| **[🔑 Working with Application Authentication](docs/working-with-authentication.md)** | Step-by-step developer & operator guide for enabling `SECSCAN_AUTH_ENABLED=1`, bootstrapping the first admin, signing in via the Web UI Gate, Bearer/API-key & Cookie+CSRF flows, RBAC role matrix, user/API-key lifecycle, Domain Ownership Verification, and troubleshooting |
| **[🛡️ Granular Permissions & Error Reference](docs/permissions-and-error-reference.md)** | Quick fix for `System Doctor` `PERMISSION_DENIED`, 3-layer zero-trust RBAC evaluation (`tenantRolePolicy ∪ allowPermissions \ denyPermissions`), complete 25-permission catalog, Role Policy / Per-User Override / Scoped API Key REST specs, and full HTTP `400`–`503` error reference |
| **[🔐 Production Deployment, REST API Auth & Anti-Abuse Guide](docs/deployment-and-api-auth.md)** | Complete production deployment checklist (PostgreSQL 17, Redis 7, `SECSCAN_*` env table, `Host`/`Origin` allowlists, TLS), rotating refresh tokens & CSRF, API key management, Domain Ownership Verification (`/api/targets/verify/*`), and Phase 1 policy/repo/attack-path modules |
| **[🏛️ ADR-0001: Production Auth, PostgreSQL 17, Redis 7 & Gemini Interactions API](docs/adr/0001-production-auth-postgres-redis-gemini.md)** | Architectural Decision Record covering fail-closed production startup, dual-mode Postgres+Redis persistence, anti-abuse guardrails, and migration to `@google/genai` Interactions API (`gemini-3.8-flash` & `gemini-4-argon`) |
| **[🚨 Runbook: Production Deployment & Abuse Response](docs/runbooks/deployment-and-abuse-response.md)** | P1/P2 operational procedures for `PRODUCTION_STARTUP_BLOCKED` triage, credential stuffing / scan abuse mitigation, Redis circuit-breaker failover, PostgreSQL pool/migration lock (`732189401`) recovery, and `--vault-rotate` key rotation |
| **[📦 Runtime SCA, Zero-Touch SBOM, 88-Check Catalog, 132 CVEs & 11 Tri-State Labs](docs/runtime-sca-and-cve-audits.md)** | Invicti-style **Runtime SCA Findings**, **Zero-Touch SBOM Drift Monitor** (`GET /api/asm/sbom`), **CycloneDX SBOM + Repo Reachability Correlator** (`--repo`, `--sbom`), full **22 Profiles** & **88-Check Catalog** (including `checks/cve-django-2026.js`, `websocket-security.js`, `race-condition.js`), **Nuclei-v3 Safe YAML Templates** (`templates/*.yaml`), **OSV/CISA KEV Cache** (`core/cve-feed-sync.js`), **11 Tri-State Labs**, and `cve-labs/django-2026-live` |
| **[🌐 Origin IP Discovery, Pinned `--source-ip`, VPC Runners, EASM & OAST](docs/network-origin-ip-and-devices.md)** | Discovering origin IPs behind CDN/WAF (`--get-real-ip`, `--scan-real-ip`), `ResolveCache` + `PinnedDialer` (`--source-ip`), authorized RFC1918 scanning (`--allow-private`) & Scope/Deny rules, **Outbound VPC Runner Agent (`--runner-agent`)**, **EASM Drift Monitor (`--easm`)**, **Multi-Protocol DNS+HTTP/Interactsh OAST (`--oast-mode`)**, `--device-category`, and `--pc-local` |
| **[🧰 CLI Flags, `.secscanrc`, REST API, Agent Mode, LLM Pool & Docker](docs/cli-and-api-reference.md)** | Complete `secscan --help` CLI flag reference (including all P0–P3 flags), `.secscanrc` config, full `core/server.js` REST API reference (RBAC permissions & JSON schemas for all P0–P3 endpoints), `--agent` mode, Multi-LLM Pool & Ollama setup, 7-Gate VDP Reviewer, 9-Probe Posture Check, Pre-Report FP Gate, and Docker live auto-sync |

---

## ⚡ Quick Start

### 1. Web UI Dashboard (Recommended)
```bash
npm run ui
# or: secscan --ui --port 4321
```
Open `http://127.0.0.1:4321` in your browser (bound strictly to `127.0.0.1` with Host/Origin anti-CSRF validation and CSP hardening). The live interactive documentation portal is built right into the Web UI as **Tab 11 (`📚 Docs & Guides`)** AND at standalone **`http://127.0.0.1:4321/docs`** (with direct per-feature deep links like `/docs#oast-blind-callbacks`).

### 2. CLI Scans & P0–P3 Workflows
```bash
# Smart tech-stack-aware scan (default) with dark-mode HTML & JSON reports
secscan https://example.com --html --json

# P0: SPA browser/bundle crawler + multi-protocol DNS+HTTP OAST blind verification
secscan https://app.example.com --spa --oast-mode local-dns-http --html

# P1: Correlate local repo / CycloneDX SBOM against DAST findings + CI PR Gate
secscan https://example.com --repo . --sbom sbom.cdx.json --baseline baseline.json --fail-on-new high --pr-comment pr-comment.md

# P2: Safe Nuclei-v3 YAML templates, offline OSV/CISA KEV sync & Jira/GitHub dry-run sync
secscan https://example.com --templates ./templates --sync-issues github --dry-run
secscan --sync-advisories osv,cisa-kev

# P3: Passive CT EASM drift monitor, Executive HTML/PDF board report, VPC Runner Agent & Zero-Downtime Vault Rotation
secscan --easm example.com --json
secscan --executive-report executive-report.html
SECSCAN_RUNNER_ID=vpc-runner-1 SECSCAN_RUNNER_SECRET=supersecret secscan --runner-agent https://scanner.internal:4321 --once
SECSCAN_VAULT_KEY="new-master-key" SECSCAN_VAULT_PREVIOUS_KEYS="old-master-key" secscan --vault-rotate

# Discover origin IP behind CDN/WAF and scan directly with --source-ip pinning
secscan example.com --scan-real-ip --cve CVE-2026-123007 --html

# Authorized internal network or LAN device audit
secscan https://10.20.30.40 --allow-private --scope "allow:10.20.0.0/16,deny:10.20.0.5" --html
secscan 192.168.1.25 --tv

# Local host PC audit, System Doctor, CVE Coverage Audit & Tri-State CVE Labs
secscan --doctor https://example.com
npm run pc:audit
npm run cve:audit
npm run cve:lab
```

### 3. Docker Live Auto-Sync (App + PostgreSQL 17 + Redis 7)
```bash
cp .env.example .env  # Set POSTGRES_PASSWORD, REDIS_PASSWORD, SECSCAN_AUTH_ENABLED=1, SECSCAN_TOKEN_SECRET, SECSCAN_VAULT_KEY, SECSCAN_ADMIN_EMAIL & SECSCAN_ADMIN_PASSWORD
npm run docker:up     # Build & start Postgres 17, Redis 7, and Web UI on http://127.0.0.1:4321 with <1s bind-mount reload
docker compose exec secscan node bin/cli.js https://example.com --html --json
```
See **[🔑 Working with Application Authentication](docs/working-with-authentication.md#2-docker-setup--first-admin-onboarding-recommended-for-teams--deployment)** for full Docker + first-admin setup and self-scan verification steps.

---

## 🏢 Enterprise & P0–P3 Capabilities

Security Scanner v2.8 ships a complete **P0–P3 Enterprise AppSec Suite** alongside the core scanner and workbench:

| Priority | Module(s) | Capabilities |
|---|---|---|
| **P0 — Deep Discovery & Blind Verification** | `core/spa-crawler.js`, `core/oast-server.js` | • **SPA Crawler & DOM Sink Discovery (`--spa`)**: Crawls client-side routes, JS bundles, GraphQL operations, and DOM XSS sinks (with isolated `node:vm` sandbox verification and secret/token redaction).<br/>• **Multi-Protocol OAST (`--oast-mode`, `--oast-relay`)**: Smart **`auto` default** (automatically starts `local-http` for local/private targets, stays off on public targets unless a relay URL is set) plus explicit `off`, `local-http`, `local-dns-http` (UDP DNS + HTTP listener), `interactsh`, and `remote-relay` with HMAC-bound tokens (`/oast/<tokenId>/<hmacSig>` & `<tokenId>.<hmacSig>.<domain>`). |
| **P1 — Code/SBOM Correlation & CI/CD Gate** | `core/repo-sbom-correlator.js`, `core/ci-gate.js`, `core/findings-triage.js` | • **CycloneDX SBOM & Repo Reachability Correlator (`--repo`, `--sbom`, `POST /api/sbom/correlate`)**: Parses `package.json`, `composer.json`, `requirements.txt`, `pom.xml`, framework configs, and CycloneDX JSON SBOMs, scoring CVEs across 4 DAST reachability tiers (`REACHABLE_CONFIRMED`, `INSTALLED_EXPOSED`, `INSTALLED_UNVERIFIED_EXPOSURE`, `POTENTIAL_RANGE`).<br/>• **Differential CI Baseline, PR Gate & Triage Integration (`--baseline`, `--fail-on-new`, `--pr-comment`, `POST /api/ci/diff`)**: Diffs current vs. baseline findings by stable fingerprint, automatically honors active **Findings Triage** suppressions (`accepted_risk` / `false_positive`) and re-blocks expired exceptions, fails builds on new `>= critical\|high\|medium\|low\|any`, generates PR Markdown comments, and builds targeted verify-fix plans. |
| **P2 — Templates, Feeds & Issue Sync** | `core/template-loader.js`, `core/cve-feed-sync.js`, `core/issue-tracker.js` | • **Nuclei-v3 Safe YAML Templates (`--templates`, `templates/*.yaml`, `POST /api/templates/run`)**: Executes declarative HTTP YAML/JSON templates while fail-closed blocking non-HTTP execution keys (`code`, `file`, `javascript`, `headless`, `workflow`, `network`, `tcp`, `dns`, `ssl`, `websocket`, `exec`, `shell`, `flow`) and ReDoS patterns.<br/>• **OSV / CISA KEV / NVD Advisory Feed Sync (`--sync-advisories`)**: Populates `.secscan-history/advisory-cache.json` with graceful offline fallback.<br/>• **Jira / Linear / GitHub Issue Sync (`--sync-issues`, `--dry-run`, `POST /api/issues/sync`)**: Reconciles open/resolved findings against issue trackers with full dry-run preview. |
| **P3 — Multi-Tenant RBAC, Key Rotation, Triage, Runners, EASM & Executive Reporting** | `core/auth-rbac.js`, `core/findings-triage.js`, `core/runner-agent.js`, `core/easm-monitor.js`, `core/executive-report.js` | • **Multi-Tenant RBAC, AES-256-GCM Secret Vault & Zero-Downtime Key Rotation (`SECSCAN_AUTH_ENABLED=1`)**: `admin`/`analyst`/`viewer`/`runner` roles, `scrypt` password hashing, HMAC-SHA256 bearer tokens, SHA-256 API keys, strict tenant isolation, SHA-256 hash-chained audit logs, per-tenant AAD-bound AES-256-GCM Secret Vault (`/api/vault/secrets`), encrypted `system-variables.json` storage, and 3-step keyring rotation (`SECSCAN_VAULT_PREVIOUS_KEYS`, `GET /api/vault/status`, `POST /api/vault/reencrypt`, `--vault-rotate`).<br/>• **Persistent Findings Triage & Risk Acceptance (`GET\|POST\|DELETE /api/findings/triage`)**: Tenant-isolated suppression workflows (`open`, `in_progress`, `accepted_risk`, `false_positive`, `fixed`) with justification enforcement, UTC expiry auto-reactivation, CI Gate integration, and Executive Report exclusion tracking.<br/>• **Outbound VPC Runner Agent (`--runner-agent`, `--once`)**: Scans private VPCs without opening inbound firewall ports via HMAC-SHA256 signed polling, atomic job leases, heartbeats, and 5-minute replay protection (`/api/runners/*`).<br/>• **EASM Surface Drift Monitor (`--easm`, `POST /api/easm/diff`)**: Passive Certificate Transparency subdomain discovery, dangling CNAME detection, sensitive port/label alerts, and baseline drift diffing.<br/>• **Executive Posture & SLA Board Report (`--executive-report`, `GET\|POST /api/reports/executive?format=html`)**: Generates printable `/web-standards` HTML/PDF board reports with risk score trends, SLA compliance, accepted-risk/FP counters, and framework posture (`PCI-DSS v4.0`, `ISO 27001:2022`, `SOC 2`, `HIPAA`, `NIST SP 800-53`). |

---

## 🏗️ Architecture & 5-Stage Data Flow

```mermaid
flowchart LR
    A["1. Target Validation, ResolveCache & PinnedDialer<br/>validator.js · fetch.js · guard.js · egress.js"] --> B["2. Fingerprinting, SPA/Menu/AJAX Crawl & RBAC Matrix<br/>fingerprint.js · profiles.js · crawler.js · spa-crawler.js · rbac-matrix.js"]
    B --> C{"Scan Mode"}
    C -->|Standard Discovery| D["88 Check Plugins, YAML Templates & OAST<br/>checks/*.js · fuzzer.js · template-loader.js · oast-server.js"]
    C -->|"Agentic Mode (--agent)"| E["Planner-Worker Loop & Dual-Graph<br/>agent-engine.js · graph-store.js · llmpool.js"]
    D --> F["4. Pre-Report FP Gate, Traffic Capture & S1 Receipts<br/>fp-engine.js · check-verify.js · traffic.js · evidence.js"]
    E --> F
    F --> G["5. Grading, SBOM Correlation, CI Gate & Executive Reports<br/>severity.js · repo-sbom-correlator.js · ci-gate.js · executive-report.js"]
```

---

## 🏆 Competitive Benchmark: SecScan v2.8 vs. Top 10 Professional Security Tools

| Platform | Category | What It Excels At | SecScan v2.8 Advantage / Parity |
|---|---|---|---|
| **SecScan v2.8** | Autonomous DAST, Burp Workbench & Enterprise AppSec | **88 checks** (incl. `websocket-security`, `race-condition`), **132 CVEs** (100% 2026 Django), **11 Tri-State Labs** + `django-2026-live`, S1 verbatim proofs, SPA/OAST, CycloneDX SBOM + Repo Secrets/IaC audit, `secscan.yml` Config-as-Code, Gemini Attack-Path synthesis, Multi-Tenant RBAC + Domain Verification + Blackout/Adaptive Backoff, Postgres 17 + Redis 7 | **Baseline reference** (`100%` self-hosted, fail-closed production posture, deterministic FP gates) |
| **1. Burp Suite Pro / Enterprise** | Interactive Workbench & Enterprise DAST | Manual Repeater/Intruder, HTTP/2 single-packet race, Collaborator OAST, BCheck extensions | SecScan matches Intruder/Autorize/Decoder/Comparer + OAST/Relay + **CSWSH WebSocket & bounded TOCTOU race-condition checks**, adds **132-CVE catalog**, **Tri-State Labs**, and **SBOM/CI/EASM** |
| **2. Invicti / Acunetix** | Commercial Proof-Based Enterprise DAST | Proof-Based Scanning™, AcuSensor IAST, AcuMonitor OAST, Runtime SCA | SecScan delivers Proof-Based certainty + Runtime SCA + OAST + RBAC matrix + **Domain Ownership Verification & Blackout/Adaptive Throttling** **openly with 11 Tri-State Docker Labs** |
| **3. ProjectDiscovery Nuclei Enterprise** | Template-Driven CVE & Recon Scanner | Massive YAML template ecosystem, Interactsh OAST, cloud fleet | SecScan runs **safe Nuclei-v3 HTTP templates** + **Soft-404 shingle & negative-control FP gates** + **S1 verbatim receipts** |
| **4. OWASP ZAP** | Open-Source DAST & Intercepting Proxy | Intercepting proxy, Ajax Spider, generic injection fuzzing, CI automation | SecScan adds **framework CVE checks (Next.js/Spring/Django 2026)**, **Tri-State precision**, and **SBOM reachability** |
| **5. Tenable WAS / Nessus** | Vulnerability Management & WAS | Broad OS/network CVE plugins, enterprise compliance dashboards | SecScan provides **deep web/SPA/LSR/MFA**, **S1 PoE L3 verification**, and **Executive SLA reports** without SaaS lock-in |
| **6. Qualys WAS** | Cloud-Based Web App & API Scanning | Large-scale cloud scheduling, PCI/compliance reporting | SecScan adds **Zero-Touch SBOM Drift**, **CI PR Gate**, **VPC Runner Agents**, and **local Burp-class replay** |
| **7. Snyk** | Developer-First SCA, SAST & Container | IDE/PR lockfile SCA, SAST dataflow, container scanning | SecScan pairs **CycloneDX/Repo SCA + Repo Secrets/Dockerfile/K8s/Terraform IaC audit (`core/repo-iac-secrets.js`) with live DAST reachability tiers** (`REACHABLE_CONFIRMED`) & active exploit proofs |
| **8. Wiz** | Cloud CNAPP & Attack-Path Graph | Agentless cloud posture, IAM/workload graph, vulnerability context | SecScan provides **self-hosted EASM CT drift**, **SBOM + DAST correlation**, **multi-step Attack-Path Synthesis (`gemini-4-argon` + offline playbooks)**, and **zero cloud-credential footprint** |
| **9. Aikido Security** | Unified DevSecOps (SCA/DAST/CSPM) | Consolidating SCA, DAST, secrets, and Jira/GitHub triage | SecScan unifies **DAST + Repo Secrets/IaC/SBOM + `secscan.yml` Config-as-Code + YAML templates + CI PR gate + Jira/Linear/GitHub sync + Executive SLA** locally |
| **10. Trivy + Vulhub / Escape API** | OSS SCA/Container + Vulnerable Labs / API DAST | Trivy SBOM/container CVEs, Vulhub vulnerable targets, Escape GraphQL/API testing | Unlike Vulhub (`vulnerable` only), SecScan ships **Tri-State (`vulnerable` / `patched` / `fp_trap`) labs** + active DAST + API/GraphQL/WebSocket discovery |

### Honest Remaining Gaps vs. Commercial Suites
SecScan v2.8 closes major parity gaps across P0–P3 and Phase 1 (**WebSocket CSWSH**, **TOCTOU Race Condition**, **Domain Ownership Verification**, **UTC Blackout & Adaptive Backoff**, **`secscan.yml` Config-as-Code**, **Repo Secrets/Dockerfile/K8s/Terraform IaC Audit**, and **Gemini Attack-Path Synthesis**). Three specialized capabilities remain outside its current scope:
1. **Bytecode / Runtime IAST Sensors**: No in-process JVM/CLR/V8/PHP runtime instrumentation agent (e.g., AcuSensor / Contrast-style file-line stack hooks).
2. **Full Cross-File AST SAST Dataflow Engine**: `--repo` and `core/repo-iac-secrets.js` inspect dependency manifests, lockfiles, framework security flags, hardcoded secrets, and IaC manifests—not full inter-procedural AST taint analysis across application source code.
3. **Cloud CSPM IAM & Control-Plane Graph**: No AWS/GCP/Azure IAM policy ingestion or multi-cloud lateral-movement graph (Wiz/CNAPP domain).

---

## ✨ Key Feature Highlights

- **Saved Target Systems, 1-Click Configuration Cloner & Scheduled Fix Verification (`core/target-systems.js`)**: Persist reusable target configurations (URL, environment, scan profile, linked `.lsr` login sequence, headers, and recurring schedule), clone in 1 click, track open unfixed check IDs across runs, and execute fast delta re-scans (`Verify Open Issues Only`) or recurring scheduled runs (`hourly`, `every_6h`, `daily`, `weekly`).
- **Invicti Runtime SCA Findings & Zero-Touch SBOM Drift Monitor (`core/runtime-sca.js`, `core/sbom-monitor.js`, `POST /api/sca/analyze`, `GET /api/asm/sbom`)**: Extracts client/server versions from headers, HTML attributes, script URLs, and same-origin JS bundle banners with EOL alerts and instant zero-network CVE drift re-evaluation.
- **Visual Login Sequence Recorder (`.lsr`), System Variables & RFC 6238 TOTP MFA (`core/auth-session.js`)**: Multi-step `.lsr` flows (`navigate`, `change_input`, `fill_otp`, `click_button`, `extract_token`, `custom_request`), global **System Variables (`{{VAR:name}}`)**, masked **Secrets Vault (`{{SECRET:name}}`)**, **Top Failure Diagnostics Banner** (`9` diagnostic codes), interactive **Visual `Play` Preview**, cross-version Yii 1/2 selector normalization, Restrictions, and Session Detection auto-replay.
- **Deep Post-Login Menu, Dropdown Submenu, SPA `$routeProvider`, JS AJAX & OpenAPI Crawler + JSON/Second-Order Fuzzer (`core/crawler.js`, `core/fuzzer.js`)**: Automatically resolves AngularJS `$routeProvider` `templateUrl` views, `ng-click="selectPage(...)"` menus/submenus, `ng-model` controls, JS controller `$http`/`fetch`/`axios`/`$.ajax` endpoints, and OpenAPI v3/Swagger v2 operations—fuzzing both `application/x-www-form-urlencoded` and `application/json` payloads and verifying second-order (`STORED_REFLECTED`) payloads across views.
- **Automated Multi-Role RBAC & Forced-Browsing (BFLA/BOLA) Access Control Matrix (`core/rbac-matrix.js`, `POST /api/asm/rbac-audit`)**: Re-probes discovered authenticated menus, submenus, SPA views, and forms without session cookies (and optionally with low-privilege `secondaryAuthHeaders`) using an isolated unauthenticated fetcher to detect Broken Function Level Authorization (`CWE-285`) while strictly skipping logout and destructive routes.
- **Invicti Proof-Based Scanning™ & 6-Framework Compliance (`core/compliance-proof.js`)**: Deterministic `0–100%` certainty scoring, structured `proofArtifact` objects, and automatic mapping across **PCI-DSS v4.0**, **OWASP API 2023**, **ISO 27001**, **NIST 800-53**, **SOC 2**, and **HIPAA**.
- **Burp-Class Workbench (`core/intruder.js`, `core/decoder-comparer.js`, `extension/`)**: **Intruder `§marker§`** (4 attack modes), **Autorize** 3-context BOLA/IDOR matrix, 17-op **Decoder & JWT Inspector**, **Response Comparer**, **OpenAPI/Swagger Importer**, **Chrome/Edge CDP Traffic Extension**, and **HAR 1.2** export.
- **Origin IP Discovery & Pinned Source-IP (`core/real-ip-finder.js`, `core/validator.js`, `core/fetch.js`)**: Discovers origin servers behind CDN/WAF (`--get-real-ip`, `--scan-real-ip`) and dials `--source-ip` directly at the socket layer with `Host` + TLS SNI preserved and automatic `--resolve` `curl` reproduction commands.
- **Autonomous Agent Mode, Dual-Graph & Multi-LLM Pool (`core/agent-engine.js`, `core/graph-store.js`, `core/llmpool.js`)**: Planner-worker loop with 19-field Asset Query DSL, Okapi BM25 tool selection, `/btw` read-only side questions, and multi-provider failover (`gemini`, `anthropic`, `openai`, `ollama`) with offline deterministic playbooks.
- **Pre-Report FP Gate, Sandbox DOM & Host PC Auditor**: `verifyFindingBeforeReport` + Soft-404 shingle filtering (`core/fp-engine.js`), isolated `node:vm` DOM taint verifier (`core/dom-sandbox-verifier.js`), and local host PC security audits (`--pc-local`).

---

## 🧰 Quick Feature Reference Table

| Tool / Capability | CLI Flags | REST API Endpoints | Web UI Controls |
|---|---|---|---|
| **DevSecOps & Enterprise Suite** | `--spa`, `--oast-mode`, `--repo`, `--sbom`, `--baseline`, `--fail-on-new`, `--pr-comment`, `--templates`, `--sync-advisories`, `--sync-issues`, `--easm`, `--executive-report`, `--runner-agent`, `--vault-rotate` | `/api/sbom/correlate`, `/api/ci/diff`, `/api/templates/run`, `/api/issues/sync`, `/api/easm/diff`, `/api/reports/executive`, `/api/auth/login`, `/api/vault/secrets`, `/api/vault/status`, `/api/vault/reencrypt`, `/api/findings/triage`, `/api/runners/*` | Tab 10 **`🏢 DevSecOps & Enterprise`** (`#tab-enterprise-suite`) + Tab 1 `#opt-spa-crawl`, `#opt-oast-mode`, `#opt-oast-relay` |
| **Saved Target Systems, Cloner & Scheduled Fix Verification** | Pass `targetSystemId` in scan requests | `GET\|POST /api/target-systems`, `GET\|PUT\|DELETE /api/target-systems/:id`, `POST /api/target-systems/:id/clone`, `POST /api/target-systems/:id/run` | Tab 1 `#target-systems-quick-bar`, Tab 3 `#tab-saved-scans`, `#btn-run-target-system-fixes` |
| **Runtime SCA & Zero-Touch SBOM Monitor** | `--check runtime-sca` | `POST /api/sca/analyze`, `GET /api/asm/sbom`, `POST /api/fingerprint` | Tab 2 `#results-runtime-sca-card` + Tab 1 `#tech-detect-sca-row` |
| **Discovered Menus, Submenus, Forms & RBAC/BFLA Matrix** | Automatic on crawled & authenticated scans | `POST /api/asm/rbac-audit`, `GET /api/scan/:id` (`discoveredMenus`, `discoveredForms`, `rbacMatrix`) | Tab 2 `#results-crawl-inventory-card`, `#results-menus-filter-bar`, `#results-menus-tbody`, `#results-forms-tbody` |
| **Visual `.lsr` Recorder, System Variables & TOTP MFA** | `--username`, `--password`, `--login-url`, `--save-session`, `--load-session` | `GET\|POST\|PUT\|DELETE /api/auth/variables`, `GET\|POST\|DELETE /api/auth/sequences`, `POST /api/auth/inspect-page`, `POST /api/auth/otp-preview`, `POST /api/auth/record-session` | Tab 4 **`🔐 Login & LSR Studio`**, `#sys-vars-panel`, `#lsr-recorder-backdrop` |
| **Real / Origin IP & Source-IP Pinning** | `--get-real-ip`, `--scan-real-ip`, `--source-ip <ip>` | `POST /api/real-ip`, `POST /api/scan` (`sourceIp`) | `#get-real-ip-btn`, `#adv-get-real-ip-btn`, `#adv-source-ip` |
| **Device & Local Host PC Auditing** | `--device`, `--tv`, `--camera`, `--pc`, `--device-category`, `--pc-local` | `POST /api/scan` (`deviceCategory`), `GET /api/system/pc-audit` | `#allow-private-toggle`, `#opt-device-category` |
| **Burp Intruder / Autorize / Decoder / Comparer** | `--intruder`, `--payloads`, `--attack-mode`, `--autorize`, `--auth-low` | `POST /api/intruder/run`, `/api/autorize/run`, `/api/tools/decode`, `/api/tools/compare` | Tab 7 **Traffic & Replay** workbenches |
| **OpenAPI Importer & CDP Traffic Extension** | Auto-discovered during API scans | `POST /api/openapi/import`, `POST /api/traffic/ingest`, `GET /api/traffic/export.har` | `#btn-discover-openapi`, `extension/` popup, Tab 7 **Export HAR 1.2** |
| **Proof-Based Scanning & 6-Framework Compliance** | Included in `--json`, `--html`, `--sarif` | `GET /api/scan/:id`, `GET\|POST /api/compliance/summary` | Tab 2 certainty badges, Evidence Drawer & Compliance tags |
| **CVE Audit, External DB & Tri-State Labs** | `--cve-audit`, `--cve-db`, `--cve-lab` (CLI also prints internal benchmark matrix), `--new-cve-lab` | `GET /api/cves/coverage`, `POST /api/cves/audit`, `/confirm-db`, `/labs/run` | Tab 9 **`🎯 CVE Coverage Audit`** & Tab 10 **`🧪 CVE Verification Labs`** (no competitor table in UI) |
| **Diagnostics, VDP Review & Posture Check** | `--doctor`, `--review-report`, `--posture-check` | `GET /api/system/doctor`, `POST /api/system/diagnose-target`, `/api/reports/review`, `/api/llm/posture-check` | Header **`🩺 System Doctor`** modal |

---

## 🧪 Running the Test Suite

Run the complete Node.js test suite (`tests/checks/`, `tests/core/`, `tests/ui/`, `e2e/`):

```bash
npm test
```

Verify check discovery and catalog registration:

```bash
node bin/cli.js --list-checks
```

---

## 📁 Project Structure

```
security-scanner/
├── bin/cli.js                  # CLI entrypoint (--ui, --spa, --oast-mode, --repo, --sbom, --baseline, --easm, --runner-agent, --cve-lab, etc.)
├── checks/                     # 88 modular ESM security check plugins (incl. cve-django-2026, websocket-security, race-condition)
├── core/                       # Engine, db/ (Postgres 17), cache/ (Redis 7 + L1 LRU + rate-limiter), deployment-guard,
│                               # domain-verification, scan-policy, config-as-code, repo-iac-secrets, auth-rbac, llm-provider, server, etc.
├── cve-labs/                   # 11 Tri-State Per-CVE Docker Labs (incl. CVE-2026-124827) + django-2026-live multi-version harness
├── docs/                       # Detailed topic guides, ADRs (docs/adr/), and operational runbooks (docs/runbooks/)
├── e2e/                        # End-to-end test suite
├── extension/                  # Manifest V3 Chrome/Edge CDP Traffic Capture Extension
├── skills/                     # Modular agent verification methodologies (SKILL.md)
├── templates/                  # Declarative Nuclei-v3 safe YAML CVE/exposure templates
├── tests/                      # Unit & integration tests (checks/, core/, ui/)
├── ui/                         # 10-tab Web UI Dashboard (index.html, app.js, styles.css, components/)
├── Dockerfile                  # Node 24 Alpine container image
├── docker-compose.yml          # Live auto-sync Docker Compose config (bind mounts + node --watch)
└── scan.js                     # Main Discovery Mode & Agentic Mode orchestrator
```
