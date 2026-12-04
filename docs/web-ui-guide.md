# 🖥️ 11-Tab Web UI Dashboard, Menus & Interactive Workbenches Guide

Launch the localhost-hardened Web UI (`127.0.0.1:4321`, anti-CSRF Host/Origin validation, CSP hardening) via:

```bash
npm run ui
# or: secscan --ui --port 4321
```

> 📚 **Live Documentation Portal:** Explore the interactive documentation portal built directly into the Web UI as **Tab 11 (`📚 Docs & Guides`)** (with the top-header **`📚 Guide`** shortcut) or at standalone **`http://127.0.0.1:4321/docs`**.
> 🎬 **Full Feature Gallery:** Browse all 9 per-functionality GIF & HD MP4 walkthroughs in [**🎬 Interactive Visual Guides & Video Gallery**](interactive-visual-guides.md). Every tab section below also embeds its dedicated GIF + HD MP4 demo.

---

## Header Bar & `🩺 System Doctor` Modal

The top header bar displays the 10-tab navigation, connection indicator (`#server-status-dot`), and **`🩺 System Doctor`** (`#btn-open-system-doctor`).

Opening **`🩺 System Doctor`** (`#system-doctor-backdrop`) lets you:
1. **Inspect Local Environment Readiness (`GET /api/system/doctor`)**: Checks Node.js runtime (`>= 22`), native `node:sqlite` `DatabaseSync` availability, write permissions for `.secscan-history/` and `reports/`, proxy configuration (with credentials masked), active Multi-LLM Pool profiles, and loaded check plugins (**86**).
2. **Run PC-vs-Target Diagnostics (`POST /api/system/diagnose-target`)**: Enter any target URL (`#doctor-target-input`, optionally checking **Allow Authorized Internal / Private Targets**) to distinguish local network/DNS failures, SSRF/scope policy blocks, and remote website reachability errors before launching a scan.

---

## Tab 1: `🚀 New Scan` (`#tab-new-scan`)

![Tab 1 New Scan, Tech Detection, Origin IP and 22 Profiles](media/01-new-scan-and-profiles.gif)

> 🎥 **HD Video:** [Play `01-new-scan-and-profiles.mp4`](media/01-new-scan-and-profiles.mp4)

Designed for both guided quick scans and deep technical configurations:

- **4-Step Guided Scan Workflow Stepper (`#scan-workflow-stepper`)**: Interactive step chips at the top of `.input-card` (`1. Choose Target` $\rightarrow$ `2. Login / Auth` $\rightarrow$ `3. Scan Depth` $\rightarrow$ `4. Launch or Schedule`) that automatically light up as completed (`✓`) and jump directly to each section on click.
- **Ad-Hoc Scan vs. `💾 Save Scan & Schedule` (`#target-systems-quick-bar` & `#save-scan-schedule-modal`)**:
  - Run an immediate **Ad-Hoc Scan** without saving via **`🚀 Start Security Scan`** (`#btn-start-scan`), or load an existing Saved Scan via **`#target-system-select`**.
  - When a Saved Scan is loaded, **`🎯 Verify Open Issues Only`** (`#btn-run-target-system-fixes`) and **`📋 Clone & Tweak`** (`#btn-clone-target-system`) appear on the quick bar to re-run only unfixed `VULNERABLE`/`SUSPICIOUS` checks in seconds or clone the configuration.
  - Click **`💾 Save Scan & Schedule`** (`#btn-open-save-scan-modal`) to open `#save-scan-schedule-modal`, review the summary (`#save-scan-modal-summary`), set the name/environment (`#target-system-name`, `#target-system-env`), optionally attach a recurring schedule (`#save-scan-modal-schedule-interval` & `#save-scan-modal-schedule-mode`), and choose **`💾 Save Scan Configuration`** (`#btn-save-target-system`) or **`💾🚀 Save & Run Scan Now`** (`#btn-save-and-run-target-system`).
  - Click **`🗓️ View Saved Scans`** (`#btn-toggle-target-systems-manager`) to jump directly to **Tab 3 (`🗓️ Saved Scans`)** (`#tab-saved-scans`).
- **Target URL Wizard (`#target-url`)**: Bare IPs default to `http://`; inline validation (`#url-validation-banner`) warns on blocked private/metadata targets unless `--allow-private` is enabled.
- **`🔎 Detect Tech Stack` (`#detect-stack-btn`)**: Fingerprints technologies without running active exploits and renders `#tech-detect-banner` with:
  - Detected ecosystem badges (`#tech-detect-badges`) & smart check selection count (`#tech-detect-counter`).
  - **Runtime SCA Preview (`#tech-detect-sca-row`)**: Immediate preview of identified client/server libraries (`jQuery`, `Bootstrap`, `Moment.js`, `Lodash`, `AngularJS`, `Angular`, etc.), highest CVSS, and branch/overall latest versions.
  - **SPA & Backend API Communication Preview (`#tech-detect-api-row`)** + **`🤖 Ask AI About APIs`** (`#btn-analyze-detect-api`).
  - **Device Discovery Preview (`#tech-detect-device-row`)** when scanning LAN/IoT/TV/Camera/PC targets.
- **`🌐 Get Real IP` (`#get-real-ip-btn`)**: Discovers origin IPs behind Cloudflare, CloudFront, Fastly, Akamai, Imperva, or Sucuri via DNS, SPF, MX, subdomains, and origin headers (`#real-ip-banner`), with 1-click **`📌 Pin as --source-ip`** and **`🎯 Switch Target to http://<IP>`**.
- **Unified Scan Options Bar (`.unified-scan-options-bar`)**:
  - **`🤖 Agentic Verification (--agent)`** (`#opt-agent-mode`) + auto-expanding Goal input (`#agentic-goal-wrap` / `#opt-agent-goal`).
  - **`🏢 Allow Internal / Private Targets (--allow-private)`** (`#allow-private-toggle`) + **📺 Device Category** selector (`#opt-device-category`: `All Devices`, `Smart TV & Streaming Media`, `IP Camera / NVR / Surveillance`, `PC / Workstation / Local Server`).
  - **🎚️ Noise Governor (`#opt-noise-profile`)**: `balanced` (default), `quiet`, `aggressive`, or `off`.
- **Quick Auth Sequence Selector, Token Harvester & Local Store Bar (`#top-auth-token-bar`)**: Select a saved `.lsr` sequence (`#top-lsr-select`), read the plain-English authentication explainer (`#top-auth-plain-hint`), click **`🎟️ Get Token / Cookie`** (`#btn-top-get-auth-token`) to run the login sequence and harvest any returned API/Bearer token, `Set-Cookie` session cookie, or `localStorage`/`sessionStorage` token into `#top-auth-artifacts-card`, click **`🔍 Check Local Store`** (`#btn-top-check-local-store`) to inspect origin-scoped cached tokens/cookies and JWT expiry (`exp`), or click **`🎬 + Create New .lsr`** (`#btn-top-create-lsr`) / **`🛠️ Open LSR Studio`** (`#btn-top-open-lsr-studio`).
- **Live Plain-English Active Scan Configuration Summary (`#active-scan-config-summary`)**: Displays live status pills (`#summary-pill-target`, `#summary-pill-system`, `#summary-pill-auth`, `#summary-pill-preset`) and a plain-English summary sentence (`#active-scan-plain-explainer`) describing the exact scan plan and tracked open issues before launch.
- **1-Click Scan Presets (`#preset-cards`)**: Fast profile selection populated from `/api/meta`.
- **`⚙️ Advanced Options` Drawer (`#advanced-drawer`)**:
  - Max Crawl Depth (`1–5`), Concurrency Limit (`1–10`), Request Timeout (`5000–30000 ms`), Custom `Authorization` header (`#adv-auth`).
  - **P0 SPA Crawler & Multi-Protocol OAST Controls**:
    - **SPA Browser/Bundle Crawl (`#opt-spa-crawl`)**: Enables `core/spa-crawler.js` (`spa: true`) to discover client-side SPA routes, JS bundle endpoints, GraphQL operations, and DOM XSS sinks.
    - **OAST Callback Provider Mode (`#opt-oast-mode`)**: Defaults to **`auto`** (automatically starts `local-http` on localhost/private targets, selects `remote-relay` when an OAST Relay URL is supplied, and stays off on public targets without a relay), or explicitly choose `off`, `local-http`, `local-dns-http` (UDP DNS + HTTP listener), `interactsh`, or `remote-relay` for blind SSRF/XXE verification (`oastMode`). See [📡 OAST Blind Callback Guide](oast-blind-callbacks.md).
    - **Remote OAST Relay URL (`#opt-oast-relay`)**: Specifies the HTTPS relay endpoint when `interactsh` or `remote-relay` mode is selected (`oastRelay`).
  - **🔐 Compact Website Authentication & `.lsr` Selector (`.lsr-adv-compact-bar`)**: Cleanly choose the Authentication Method (`#adv-auth-method`), pick a saved `.lsr` sequence (`#adv-lsr-select`), or click **`🎬 + Create New .lsr`** (`#btn-adv-create-lsr`), **`🛠️ Manage in LSR Studio`** (`#btn-adv-open-lsr-studio`), **`🎟️ Get Token / Cookie`** (`#btn-adv-get-token`), or **`🔍 Check Local Store`** (`#btn-adv-check-local-store`).
  - **Tech Stack Override (`#adv-tech`)**, **Direct Source / Origin IP Pinning (`#adv-source-ip`)**, **Specific Check/CVE Filter (`#adv-checks`)**, **Custom HTTP Headers (`#custom-headers-input`)**, **`Force All Checks`** (`#opt-force-all`), and **Save to History** (`#adv-save-history`).
- **Live SSE Progress (`#scan-progress-panel`) & Live OAST Monitor (`#live-oast-panel`)**: Real-time phase badge, percentage bar, detected tech chips, pages discovered, live Vulnerable/Suspicious/Safe counters, streaming activity feed, and **`#live-oast-panel`** showing live `oast_status` mode resolution (`#live-oast-mode-pill`, `#live-oast-endpoint`) and incoming `oast_interaction` verified callback hits (`#live-oast-hits-pill`, `#live-oast-interactions`).

---

## Tab 2: `📊 Scan Results & Evidence` (`#tab-scan-results`)

![Tab 2 Scan Results, Runtime SCA, Menus and Forms, S1 Evidence and Exports](media/03-scan-results-and-evidence.gif)

> 🎥 **HD Video:** [Play `03-scan-results-and-evidence.mp4`](media/03-scan-results-and-evidence.mp4)

Inspect executive summaries, technical proofs, and export reports:

- **Executive Results Quick-Jump Navigation & 1-Click Fix Verification Bar (`#results-quick-jump-bar`)**:
  - Jump directly to `🏆 Grade & Summary`, `🧠 Tech Stack`, `🧭 Menus & Forms (N)`, `📦 Libraries / SCA (N)`, `🔌 APIs`, `📡 OAST`, `🎯 Priority Fixes`, or `🔍 All Checks (N)`.
  - Click **`🎯 Verify Open Issues Only`** (`#btn-results-verify-open-issues`) to immediately re-run only the `VULNERABLE` and `SUSPICIOUS` checks from the current report to verify a fix, or **`💾 Save as Target System`** (`#btn-results-save-target-system`) to open `#save-scan-schedule-modal` and save the audited target, open issues, and optional schedule.
- **Overall Health Card (`#health-card`)**: **A+ to F** Security Grade, risk pill (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`), score (`0–60+`), target metadata, and archive status.
- **Detected Tech Stack & Audit Strategy (`#results-stack-card`)**: Shows executed vs. skipped framework checks.
- **📦 Runtime SCA Findings Table (`#results-runtime-sca-card`)**: Invicti-style 6-column dependency table (`Name`, `Status`, `Identified Version (Highest CVSS)`, `Latest Branch Version`, `Overall Latest Version`, `Recommended Action`) with out-of-date/EOL KPIs.
- **🧭 Discovered Menus, Submenus & Tested Forms (`#results-crawl-inventory-card`)**:
  - **KPI Summary Bar (`#results-crawl-inventory-kpis`)**: Displays total **Pages Crawled**, **Top Menus**, **Dropdown Submenus**, **SPA Views (`$routeProvider`)**, **Forms Tested** (`POST`/`GET`/`JSON` + total input controls), **Menu/Submenu Tree Chips**, and **RBAC Enforced / BFLA Alert** counters.
  - **Interactive Category Filter Bar (`#results-menus-filter-bar`)**: Filter discovered navigation items in one click across **`All`**, **`Submenus`**, **`Top Menus`**, **`SPA Views`**, **`External Apps`**, and **`Access Issues (BFLA)`**.
  - **Navigation Menus & Dropdown Submenus Table (`#results-menus-tbody`)**: Shows `Parent Menu`, `Menu / Submenu Item`, `Type` (`Submenu`, `Top Menu`, `SPA View`, `External App`, `Logout`), `SPA Controller / Trigger` (`ng-click="selectPage(...)"` / `$routeProvider`), `Resolved URL`, `Status` (`Crawled`, `Logout Protected`, `External App (Skipped)`), and **`Access Control (RBAC)`** (`🔒 Auth Enforced`, `🚨 Unprotected (BFLA)`, `⚠️ Low-Priv Accessible`).
  - **Tested Forms & Input Controls Table (`#results-forms-tbody`)**: Shows `Form Name / ID`, **`Method & Type`** (`HTML Form`, `JSON API`, `AJAX Endpoint`, `OpenAPI`, `SPA View Controls`), `Page / View URL`, `Action URL`, `Input Fields Tested` (including AngularJS `ng-model` bindings), `CSRF Token` (`YII_CSRF_TOKEN`, `_csrf`, `_token`), and **`Access Control`**.
- **🔌 Discovered SPA & Backend API Communication (`#results-api-card`)**: Lists discovered REST/GraphQL/WebSocket routes, external API origins with 1-click external scan triggers, and **`🤖 Ask AI About APIs`**.
- **📡 OAST Blind Callback Telemetry Card (`#results-oast-card`)**: Renders `result.oastSummary` (requested vs. resolved mode, active HTTP/DNS/relay endpoint, issued probe count, verified callback count, and sanitized interaction details with masked HMAC signatures).
- **🎯 Target CVE Advisory Coverage Banner (`#results-cve-coverage-banner`)**: Covered/Partial/Missing KPI pills and **`Open CVE Audit`** shortcut into Tab 9 (`#tab-catalog`).
- **🎯 Top Priority Action Plan & `🤖 AI Action Roadmap` (`#btn-generate-ai-summary`)**: Prioritized remediation roadmap tailored for `Regular Person View` (`beginner`) or `Developer View` (`pro`) via `#btn-toggle-view-mode`.
- **Per-Finding Cards & `🤖 AI Fix Solution`**: Filter by status (`All`, `Vulnerable`, `Warnings`, `Passed`), severity (`CRITICAL`–`LOW`), or text/CVE search (`#findings-search`). Each finding includes CVSS/CVE/Certainty badges (`0–100%`), 6-framework compliance tags, **`🤖 AI Fix Solution`**, and **Evidence & Retest**.
- **S1 Evidence & 1-Click Retest Drawer (`#evidence-drawer-backdrop`)**: Shows bound request/response snapshots, highlighted verbatim `evidenceQuotes` (`>= 8` chars), secret-redacted `curl` reproduction commands (with `--resolve` when Source-IP pinning is active), **Fix Patch Generator**, and **`Retest`** (`POST /api/findings/:id/retest`) yielding `reproduced`, `fixed`, or `inconclusive`.
- **Exports Bar**: Download **💾 JSON**, **📥 HTML**, **📝 Markdown**, **📊 CSV** (UTF-8 BOM + formula-safe), or **📋 SARIF** (OASIS SARIF v2.1.0).

---

## Tab 3: `🗓️ Saved Scans` (`#tab-saved-scans`)

![Tab 3 Saved Target Systems, 1-Click Clone, Schedules and Verify Open Issues](media/04-saved-scans-and-schedules.gif)

> 🎥 **HD Video:** [Play `04-saved-scans-and-schedules.mp4`](media/04-saved-scans-and-schedules.mp4)

Dedicated workspace (`#tab-saved-scans`, count badge `#saved-scans-tab-badge`, manager card `#target-systems-manager-card`) for managing all saved scan profiles, clones, recurring schedules, and 1-click **`🎯 Verify Open Issues Only`** runs:
- **Summary KPIs & Quick Controls**: Shows total saved systems (`#ts-summary-total-pill`), active schedules (`#ts-summary-scheduled-pill`), tracked open issues (`#ts-summary-open-issues-pill`), **`➕ New / Edit Saved Scan`** (`#btn-new-target-system-editor`), and **`🚀 Configure New Scan`** (`#btn-saved-scans-goto-new-scan`).
- **Saved Scan Cards (`#target-systems-list`)**: Each card displays the target URL, environment/profile badges, linked `.lsr` badge, schedule status (`Hourly`, `Every 6 Hours`, `Daily`, `Weekly`, or `Manual`), last grade, tracked open checks, and 1-click actions: **`🎯 Verify Open Issues Only`**, **`🚀 Run Full Profile`**, **`📥 Load in Form`** (loads into `#tab-new-scan`), **`📋 Clone & Tweak`**, **`✏️ Schedule / Edit`** (opens `#target-system-editor-panel`), and **`🗑️ Delete`**.

---

## Tab 4: `🔐 Login & LSR Studio` (`#tab-login-lsr`)

![Tab 4 Visual LSR Recorder, System Variables, TOTP MFA and Token Harvester](media/05-login-lsr-studio.gif)

> 🎥 **HD Video:** [Play `05-login-lsr-studio.mp4`](media/05-login-lsr-studio.mp4)

Follows a clean **Targets-First Master-Detail workflow**:
- **Master View — Configured Targets Only (`#lsr-studio-targets-master-card`)**:
  - Displays the **3-Step Visual How-It-Works Guide** (`#lsr-studio-how-it-works`), top action toolbar (`➕ Add Target Login` `#btn-lsr-studio-add-target`, `🎬 Visual Sequence Recorder`, `📂 Import .lsr`, `⚡ Load Working Example`), and the **Configured Targets List (`#lsr-sequence-cards-list`)**.
  - Each target card highlights the **Target URL / Origin**, `.lsr` sequence name, linked Saved Target System badge (`🎯 System: <Name>`), step/secret/OTP badges, and 1-click actions: **`✏️ Edit`**, **`🎬 Visual Builder`**, **`▶️ Play`**, **`🚀 Open in Scan`** (`data-lsr-card-action="open-scan"`), **`✅ Use in Scan`**, **`📋 Duplicate`**, **`📥 Export`**, and **`🗑️ Delete`**.
- **Detail Configuration View (`#lsr-studio-detail-config-view` — shown on `✏️ Edit` or `➕ Add Target Login`)**:
  - **Link / Pull from Saved Target System (`#studio-saved-target-select`)**: Select any Saved Target System to auto-populate `#studio-target-url`, default `#studio-sequence-name-input`, and Step 1 `Navigate`, and automatically link `sequenceId` back to that Target System on save (`#btn-lsr-studio-save-detail`).
  - **Inline Recorded Login Steps Summary (`#lsr-studio-inline-steps-list`)** with 1-click **`🎬 Record / Edit Steps in Visual Builder`**.
  - **Harvested Auth Tokens, Cookies & Local Store Vault (`#lsr-studio-token-vault-card`)**, **System Variables (`#sys-vars-panel`)**, **Per-Sequence Secrets (`#lsr-secrets-chips`)**, **TOTP MFA (`#lsr-otp-config-panel`)**, and **Standard Login Macro (`#adv-standard-macro-box`)**. See [Authentication, LSR, RBAC & Secret Vault Guide](./authentication-and-lsr.md).

---

## Tab 5: `🤖 Tasks & Sessions` (`#tab-tasks-sessions`)

![Tabs 5 to 7 Agent Tasks, Dual-Graph Explorer and Burp-Class Traffic Workbench](media/06-traffic-burp-workbench.gif)

> 🎥 **HD Video (Tabs 5–7 Walkthrough):** [Play `06-traffic-burp-workbench.mp4`](media/06-traffic-burp-workbench.mp4)

Powered by `ui/components/session-explorer.js` for autonomous `--agent` sessions:
- **Task Launcher & LLM Chain Selector**: Launch planner-worker tasks (including `allowPrivate` support), inspect active worker loops, and configure per-task LLM failover chains (`PUT /api/tasks/:id/llm`).
- **Intent Steering & Cancellation**: Trigger additional planning rounds (`POST /api/tasks/:id/plan`), steer active intents, or cancel noisy branches (`POST /api/tasks/:id/intents/:nodeId/steer|cancel`).
- **Gap-Free Activity Timeline & Coverage Ledger**: Displays `mergeBySeq` event history and coverage ledger gaps.
- **`/btw` Read-Only Side Questions**: Ask ephemeral questions (`POST /api/tasks/:id/sidequestion`) answered from a snapshot without mutating the exploration graph or sending target probes.

---

## Tab 6: `🕸️ Dual-Graph Explorer` (`#tab-dual-graph`)

Combines two interactive SQLite-backed visualizations (`ui/components/exploration-graph.js`, `coverage-graph.js`, `asset-dsl-search.js`):
- **🧭 Exploration DAG (`#dg-exploration-view`)**: Visualizes `begin -> goal -> intent -> fact -> finding` reasoning lineage per task (`#dg-task-select`), with **cold-graph folding** (`?fold=true`) to collapse older completed rounds into digest nodes.
- **🕸️ Asset Coverage & 19-Field DSL (`#dg-coverage-view`)**:
  - Visualizes parent host chains (`endpoint/service/app -> subdomain/ip -> root_domain`) and `/24` IPv4 / `/48` IPv6 C-segments.
  - **19-Field Asset Query DSL**: Filter assets with boolean expressions (`AND`/`&&`, `OR`/`||`, parentheses, `=`, `!=`, `>`, `>=`, `<`, `<=`) across `domain`, `host`, `ip`, `port`, `service`, `protocol`, `url`, `path`, `title`, `status`, `source`, `company`, `c_segment`, `type`, `scope`, `confidence`, `verified`, `severity`, and `finding`.
  - **External Tool Ingestion (`POST /api/assets/ingest`)**: Import `nmap`, `nuclei`, `httpx`, `ffuf`, and `bbot` outputs into the Global Asset Graph.

---

## Tab 7: `📡 Traffic & Replay` (`#tab-traffic-replay`)

Full Burp-class interactive HTTP workbench (`ui/components/traffic-inspector.js`):
- **FTS5 Traffic Search & Split Inspector**: Filter captured exchanges by full-text query, host, HTTP method, or status band (`2xx`–`5xx`); inspect split request/response headers, decompressed bodies, passive scan alerts, and WebSocket/SSE stream frames.
- **RFC-9110 Replay (Repeater)**: Edit method, URL, headers, or body and replay live under SSRF and scope guardrails (`POST /api/traffic/:id/replay`).
- **🎯 Intruder `§marker§` Workbench (`POST /api/intruder/run`)**: Parameterized fuzzing across **Sniper**, **Battering Ram**, **Pitchfork**, and **Cluster Bomb** attack modes with ReDoS-safe `grepMatch` / `grepExtract` rules and status/length/latency anomaly scoring.
- **🔐 Autorize 3-Context Matrix (`POST /api/autorize/run`)**: Replays endpoints across `Primary (Admin/Owner)` vs. `Secondary (Low-Privilege)` vs. `Unauthenticated` contexts with a 404 canary to flag **BOLA / IDOR / BFLA** (`BYPASSED_LOW_PRIV`, `BYPASSED_UNAUTH`).
- **🧬 Decoder, JWT Inspector & Response Comparer (`POST /api/tools/decode`, `POST /api/tools/compare`)**: Chainable 17-operation encode/decode/hash/decompress pipeline, 5-layer Smart Auto-Decoder, JWT security checks (`alg: none`, `kid` traversal/SQLi, `jku`/`x5u` SSRF), and byte/word/line/JSON structural diffing.
- **⚙️ Rewrite Rules (HMAC Taint Guard)**: Configure request/response header, body, or query rewrite rules with sensitive-value HMAC tainting (`GET|POST|DELETE /api/traffic/rewrite-rules`).
- **Chrome/Edge CDP Extension (`extension/`) & 📦 Export HAR 1.2**: Stream live authenticated browser traffic into `POST /api/traffic/ingest`, inspect clustered URL templates (`GET /api/traffic/templates`), and export standard HAR 1.2 (`GET /api/traffic/export.har`).

---

## Tab 8: `🕓 Past Scans & Compare` (`#tab-history`)

![Tabs 8 to 9 Past Scans Diff, 86 Checks, 132-CVE Audit and System Guardrails](media/07-checks-cve-audit-guardrails.gif)

> 🎥 **HD Video (Tabs 8–9 Walkthrough):** [Play `07-checks-cve-audit-guardrails.mp4`](media/07-checks-cve-audit-guardrails.mp4)

- **Historical Scans Archive (`GET /api/history`)**: Browse saved scans with date, target host, Security Grade, vulnerable/suspicious counts, and 1-click load back into Tab 2 (`Scan Results & Evidence`).
- **Side-by-Side Regression Diff (`POST /api/diff`)**: Assign **Scan A (Baseline)** and **Scan B (Current)** to compute **🆕 New Findings (Introduced)**, **✅ Fixed Findings (Resolved)**, and **↕️ Status Changed**.

---

## Tab 9: `🛠️ Checks & System Guardrails` (`#tab-catalog`)

Switch between 4 specialized sub-views:
1. **📚 Browse Catalog (`#catalog-browse-view`)**: Filter all **86 built-in checks** by 14 category pills or search text (`#catalog-search-input`).
2. **🎯 CVE Coverage Audit (`#catalog-cve-coverage-view`)**: Powered by `ui/components/cve-coverage.js`. Displays KPI cards across **132 curated CVE advisories** (including 36 Django advisories with 33 across Feb–Dec 2026), ecosystem breakdown, status (`All` / `Missing` / `Partial` / `Covered`) and `?tech=` filters, external CVE database confirmation (`OSV.dev`, `NVD 2.0`, `GitHub GHSA`, `CISA KEV` via `POST /api/cves/confirm-db`), custom JSON advisory catalog upload (`POST /api/cves/audit`), and **11 Tri-State CVE Labs** (`GET /api/cves/labs`, `POST /api/cves/labs/run`).
3. **✨ New Check Builder (`#catalog-builder-view`)**: Interactive scaffolder (`POST /api/checks/scaffold`) that validates IDs (`/^[a-z0-9-]{2,40}$/`), previews generated ESM check + unit test code, and writes `checks/<id>.js` and `tests/checks/<id>.test.js`.
4. **🛡️ System Guardrails & Multi-LLM Pool (`#catalog-guardrails-view`)**: Powered by `ui/components/system-guardrails.js`. Manage Multi-LLM Pool profiles (`gemini`, `anthropic`, `openai`, `openai-responses`, `ollama`), inspect/reset circuit breakers, configure **Target Noise Governor** (`off`, `quiet`, `balanced`, `aggressive`) with per-host telemetry, edit **Scope/Deny Asset Gate** rules, and test the **8-Question Closed-World JEV Risk Evaluator**.

---

## Tab 10: `🏢 DevSecOps & Enterprise` (`#tab-enterprise-suite`)

![Tab 10 DevSecOps and Enterprise P0-P3 Suite](media/08-enterprise-p0-p3-suite.gif)

> 🎥 **HD Video:** [Play `08-enterprise-p0-p3-suite.mp4`](media/08-enterprise-p0-p3-suite.mp4)

Built with dark-theme cards matching `ui/styles.css`, accessible WAI-ARIA roving `tabindex` keyboard controls, and zero inline styles, **Tab 10** provides a unified DevSecOps & Enterprise AppSec control plane organized into 5 operator sub-tabs (without a competitor comparison table in the UI; run `node bin/cli.js --cve-lab` if you need the internal CLI benchmark matrix):

### 1. `🧪 CVE Verification Labs` (`#es-subpanel-labs`)
- **KPI Summary Cards**: Displays catalog depth (**132 CVEs**, **36 Django / 33 2026**), **11 Tri-State Labs**, and **86 Checks** verified with S1 PoE L3 receipts.
- **1-Click Tri-State CVE Lab Verification (`GET /api/cves/labs`, `POST /api/cves/labs/run`)**: Inspect container security hardening (`127.0.0.1`, `cap_drop:ALL`, `non-root`) across all **11 Tri-State Labs** and run all 33 personas (`vulnerable`, `patched`, `fp_trap`) live to view precision, false-positive rate (`0%`), Confusion Matrix rows, and S1 PoE L3 verbatim receipt verification.

### 2. `🕸️ SPA & OAST Discovery` (`#es-subpanel-p0-discovery`)

![OAST Blind Callback Generator, Self-Test and Live Telemetry](media/02-oast-blind-callbacks.gif)

> 🎥 **HD Video:** [Play `02-oast-blind-callbacks.mp4`](media/02-oast-blind-callbacks.mp4) · 📖 [OAST Blind Callback Guide](oast-blind-callbacks.md)

- **1-Click Scan Configuration Jump**: Explains Headless/Static SPA crawling (`#opt-spa-crawl`) and multi-protocol blind OAST verification (`#opt-oast-mode` defaulting to smart `auto`, plus `off`, `local-http`, `local-dns-http`, `interactsh`, and `remote-relay` via `#opt-oast-relay`), with a **🚀 Configure SPA & OAST in New Scan** shortcut directly into Tab 1 **`⚙️ Advanced Options`**.
- **📡 Local OAST Callback Generator & Live Inspector (`#es-oast-workbench-card`)**: Interactive tenant-isolated OAST workbench powered by `/api/oast/workbench/*` (`status`, `start`, `probe`, `self-test`, `stop`) letting operators **`Start Local Listener`** (loopback-only `127.0.0.1`), **`Generate Callback URL`** + **`Copy URL`**, **`Run Loopback Self-Test`** (verifying `200` genuine ack vs. `403` spoof rejection with zero SSRF), **`Refresh Hits`**, and **`Stop Listener`**. See [📡 OAST Blind Callback Guide](oast-blind-callbacks.md).

### 3. `📦 SBOM & CI Gate` (`#es-subpanel-p1-sbom-ci`)
- **CycloneDX SBOM + DAST Reachability Correlator (`POST /api/sbom/correlate`)**: Paste or upload (`<= 2 MiB`) an inline CycloneDX JSON SBOM (`cyclonedx`) or load the built-in sample alongside observed DAST stacks to score CVEs across 4 reachability tiers (`REACHABLE_CONFIRMED`, `INSTALLED_EXPOSED`, `INSTALLED_UNVERIFIED_EXPOSURE`, `POTENTIAL_RANGE`). *(For security, the HTTP API requires inline JSON rather than server filesystem paths; use CLI `--repo <path>` for local repository scanning.)*
- **CI Baseline Diff & PR Comment Gate (`POST /api/ci/diff`)**: Click **📥 Load From Latest Scan** to automatically fetch your latest scan into `#es-ci-current` and previous scan into `#es-ci-baseline` (via `GET /api/history` $\rightarrow$ `GET /api/history/:id`), or paste JSON / load a sample diff. Active **Findings Triage** suppressions (`accepted_risk` / `false_positive`) are automatically honored by `POST /api/ci/diff`, while expired exceptions automatically re-block. Preview the gate verdict (`PASS`/`FAIL`), suppressed/expired pill counts, and copy-pasteable Markdown PR comment.

### 4. `🧩 YAML Templates & Issue Sync` (`#es-subpanel-p2-templates-sync`)
- **Nuclei-v3 Safe YAML Template Runner (`POST /api/templates/run`)**: Pick one of the 7 curated `templates/*.yaml` checks or paste any safe HTTP YAML template, enter a `targetUrl`, and execute it live under SSRF, ReDoS, and dangerous-key (`code`, `file`, `javascript`, `headless`, `exec`, `shell`, etc.) guardrails with S1 verbatim evidence extraction.
- **Bidirectional Issue Tracker Sync (`POST /api/issues/sync`)**: Click **📥 Load From Latest Scan** to populate `#es-issue-findings` with actionable (`VULNERABLE`/`SUSPICIOUS`) findings from your latest history scan, pick `github`, `jira`, or `linear`, keep **Dry-Run Preview Mode** (`dryRun: true`) enabled by default, and inspect planned `created`, `updated`, `closed`, and `unchanged` actions (tracker token inputs use `autocomplete="off"` and clear immediately on submit).

### 5. `🔐 Enterprise Ops` (`#es-subpanel-p3-enterprise`)
- **👤 Multi-Tenant RBAC Principal & Session (`POST /api/auth/login`, `GET /api/auth/me`)**: View current authentication mode (`local-single-user` vs. `multi-tenant` when `SECSCAN_AUTH_ENABLED=1`), active `tenantId`, `userId`, and RBAC `role` (`admin`, `analyst`, `viewer`, `runner`), or sign in with an in-memory bearer token (never stored in Web Storage).
- **🗝️ AES-256-GCM Secret Vault & Zero-Downtime Key Rotation (`GET|POST|DELETE /api/vault/secrets`, `GET /api/vault/status`, `POST /api/vault/reencrypt`)**:
  - **Live Key Rotation Status Bar**: Displays `Active Key ID`, `Previous Keys Loaded`, `Vault Secrets (Current / Stale)`, `Encrypted System Variables (Current / Stale)`, and a semantic readiness badge (`✅ Ready to Retire Previous Keys` vs. `⚠️ Stale Keys Need Re-Encryption`).
  - **1-Click Re-Encryption & Audit**: View per-secret `Key ID` and `Rotation Status` (`Current` / `Needs Rotation`), click **🔁 Re-Encrypt All Under Current Key** to rotate both `vault.enc.json` and `system-variables.json` secrets under `SECSCAN_VAULT_KEY`, and follow the built-in 3-step `.env` + `docker-compose.yml` (`SECSCAN_VAULT_PREVIOUS_KEYS`) rotation guide.
- **🏷️ Findings Triage & Risk Acceptance Manager (`GET|POST|DELETE /api/findings/triage`)**: Persist tenant-isolated triage rules (`open`, `in_progress`, `accepted_risk`, `false_positive`, `fixed`) by Fingerprint or Check ID + Target URL, require justification reasons for suppressions, attach optional UTC expiry timestamps (which automatically re-activate findings upon expiration), and review active/expired rules synchronized with CI PR Gates and Executive Board Reports.
- **🛰️ Outbound VPC Runner Fleet & Job Queue (`POST /api/runners/register`, `GET /api/runners`, `POST|GET /api/runners/jobs`)**: Monitor outbound HMAC-signed VPC runner heartbeats (`lastSeenAt`) and enqueue private-network scan jobs without opening inbound firewall ports.
- **🌍 EASM Attack Surface Drift Monitor (`POST /api/easm/diff`)**: Compare `currentInventory` against `baselineInventory` (or latest tenant snapshot) to surface added/removed hosts, newly exposed ports, TLS issuer/expiry changes, and risk score delta.
- **📊 Executive Board & Compliance Report (`GET|POST /api/reports/executive?format=html`)**: View live executive grade, risk score trend, SLA compliance (`CRITICAL` 3d / `HIGH` 7d / `MEDIUM` 30d / `LOW` 90d), MTTR, `Accepted Risk` / `False Positive Suppressed` pills when present, and 5-framework readiness (`PCI-DSS v4.0`, `ISO 27001:2022`, `SOC 2`, `HIPAA`, `NIST SP 800-53`), or open the printable `/web-standards` HTML/PDF Board Report in one click.

---

## Tab 11: `📚 Docs & Guides` (`#tab-docs-guides` & `/docs`)

Built right into the Web UI and available at standalone **`http://127.0.0.1:4321/docs`**, **Tab 11** provides a comprehensive interactive documentation portal featuring:
- **9 Separate Per-Functionality Guides**: Fully integrated documentation covering all core workflows, OAST, authentication/LSR, CLI/API reference, and enterprise suites.
- **HD MP4 ↔ Animated GIF Video Switcher**: Instant toggle between high-definition `.mp4` videos and animated `.gif` walkthroughs for every guide.
- **Interactive Follow-Along Checklists**: Checkable step-by-step progress items for each workflow.
- **Live Search & Category Filters**: Real-time filtering across all guides and topics.
- **Copy-Paste CLI & API Recipes**: Ready-to-use curl and CLI commands for every feature.
- **1-Click "Try It Now" Deep Jumps**: Direct action buttons that jump immediately into the corresponding live scanner tabs (e.g. New Scan, OAST Workbench, DevSecOps Suite).
