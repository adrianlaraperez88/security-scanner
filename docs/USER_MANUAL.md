# 📘 Security Scanner v2.8 — User Manual

Welcome to the **Security Scanner v2.8** User Manual. This guide covers day-to-day operator workflows across the **10-Tab Web UI**, CLI, and REST API (**86 checks**, **132 curated CVEs**), including **Saved Target Systems, 1-Click Configuration Cloner, Scheduled Fix Verification (`Verify Open Issues Only`)**, and the **P0–P3 Enterprise AppSec & Executive Reporting Suite**.

---

## 1. Quick Overview of Core Workflows

1. **Launch Web UI**: `npm run ui` (or `secscan --ui --port 4321`) and open `http://127.0.0.1:4321`.
2. **Configure Authentication (Optional)**: Use the **Top Auth Token Bar** (`#top-auth-token-bar`) or **Tab 4: `🔐 Login & LSR Studio`** (`#tab-login-lsr`) to record `.lsr` multi-step/TOTP login sequences, bind **System Variables (`{{VAR:name}}`)**, and harvest Bearer JWTs / session cookies.
3. **Save, Clone & Schedule Target Systems**: Persist your full target setup (URL, environment, profile, `.lsr` login sequence, headers, and recurring schedule) in **Tab 3: `🗓️ Saved Scans`** (`#tab-saved-scans`) so you can re-verify fixes in seconds or clone configurations across environments.
4. **Inspect Results, Verify Fixes & Generate Board Reports**: Review graded findings, discovered menus/forms & RBAC/BFLA matrix, S1 verbatim evidence receipts, run fast delta fix verification scans, and export **Executive Posture & SLA Reports** from **Tab 10: `🏢 Enterprise & P0–P3 Suite`** (`#tab-enterprise-suite`).

### 🎬 Interactive Visual Walkthroughs (GIFs & Videos)

> 🖼️ **Full Feature Gallery:** Browse all 9 per-functionality GIF & HD MP4 demos in [**🎬 Interactive Visual Guides & Video Gallery**](interactive-visual-guides.md).

#### Saved Target Systems, 1-Click Clone, Schedules & Verify Open Issues

![Saved Target Systems, 1-Click Clone, Schedules and Verify Open Issues](media/04-saved-scans-and-schedules.gif)

> 🎥 **HD Video:** [Play `04-saved-scans-and-schedules.mp4`](media/04-saved-scans-and-schedules.mp4)

#### OAST Blind Callback Generator, Loopback Self-Test & Live Telemetry

![OAST Blind Callback Generator, Loopback Self-Test and Live Telemetry](media/02-oast-blind-callbacks.gif)

> 🎥 **HD Video:** [Play `02-oast-blind-callbacks.mp4`](media/02-oast-blind-callbacks.mp4) · 📖 [Read the full OAST Blind Callback Guide](oast-blind-callbacks.md)

#### DevSecOps & Enterprise P0–P3 Suite (11 Tri-State Labs, SBOM/CI Gate, RBAC & Board Reports)

![DevSecOps and Enterprise P0-P3 Suite](media/08-enterprise-p0-p3-suite.gif)

> 🎥 **HD Video:** [Play `08-enterprise-p0-p3-suite.mp4`](media/08-enterprise-p0-p3-suite.mp4)

#### CLI Live OAST Verification & Anti-Spoofing Demo

![CLI OAST Blind Callback Demo](media/cli-oast-demo.gif)

> 🎥 **HD Video:** [Play `cli-oast-demo.mp4`](media/cli-oast-demo.mp4)

---

## 2. Saved Target Systems, 1-Click Configuration Cloner & Scheduled Fix Verification

Instead of re-entering a target URL, scan profile, crawl depth, custom headers, and `.lsr` login sequence every time a developer deploys a patch, save the target as a **Target System** (`core/target-systems.js`).

### 2.1 Ad-Hoc Scanning vs. `💾 Save Scan & Schedule` (`#tab-new-scan` & `#save-scan-schedule-modal`)

In **Tab 1 (`🚀 New Scan`)**, you have two clean workflows:

- **Ad-Hoc Scan (Run Without Saving)**: Enter your Target URL, pick a preset/auth option, and click **`🚀 Start Security Scan`** (`#btn-start-scan`) to run immediately without creating a persistent Saved Scan.
- **Optional Quick Saved Scan Loader (`#target-systems-quick-bar`)**:
  - **Saved Scan Selector (`#target-system-select`)**: Pick any saved scan (`Name [environment] — URL (N open issues)`) to populate the form, or keep `-- Ad-Hoc Scan (Run without saving, or pick a Saved Scan to load...) --`.
  - **`🎯 Verify Open Issues Only` (`#btn-run-target-system-fixes`)** & **`📋 Clone & Tweak` (`#btn-clone-target-system`)**: Appear automatically on the quick bar when a Saved Scan is loaded. **`🎯 Verify Open Issues Only`** runs **only** the `unfixedCheckIds` (`VULNERABLE` or `SUSPICIOUS`) from the last scan (falling back to `full_profile` if none are tracked yet).
  - **`🗓️ View Saved Scans` (`#btn-toggle-target-systems-manager`)**: Switches directly to the dedicated **`🗓️ Saved Scans`** tab (`#tab-saved-scans`).
- **`💾 Save Scan & Schedule` (`#btn-open-save-scan-modal` → `#save-scan-schedule-modal`)**:
  - Clicking **`💾 Save Scan & Schedule`** (next to `🚀 Start Security Scan`, or **`💾 Save as Target System`** in Scan Results) opens the **Save Configured Scan & Schedule Modal** (`#save-scan-schedule-modal`).
  - Review the live summary (`#save-scan-modal-summary`: Target URL, Preset/Depth/Noise, and `.lsr` Auth sequence), set **Saved Scan / Target Name** (`#target-system-name`) and **Environment** (`#target-system-env`: `production`, `staging`, `development`, `qa`), and optionally attach a **Recurring Schedule** (`#save-scan-modal-schedule-interval`: `manual`, `hourly`, `every_6h`, `daily`, `weekly`) and **Scheduled / Re-Run Mode** (`#save-scan-modal-schedule-mode`: `open_issues_only` or `full_profile`).
  - Click **`💾 Save Scan Configuration`** (`#btn-save-target-system`) to save for later, or **`💾🚀 Save & Run Scan Now`** (`#btn-save-and-run-target-system`) to save and immediately start a full-profile scan.

### 2.2 Dedicated `🗓️ Saved Scans` Tab (`#tab-saved-scans` & `#target-systems-manager-card`)

Open the dedicated **`🗓️ Saved Scans`** tab (`#tab-saved-scans`, badge `#saved-scans-tab-badge`) to manage all saved targets, clones, recurring schedules, and 1-click **`🎯 Verify Open Issues Only`** delta re-runs in one place.

Each saved card in `#target-systems-list` displays:
- **Environment & Profile Badges**: e.g., `PRODUCTION`, `STAGING`, `smart`, and linked `.lsr` sequence badge.
- **Schedule Status Pill**: `🗓️ hourly | every_6h | daily | weekly · Open Issues Only | Full Profile · Next: <timestamp>` or `⏸️ Manual`.
- **Delta Tracking & Open Issues**: Last security grade, count of tracked open check IDs (`🎯 N Open Check(s): headers, cors, ...`), and newly resolved checks (`🎉 N Fixed in Last Run!`) or `✅ All Verified Fixed (0 Open Issues)`.
- **Card Actions**:
  - **`🎯 Verify Open Issues Only`**: Switches to `🚀 New Scan` and launches a targeted delta scan against tracked unfixed checks.
  - **`🚀 Run Full Profile`**: Switches to `🚀 New Scan` and runs the complete configured scan profile.
  - **`📥 Load in Form`**: Loads the saved scan configuration into `🚀 New Scan` (`#tab-new-scan`).
  - **`📋 Clone & Tweak`**: Clones the system via `POST /api/target-systems/:id/clone` and opens the `#target-system-editor-panel` inside `🗓️ Saved Scans` pre-filled with the clone.
  - **`✏️ Schedule / Edit`**: Opens `#target-system-editor-panel` to configure system fields, linked `.lsr` sequence (`#ts-edit-lsr`), pinned check IDs (`#ts-edit-checks`), recurring schedule interval (`#ts-edit-schedule-interval`), and scheduled run mode (`#ts-edit-schedule-mode`).
  - **`🗑️ Delete`**: Removes the saved Target System.
- Click **`🚀 Configure New Scan`** (`#btn-saved-scans-goto-new-scan`) to jump back to `🚀 New Scan`.

### 2.3 How Delta Fix Verification Works

1. Run a **Full Profile** scan linked to a Target System (`targetSystemId` is automatically attached when a Target System is active in the form or launched from the manager).
2. On completion, `mergeDeltaScanSummary()` extracts all `VULNERABLE` and `SUSPICIOUS` check IDs into `lastScanSummary.unfixedCheckIds`.
3. After deploying a fix, click **`🎯 Verify Open Issues Only`** (`mode: "open_issues_only"`) from either the **Top Quick Bar** (`#btn-run-target-system-fixes`), the **Target Systems Manager** (`data-ts-action="run-fixes"`), or the **Scan Results Quick-Jump Bar** (`#btn-results-verify-open-issues`).
4. The scanner executes only `unfixedCheckIds` (plus any pinned `checks`). Checks that now pass (`SAFE` / `INFO`) are removed from `unfixedCheckIds` and recorded in `fixedInLastRunCheckIds` (`fixedInLastRunCount`), while any remaining vulnerable checks stay in `unfixedCheckIds` until the system reaches `0 Open Issues` (`✅ All Verified Fixed`).

### 2.4 How the Built-In Recurring Schedule Engine Works (`runDueScheduledTargetSystems`)

While the Web UI / API server (`npm run ui` or `docker compose up`) is running, `core/server.js` runs an automatic background scheduler loop (`runDueScheduledTargetSystems()`, polling every `15 seconds` via an `.unref()`'d timer):

1. **Supported Intervals (`schedule.interval`)**:
   - **`manual`** (`0` min — disabled; triggered only when you click Run)
   - **`hourly`** (`60` min — runs every hour)
   - **`every_6h`** (`360` min — runs every 6 hours)
   - **`daily`** (`1440` min — runs every 24 hours)
   - **`weekly`** (`10080` min — runs every 7 days)
   - **`custom`** (`schedule.intervalMinutes`, from `1` to `43200` minutes)
2. **Supported Scheduled Run Modes (`schedule.mode`)**:
   - **`open_issues_only` (*Recommended Default — Fast Delta Fix Check*)**:
     - Runs **only** the open `unfixedCheckIds` (`VULNERABLE` or `SUSPICIOUS`) from the last scan (or pinned `checks`) to verify whether open issues have been remediated without running all 86 checks.
     - If a newly created Target System has never been scanned yet (`unfixedCheckIds` is empty and no pinned `checks` are set), the first scheduled run automatically falls back to `full_profile` (`fallbackToFullProfile: true`) to establish the baseline open findings.
   - **`full_profile` (*Full Profile Scan*)**:
     - Runs the entire configured scan profile (`smart`, `full`, `api`, `cms`, `laravel`, `yii`, etc.) on every scheduled cycle to detect both regressions and newly introduced vulnerabilities.
3. **Authenticated Scheduled Runs (`.lsr` Login Sequences)**:
   - If the Target System has a linked `sequenceId` (configured in **🔐 Login & LSR Studio** or the Target System Editor `#ts-edit-lsr`), every scheduled run automatically replays the `.lsr` sequence (including `{{VAR:name}}` System Variables, `{{SECRET:name}}` secrets, and live RFC 6238 TOTP MFA codes), harvests fresh session cookies and Bearer JWTs, and scans post-login pages, menus, and submenus.
4. **Concurrency & Re-Entrancy Protection**:
   - Before launching a due scan (`Date.parse(sys.schedule.nextRunAt) <= Date.now()`), the scheduler checks the active scan concurrency cap (`< 3` concurrent running jobs).
   - It synchronously advances `schedule.lastTriggeredAt` and computes the next `schedule.nextRunAt = computeNextScheduleRunAt(sys.schedule, now)` **before** starting the scan job, preventing duplicate job storms and persisting the updated schedule + scan summary to `.secscan-history/target-systems.json`.
   - When you **Clone** a Target System (`📋 Clone & Tweak`), `schedule.enabled` defaults to `false` (`manual`) on the new clone so it never triggers background scans until you finish editing the cloned URL and explicitly enable its schedule.

---

## 3. Target Systems REST API Reference (`core/server.js`)

All endpoints require local `Host`/`Origin` validation and return JSON. Sensitive `authHeader` and `customHeaders` values (`Authorization`, `Cookie`, `X-Api-Key`, `Proxy-Authorization`) are redacted (`[REDACTED]`) in responses.

| Method & Path | Description | Request Body Highlights |
|---|---|---|
| `GET /api/target-systems` | List all saved Target Systems (`{ systems }`) | — |
| `POST /api/target-systems` | Create and validate a new Target System (`201`) | `{ name, environment, targetUrl, profile, sequenceId, checks, allowPrivate, schedule: { enabled, interval, mode } }` |
| `GET /api/target-systems/:id` | Fetch a single saved Target System (`{ system }`) | — |
| `PUT /api/target-systems/:id` | Update a Target System's config or schedule (`200`) | Partial or full Target System fields (`[REDACTED]` preserves existing secret headers) |
| `DELETE /api/target-systems/:id` | Delete a saved Target System (`{ deleted: true, id }`) | — |
| `POST /api/target-systems/:id/clone` | Clone a Target System with optional overrides (`201`) | Optional `{ name, environment, targetUrl, schedule, ... }` |
| `POST /api/target-systems/:id/run` | Launch an immediate scan for the Target System (`202`) | `{ mode: "open_issues_only" \| "full_profile", checks?: string[] }` — returns `{ scanId, mode, checks, checksCount, fallbackToFullProfile, targets }` |

### Example: Clone & Verify Open Issues via `curl`

```bash
# 1. List saved Target Systems
curl -s http://127.0.0.1:4321/api/target-systems

# 2. Clone a production system into staging with a new URL
curl -s -X POST http://127.0.0.1:4321/api/target-systems/<id>/clone \
  -H "Content-Type: application/json" \
  -d '{"name":"App Staging","environment":"staging","targetUrl":"https://staging.example.com"}'

# 3. Run fast delta fix verification (open issues only)
curl -s -X POST http://127.0.0.1:4321/api/target-systems/<id>/run \
  -H "Content-Type: application/json" \
  -d '{"mode":"open_issues_only"}'
```

---

## 4. Compare Our CVEs vs. External DB (`Click & Check` or Automated Cron)

In **Tab 9 (`🛠️ Checks & System Guardrails`) → `🎯 CVE vs DB & Coverage Audit`** (`#cve-db-compare-cron-card` in `ui/components/cve-coverage.js`), you can verify at any time whether our built-in CVE catalog (`KNOWN_CVE_ADVISORIES`, **132** advisories) and check modules (`checks/*.js`, **86** checks) are missing any advisories from external CVE databases (**OSV.dev**, **CISA KEV**, **NIST NVD 2.0**, or **GitHub GHSA**):

1. **⚡ Click & Check vs DB Now (`#btn-cve-db-check-now` / `POST /api/cves/db-sync/run`)**:
   - Select your External CVE DB (`osv`, `cisa-kev`, `nvd`, `ghsa`, or `custom`) and optional Tech Stack / `package@version` filter, then click **`⚡ Click & Check vs DB Now`**.
   - Displays an immediate verdict banner (`[data-role="cve-db-verdict-container"]`):
     - **`✅ UP TO DATE — 0 Missing CVEs`** when every compared external DB advisory is covered by our scanner.
     - **`🚨 MISSING CVEs DETECTED: N Missing in <DB>`** when external DB advisories are missing check coverage or are newly published (`NEW IN DB`), complete with 1-click **`➕ Scaffold Check`** buttons and **`🔍 Show All Missing CVE(s) in Table`**.
2. **🗓️ Automated Cron Schedule (`#cve-cron-interval-select` / `PUT /api/cves/db-sync/schedule`)**:
   - Choose **`⏱️ Cron: Hourly`**, **`🕕 Cron: Every 6 Hours`**, **`📅 Cron: Daily`**, or **`🗓️ Cron: Weekly`** (or `⏸️ Manual Only`) and click **`🗓️ Save Cron Schedule`**.
   - The server's background cron loop (`runDueCveDbSyncSchedule()` in `core/server.js`) automatically runs the comparison when `nextRunAt` is due and persists the state and latest missing-CVE report to `.secscan-history/cve-db-sync.json`.

| Method & Path | Description |
|---|---|
| `GET /api/cves/db-sync` | Get current CVE DB cron schedule, `inFlight` status, and `lastComparison` verdict (`hasMissingCves`, `missingCount`, `missingCves`) |
| `PUT\|POST /api/cves/db-sync/schedule` | Configure or disable the recurring CVE DB comparison cron (`{ enabled, interval, provider, techTags, packages, dbUrl }`) |
| `POST /api/cves/db-sync/run` | Trigger an immediate on-demand CVE vs. External DB comparison (`{ provider, techTags, packages, dbUrl }`) |

---

## 5. Enterprise P0–P3 Workflows & Executive HTML/PDF Board Reports

Open **Tab 10 (`🏢 Enterprise & P0–P3 Suite`, `#tab-enterprise-suite`)** in the Web UI—or invoke the corresponding CLI flags—to run full DevSecOps & Enterprise AppSec workflows:

1. **P0 — SPA Discovery & Multi-Protocol OAST**:
   - In **Tab 1 → `⚙️ Advanced Options`**, toggle **`#opt-spa-crawl`** (`--spa`) to discover client-side routes, JS bundle endpoints, GraphQL operations, and DOM XSS sinks, and configure **`#opt-oast-mode`** (`auto` default, `off`, `local-http`, `local-dns-http`, `interactsh`, `remote-relay`) + **`#opt-oast-relay`** (`--oast-mode`, `--oast-relay`) for blind SSRF/XXE callbacks. See [📡 OAST Blind Callback Mode Guide](oast-blind-callbacks.md).
2. **P1 — Code/SBOM Reachability & CI PR Gate**:
   - Use **`--repo <path> --sbom <file>`** in CLI (or `POST /api/sbom/correlate` in Tab 10) to match package/SBOM CVEs against DAST reachability tiers (`REACHABLE_CONFIRMED` through `POTENTIAL_RANGE`).
   - Use **`--baseline <file> --fail-on-new <severity> --pr-comment <file>`** in CI pipelines (or `POST /api/ci/diff` in Tab 10) to gate pull requests only on newly introduced regressions.
3. **P2 — Safe Nuclei-v3 YAML Templates, Advisory Sync & Issue Tracker Reconciliation**:
   - Run declarative HTTP YAML templates (`--templates ./templates`, or `POST /api/templates/run` in Tab 10), keep `.secscan-history/advisory-cache.json` fresh with `--sync-advisories osv,cisa-kev`, and reconcile findings to Jira, Linear, or GitHub Issues (`--sync-issues <provider> --dry-run` or Tab 10 Dry-Run Sync).
4. **P3 — Multi-Tenant RBAC, Secret Vault, VPC Runners, EASM Drift & Executive Board Report**:
   - Enable `SECSCAN_AUTH_ENABLED=1` and `SECSCAN_VAULT_KEY` for `admin`/`analyst`/`viewer`/`runner` RBAC and AES-256-GCM encrypted secrets (`/api/vault/secrets`).
   - Deploy outbound `--runner-agent <brokerUrl>` workers inside private VPCs without opening inbound firewall ports, monitor external CT surface drift via `--easm <domain>`, and generate printable `/web-standards` **Executive Security Posture & SLA Reports** (`--executive-report report.html` or `GET /api/reports/executive?format=html` in Tab 10—print to PDF directly from the browser).

---

## 6. Related Guides

- [🎬 Interactive Visual Guides & Video Walkthrough Gallery](interactive-visual-guides.md)
- [📡 OAST Blind Callback Mode — Interactive Guide (GIFs, Videos & Recipes)](oast-blind-callbacks.md)
- [🔐 Authentication, Visual `.lsr` Recorder, System Variables, RBAC & Secret Vault](authentication-and-lsr.md)
- [🖥️ 10-Tab Web UI Dashboard, Menus & Workbenches](web-ui-guide.md)
- [📦 Runtime SCA, CycloneDX SBOM, 86-Check Catalog, 132 CVEs & 11 Tri-State Labs](runtime-sca-and-cve-audits.md)
- [🌐 Origin IP Discovery, Pinned `--source-ip`, VPC Runners, EASM & OAST](network-origin-ip-and-devices.md)
- [🧰 CLI Flags, `.secscanrc` & Complete REST API Reference](cli-and-api-reference.md)
