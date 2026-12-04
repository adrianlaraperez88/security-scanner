# 🎬 Security Scanner v2.8 — Interactive Step-by-Step Visual Guides (1 GIF + 1 HD MP4 per Functionality)

Every major workflow in **Security Scanner v2.8** has its own **animated, cursor-guided step-by-step tutorial** (both a GitHub-embeddable `.gif` and a smooth 15 FPS HD `.mp4` video) with a non-overlapping top **Step Progress Bar** (`STEP X / N`), live typing, click ripples, and matching **Follow-Along Steps** below.

> **Start the Web UI first:** Run `npm run ui` (or `secscan --ui --port 4321`) and open `http://127.0.0.1:4321`.
> 
> > [!TIP]
> > You can also explore all 9 interactive video/GIF guides with checkable progress steps and 1-click **"Try It Now"** buttons directly inside the scanner via **Tab 11 (`📚 Docs & Guides`)** or at standalone **`http://127.0.0.1:4321/docs`** (e.g. `http://127.0.0.1:4321/docs#oast-blind-callbacks`).

---

## 📋 Quick Feature Index

| # | Functionality | Animated GIF | HD MP4 Video | Detailed Reference |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **New Scan, Tech Stack Detection & 22 Profiles** | [GIF](media/01-new-scan-and-profiles.gif) | [MP4](media/01-new-scan-and-profiles.mp4) | [Web UI Guide — Tab 1](web-ui-guide.md#tab-1--new-scan-tab-new-scan) |
| **2** | **OAST Blind Callback Generator, Self-Test & Live Monitor** | [GIF](media/02-oast-blind-callbacks.gif) | [MP4](media/02-oast-blind-callbacks.mp4) | [OAST Blind Callback Guide](oast-blind-callbacks.md) |
| **3** | **Scan Results, Runtime SCA, Menus/Forms & S1 Proof Drawer** | [GIF](media/03-scan-results-and-evidence.gif) | [MP4](media/03-scan-results-and-evidence.mp4) | [Web UI Guide — Tab 2](web-ui-guide.md#tab-2--scan-results--evidence-tab-scan-results) |
| **4** | **Saved Target Systems, 1-Click Clone & Recurring Schedules** | [GIF](media/04-saved-scans-and-schedules.gif) | [MP4](media/04-saved-scans-and-schedules.mp4) | [User Manual — Saved Scans](USER_MANUAL.md#2-saved-target-systems-1-click-configuration-cloner--scheduled-fix-verification) |
| **5** | **Visual `.lsr` Login Studio, System Vars & TOTP MFA** | [GIF](media/05-login-lsr-studio.gif) | [MP4](media/05-login-lsr-studio.mp4) | [Authentication & LSR Guide](authentication-and-lsr.md) |
| **6** | **Agent Tasks, Dual-Graph DSL & Burp-Class Traffic Replay** | [GIF](media/06-traffic-burp-workbench.gif) | [MP4](media/06-traffic-burp-workbench.mp4) | [Web UI Guide — Tabs 5–7](web-ui-guide.md) |
| **7** | **Past Scans Diff, 86 Checks, 132-CVE Audit & Guardrails** | [GIF](media/07-checks-cve-audit-guardrails.gif) | [MP4](media/07-checks-cve-audit-guardrails.mp4) | [Runtime SCA & CVE Audits](runtime-sca-and-cve-audits.md) |
| **8** | **Tab 10 DevSecOps & Enterprise P0–P3 Suite** | [GIF](media/08-enterprise-p0-p3-suite.gif) | [MP4](media/08-enterprise-p0-p3-suite.mp4) | [Web UI Guide — Tab 10](web-ui-guide.md#tab-10--devsecops--enterprise-tab-enterprise-suite) |
| **9** | **CLI OAST Blind Verification & Anti-Spoofing Demo** | [GIF](media/cli-oast-demo.gif) | [MP4](media/cli-oast-demo.mp4) | [CLI & API Reference](cli-and-api-reference.md) |

---

## 1. 🚀 New Scan, Tech Stack Detection & Smart Profiles (Tab 1)

![Tutorial 01 — New Scan, Tech Detection & Smart Profiles](media/01-new-scan-and-profiles.gif)

> 🎥 **HD Video (15 FPS):** [Play `01-new-scan-and-profiles.mp4`](media/01-new-scan-and-profiles.mp4)

**Follow Along Step by Step:**
1. **Enter URL:** Type your target URL (e.g., `http://127.0.0.1:3000` or `https://staging.example.com`) into **`#target-url`**.
2. **Allow Local (if internal/lab):** Check **`🏢 Allow Internal / Private Targets`** (`#allow-private-toggle`) when scanning localhost or authorized RFC1918 hosts.
3. **Detect Stack Safely:** Click **`🔎 Detect Tech Stack`** (`#detect-stack-btn`) to fingerprint frameworks, outdated Runtime SCA libraries, and SPA API routes before sending active payloads.
4. **Configure Advanced SPA / OAST:** Click **`⚙️ Advanced Options`** (`#btn-toggle-advanced`) to inspect **`--spa`** (`#opt-spa-crawl`) and **`OAST Blind Callback Mode`** (`#opt-oast-mode`, defaulting to `auto`).
5. **Launch Scan:** Choose a preset (`Smart` or `Quick`) and click **`🚀 Start Security Scan`** (`#btn-start-scan`).

---

## 2. 📡 OAST Blind Callback Generator, Self-Test & Live Monitor (Tabs 1, 2 & 10)

![Tutorial 02 — OAST Blind Callback Generator, Self-Test & Live Monitor](media/02-oast-blind-callbacks.gif)

> 🎥 **HD Video (15 FPS):** [Play `02-oast-blind-callbacks.mp4`](media/02-oast-blind-callbacks.mp4) · 📖 [Full OAST Guide](oast-blind-callbacks.md)

**Follow Along Step by Step:**
1. **Open the Workbench:** Click **Tab 10 (`🏢 DevSecOps & Enterprise`)** → click sub-tab **`🕸️ SPA & OAST Discovery`**.
2. **Start Local Listener:** Scroll to **`📡 Local OAST Callback Generator & Live Inspector`** and click **`▶️ Start Local Listener`** to spin up a loopback `http://127.0.0.1:<port>` HMAC callback server.
3. **Generate a Signed URL:** Type a label (e.g. `ssrf-surface`) and parameter (`url`), click **`🔑 Generate Callback URL`**, then click **`📋 Copy Callback URL`** to copy your signed `/oast/<tokenId>/<hmacSig>` probe.
4. **Verify Anti-Spoofing Live:** Click **`🧪 Run Loopback Self-Test`** — confirm **`✅ Valid HMAC → HTTP 200`** and **`🛡️ Spoofed HMAC → HTTP 403 Rejected`**, and inspect the live row inside **`📥 Verified Incoming Callbacks`**.
5. **Run Smart Auto OAST Scan:** Switch to **Tab 1 (`🚀 New Scan`)** with `OAST Blind Callback Mode = auto` and launch a scan against a local target — watch **`#live-oast-panel`** stream verified out-of-band hits in real time.
6. **Review Persisted Telemetry:** Open **Tab 2 (`📊 Scan Results & Evidence`)** and review **`#results-oast-card`** with all verified callback metadata.

---

## 3. 📊 Scan Results, Runtime SCA, Menus/Forms & S1 Proof Drawer (Tab 2)

![Tutorial 03 — Scan Results, Runtime SCA, Menus/Forms & S1 Evidence Drawer](media/03-scan-results-and-evidence.gif)

> 🎥 **HD Video (15 FPS):** [Play `03-scan-results-and-evidence.mp4`](media/03-scan-results-and-evidence.mp4) · 📖 [Runtime SCA & CVE Guide](runtime-sca-and-cve-audits.md)

**Follow Along Step by Step:**
1. **Open Results:** Click **Tab 2 (`📊 Scan Results & Evidence`)** to inspect your overall **Security Grade (A+ to F)** and Risk Score.
2. **Audit Outdated Libraries:** Scroll to **`📦 Runtime SCA Findings`** (`#results-runtime-sca-card`) to see detected client/server versions, highest CVSS, and recommended upgrade versions.
3. **Inspect Crawled Surface:** Review **`🧭 Discovered Menus, Submenus & Tested Forms`** (`#results-crawl-inventory-card`) along with RBAC / BFLA access status.
4. **Check OAST Hits:** Review the **`📡 OAST Blind Callback Telemetry`** card (`#results-oast-card`) for confirmed blind SSRF/XXE interactions.
5. **Verify Proof & Retest:** Click **`🧾 Receipts & Retest`** (`.btn-receipts-retest`) on any finding to open the S1 Evidence Drawer with redacted `curl` reproduction commands, bound HTTP snapshots, and **`1-Click Retest`**.

---

## 4. 🗓️ Saved Target Systems, 1-Click Clone & Recurring Schedules (Tab 3)

![Tutorial 04 — Saved Scans, 1-Click Clone & Recurring Schedules](media/04-saved-scans-and-schedules.gif)

> 🎥 **HD Video (15 FPS):** [Play `04-saved-scans-and-schedules.mp4`](media/04-saved-scans-and-schedules.mp4) · 📖 [User Manual — Saved Scans](USER_MANUAL.md#2-saved-target-systems-1-click-configuration-cloner--scheduled-fix-verification)

**Follow Along Step by Step:**
1. **Open Save Modal:** From **Tab 1 (`🚀 New Scan`)**, click **`💾 Save Scan & Schedule`** (`#btn-open-save-scan-modal`).
2. **Name & Attach Schedule:** Enter a name (e.g., `Local Demo App`), pick a recurring interval (`Daily`, `Every 6 Hours`, `Hourly`, `Weekly`), select **`Open Issues Only`** mode, and click **`💾 Save Scan Configuration`**.
3. **Manage Saved Systems:** Click **Tab 3 (`🗓️ Saved Scans`)** to view all saved cards, schedule badges, and tracked open check counts.
4. **Clone in 1 Click:** Click **`📋 Clone & Tweak`** to duplicate a configuration for staging/QA (schedules start safely paused on clones).
5. **Fast Fix Verification:** After patching a vulnerability, click **`🎯 Verify Open Issues Only`** to re-run *only* previously failing checks.

---

## 5. 🔐 Visual `.lsr` Login Studio, System Variables & TOTP MFA (Tab 4)

![Tutorial 05 — Visual .lsr Login Studio, System Variables & TOTP MFA](media/05-login-lsr-studio.gif)

> 🎥 **HD Video (15 FPS):** [Play `05-login-lsr-studio.mp4`](media/05-login-lsr-studio.mp4) · 📖 [Authentication & LSR Guide](authentication-and-lsr.md)

**Follow Along Step by Step:**
1. **Open Login Studio:** Click **Tab 4 (`🔐 Login & LSR Studio`)**.
2. **Load a Working Example:** Click **`⚡ Load Example`** (`#btn-load-example-lsr-inline`) to inspect a complete enterprise login & TOTP MFA sequence.
3. **Open the Visual Step Builder:** Click **`🎬 Visual Step Builder`** (`#btn-lsr-studio-open-visual-builder`) to open the interactive `.lsr` modal.
4. **Edit & Test Steps:** Configure `navigate`, `change_input` (with `{{VAR:name}}` / `{{SECRET:name}}`), `fill_otp` (RFC 6238 TOTP), `click_button`, and `extract_token`, then click **`✕ Close`** (`#btn-lsr-close`).
5. **Harvest Tokens on Tab 1:** Return to **Tab 1** and use the **Top Auth Token Bar** (`#top-auth-token-bar`) to harvest Bearer JWTs/cookies and verify cached local tokens.

---

## 6. 📡 Agent Tasks, Dual-Graph DSL & Burp-Class Traffic Replay (Tabs 5–7)

![Tutorial 06 — Agent Tasks, Dual-Graph Explorer & Burp-Class Traffic Replay](media/06-traffic-burp-workbench.gif)

> 🎥 **HD Video (15 FPS):** [Play `06-traffic-burp-workbench.mp4`](media/06-traffic-burp-workbench.mp4) · 📖 [Web UI Guide](web-ui-guide.md)

**Follow Along Step by Step:**
1. **Track Agent Tasks:** Click **Tab 5 (`🤖 Tasks & Sessions`)** to inspect active scan tasks and autonomous `--agent` planner-worker loops.
2. **Explore the Dual-Graph:** Click **Tab 6 (`🕸️ Dual-Graph Explorer`)** to inspect discovered nodes and query endpoints using the 19-field Asset DSL.
3. **Open Traffic & Replay:** Click **Tab 7 (`📡 Traffic & Replay`)** to browse every captured HTTP exchange.
4. **Inspect Side-by-Side Request & Response:** Click any exchange row (`.traffic-row`) on the left to inspect full headers and bodies side-by-side without horizontal clipping.
5. **Replay & Fuzz:** Click **`⚡ Replay Request`**, or switch to **Intruder `§`**, **Autorize Matrix**, **Decoder & Comparer**, **Rewrite Rules**, or **Export HAR 1.2**.

---

## 7. 🛠️ Past Scans Diff, 86 Checks Catalog, 132-CVE DB Audit & Guardrails (Tabs 8–9)

![Tutorial 07 — Past Scans Diff, 86 Checks, 132-CVE Audit & System Guardrails](media/07-checks-cve-audit-guardrails.gif)

> 🎥 **HD Video (15 FPS):** [Play `07-checks-cve-audit-guardrails.mp4`](media/07-checks-cve-audit-guardrails.mp4) · 📖 [Runtime SCA & CVE Audits](runtime-sca-and-cve-audits.md)

**Follow Along Step by Step:**
1. **Compare Past Scans:** Click **Tab 8 (`🕓 Past Scans & Compare`)** to view historical scans and diff baseline vs. current findings.
2. **Search All 86 Checks:** Click **Tab 9 (`🛠️ Checks & System Guardrails`)** and type a keyword (e.g., `ssrf`) into **`#catalog-search-input`** to filter checks live.
3. **Audit 132 CVEs vs. External DBs:** Click **`🎯 CVE Coverage Audit`** to run **`⚡ Click & Check vs DB Now`** against OSV.dev, CISA KEV, NVD, or GitHub GHSA, or save a recurring cron schedule.
4. **Configure Guardrails & LLMs:** Click **`🛡️ System Guardrails & Multi-LLM Pool`** to tune the Noise Governor, Scope/Deny rules, and Gemini/Anthropic/OpenAI/Ollama profiles.

---

## 8. 🏢 DevSecOps & Enterprise P0–P3 Suite (Tab 10)

![Tutorial 08 — Tab 10 DevSecOps & Enterprise P0–P3 Suite](media/08-enterprise-p0-p3-suite.gif)

> 🎥 **HD Video (15 FPS):** [Play `08-enterprise-p0-p3-suite.mp4`](media/08-enterprise-p0-p3-suite.mp4) · 📖 [Web UI Guide — Tab 10](web-ui-guide.md#tab-10--devsecops--enterprise-tab-enterprise-suite)

**Follow Along Step by Step:**
1. **Verify 11 Tri-State CVE Labs:** Open **Tab 10 (`🏢 DevSecOps & Enterprise`)** → click **`🧪 Run Tri-State CVE Lab Benchmark`** to verify `100%` precision and `0%` FPR across all `33` personas (`vulnerable` / `patched` / `fp_trap`).
2. **Correlate SBOM & Run CI Gate:** Click **`📦 SBOM & CI Gate`** → click **`Load Sample CycloneDX SBOM`** → click **`🔍 Correlate SBOM`** to score CVEs across DAST reachability tiers.
3. **Run YAML Templates & Issue Sync:** Click **`🧩 YAML Templates & Issue Sync`** to run safe Nuclei-v3 HTTP templates or preview Jira/Linear/GitHub dry-run issue reconciliation.
4. **Manage Enterprise Ops:** Click **`🔐 Enterprise Ops`** for Multi-Tenant RBAC, AES-256-GCM Secret Vault Key Rotation, Findings Triage & Risk Acceptance, VPC Runners, EASM Drift, and printable **Executive Board Reports**.

---

## 9. 🧰 CLI OAST Blind Verification & Anti-Spoofing Walkthrough

![CLI Tutorial — Live OAST Blind Verification & Anti-Spoofing](media/cli-oast-demo.gif)

> 🎥 **HD Video (15 FPS):** [Play `cli-oast-demo.mp4`](media/cli-oast-demo.mp4) · 📖 [CLI & API Reference](cli-and-api-reference.md)

**Follow Along Step by Step:**
1. **Run a Local Scan:** Execute `secscan http://127.0.0.1:3000 --allow-private --profile quick` — smart `auto` mode starts `local-http` automatically (`http://127.0.0.1:<port>`).
2. **Signed Probe Issuance:** `ssrf-surface` / `xxe-injection` inject a unique HMAC-SHA256 callback URL (`/oast/<tokenId>/<hmacSig>`, 5-min TTL).
3. **Constant-Time Verification:** When the target calls back out-of-band, `crypto.timingSafeEqual` verifies the signature and returns `HTTP 200 oast_ack_<tokenId>` (confirming Blind SSRF/XXE at 100% certainty).
4. **Anti-Spoofing & Public Targets:** Tampered signatures return `HTTP 403 {"verified":false}`; for internet-facing targets behind NAT/firewalls, run `SECSCAN_OAST_TOKEN="..." secscan https://app.example.com --oast-mode interactsh --oast-relay https://oast.example.com --html`.
