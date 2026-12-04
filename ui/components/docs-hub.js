/**
 * Security Scanner v2.8 — Interactive Documentation & Video Guides Hub
 * Zero external dependencies, XSS-safe DOM rendering, mobile-first & WCAG 2.2 AA.
 */

export const DOCS_CATEGORIES = [
  { id: 'all', label: 'All Guides', icon: '📚' },
  { id: 'scanning', label: 'Scanning & Results', icon: '🚀' },
  { id: 'oast', label: 'OAST Callbacks', icon: '📡' },
  { id: 'auth-replay', label: 'Auth & Traffic Replay', icon: '🔐' },
  { id: 'enterprise', label: 'Catalog & Enterprise', icon: '🏢' },
  { id: 'cli-api', label: 'CLI & REST API', icon: '🧰' }
];

export const DOCS_GUIDES = [
  {
    id: 'new-scan',
    number: 1,
    icon: '🚀',
    title: 'New Scan, Tech Stack Detection & 22 Profiles',
    shortTitle: 'New Scan & 22 Profiles',
    category: 'scanning',
    summary:
      'Launch guided web, API, SPA, or LAN device scans across 22 curated profiles with pre-scan technology fingerprinting, origin IP discovery, Noise Governor pacing, and live SSE progress streaming.',
    tabTarget: 'new-scan',
    subtabTarget: null,
    mp4Url: '/docs/media/01-new-scan-and-profiles.mp4',
    gifUrl: '/docs/media/01-new-scan-and-profiles.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Enter Target URL',
        detail:
          'Enter a public HTTPS/HTTP domain or bare IP. For authorized localhost or RFC1918 targets, enable Allow Internal / Private Targets (--allow-private).',
        selector: '#target-url'
      },
      {
        title: 'Detect Tech Stack Safely',
        detail:
          'Run passive fingerprinting before active probes to inspect detected frameworks, Runtime SCA libraries, and SPA API routes.',
        selector: '#detect-stack-btn'
      },
      {
        title: 'Discover Website Origin IP (Optional)',
        detail:
          'Query DNS, SPF, MX, subdomains, and origin headers behind Cloudflare, Fastly, or CloudFront to optionally pin --source-ip.',
        selector: '#get-real-ip-btn'
      },
      {
        title: 'Select Profile, SPA & OAST Options',
        detail:
          'Pick one of 22 profiles (smart, quick, api, laravel, wordpress, full, etc.) and open Advanced Options for --spa, --oast-mode, and custom headers.',
        selector: '#btn-toggle-advanced'
      },
      {
        title: 'Start Scan or Save Schedule',
        detail:
          'Click Start Security Scan for immediate live SSE telemetry, or Save Scan & Schedule to persist the configuration.',
        selector: '#btn-start-scan'
      }
    ],
    cliSnippets: [
      {
        label: 'Fingerprint Tech Stack Only (No Active Exploits)',
        lang: 'bash',
        code: 'secscan https://example.com --detect'
      },
      {
        label: 'Smart Auto-Detect Scan with SPA Crawler & Reports',
        lang: 'bash',
        code: 'secscan https://example.com --profile smart --spa --html --json'
      },
      {
        label: 'Authorized Local / LAN Target Quick Scan',
        lang: 'bash',
        code: 'secscan http://127.0.0.1:3000 --allow-private --profile quick'
      }
    ],
    apiEndpoints: [
      {
        method: 'POST',
        path: '/api/fingerprint',
        permission: 'scans:write',
        description: 'Detect technologies, Runtime SCA library versions, and matching check count without active attacks.'
      },
      {
        method: 'POST',
        path: '/api/real-ip',
        permission: 'scans:write',
        description: 'Discover candidate origin IPs behind CDNs/WAFs for direct --source-ip routing.'
      },
      {
        method: 'POST',
        path: '/api/scan',
        permission: 'scans:write',
        description: 'Enqueue a scan job (202 Accepted) returning scanId, oastMode, and oastResolvedMode.'
      },
      {
        method: 'GET',
        path: '/api/scan/:id/stream',
        permission: 'scans:read',
        description: 'Server-Sent Events stream delivering phase progress, check findings, oast_status, and oast_interaction events.'
      }
    ],
    parametersTable: [
      {
        name: 'profile',
        defaultVal: 'smart',
        description: '22 profiles: smart, quick, api, laravel, wordpress, php, yii, symfony, magento, drupal, codeigniter, node, python, spring, nginx, apache, ops, device, frontend, modern, cms, full.'
      },
      {
        name: 'maxDepth / --depth',
        defaultVal: '3',
        description: 'Maximum crawler discovery depth (0–5 in CLI; 1–5 in Web UI #adv-depth).'
      },
      {
        name: 'concurrency',
        defaultVal: '5',
        description: 'Parallel check/target workers (1–10 in #adv-concurrency).'
      },
      {
        name: 'timeout',
        defaultVal: '10000',
        description: 'Per-request HTTP timeout in milliseconds (5000–30000).'
      },
      {
        name: 'noiseProfile',
        defaultVal: 'balanced',
        description: 'Target Noise Governor pacing profile: off, quiet, balanced, or aggressive.'
      },
      {
        name: 'allowPrivate',
        defaultVal: 'false',
        description: 'Permit localhost and RFC1918 internal targets; cloud metadata IPs (169.254.169.254) stay blocked.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'HTTP 403 Private / SSRF target blocked',
        cause: 'Target resolves to loopback or RFC1918 without --allow-private, or targets a cloud metadata host.',
        fix: 'Check #allow-private-toggle (--allow-private) for authorized internal targets; cloud metadata hosts cannot be bypassed.'
      },
      {
        symptom: 'HTTP 400 Invalid URL or custom header',
        cause: 'Malformed target URL or invalid Name: Value format in #custom-headers-input.',
        fix: 'Use a valid http:// or https:// URL and one "Header-Name: Value" pair per line.'
      },
      {
        symptom: 'HTTP 429 Concurrent scan limit reached',
        cause: 'Maximum concurrent scan jobs are already running on the server.',
        fix: 'Wait for active jobs in Tab 5 (#tab-tasks-sessions) to finish before starting a new scan.'
      }
    ]
  },
  {
    id: 'oast-blind-callbacks',
    number: 2,
    icon: '📡',
    title: 'OAST Blind Callback Mode & Local Generator Workbench',
    shortTitle: 'OAST Blind Callbacks',
    category: 'oast',
    summary:
      'Verify blind SSRF and blind XXE with cryptographically signed HMAC-SHA256 callbacks across 6 OAST modes (auto default, off, local-http, local-dns-http, interactsh, remote-relay), real-time Tab 1 telemetry, Tab 2 persisted summaries, and the Tab 10 tenant-isolated OAST Workbench.',
    tabTarget: 'enterprise-suite',
    subtabTarget: 'p0-discovery',
    mp4Url: '/docs/media/02-oast-blind-callbacks.mp4',
    gifUrl: '/docs/media/02-oast-blind-callbacks.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Open Tab 10 SPA & OAST Discovery',
        detail:
          'Navigate to Tab 10 (DevSecOps & Enterprise) and select the SPA & OAST Discovery sub-tab to open #es-oast-workbench-card.',
        selector: '#es-subtab-btn-p0-discovery'
      },
      {
        title: 'Start Loopback OAST Listener',
        detail:
          'Choose local-http or local-dns-http in #es-oast-wb-mode and click Start Local Listener to bind an ephemeral 127.0.0.1 port (max 4 concurrent tenants, 15-min idle timeout).',
        selector: '#es-oast-workbench-card [data-es-action="oast-wb-start"]'
      },
      {
        title: 'Generate Signed HMAC Callback URL',
        detail:
          'Enter optional checkId and parameter labels, click Generate Callback URL to mint /oast/<tokenId>/<hmacSig> (plus DNS hostname in local-dns-http mode), and copy the URL.',
        selector: '#es-oast-workbench-card [data-es-action="oast-wb-probe"]'
      },
      {
        title: 'Run Zero-SSRF Loopback Self-Test',
        detail:
          'Click Run Loopback Self-Test to confirm valid HMAC callbacks return HTTP 200 oast_ack_<tokenId> while forged signatures return HTTP 403 Rejected.',
        selector: '#es-oast-workbench-card [data-es-action="oast-wb-selftest"]'
      },
      {
        title: 'Monitor Live SSE OAST Hits in Tab 1',
        detail:
          'Leave OAST Blind Callback Mode (#opt-oast-mode) on auto in Tab 1: local/private scans automatically start local-http and stream oast_status + oast_interaction hits into #live-oast-panel.',
        selector: '#live-oast-panel'
      },
      {
        title: 'Review Persisted Telemetry in Tab 2',
        detail:
          'Inspect result.oastSummary in Tab 2 (#results-oast-card) showing requested vs. resolved mode, masked HMAC previews, and sanitized callback metadata.',
        selector: '#results-oast-card'
      }
    ],
    cliSnippets: [
      {
        label: 'Local Target with Smart Auto OAST (auto -> local-http)',
        lang: 'bash',
        code: 'secscan http://127.0.0.1:3000 --allow-private --html'
      },
      {
        label: 'Explicit Dual-Protocol UDP DNS + HTTP OAST Listener',
        lang: 'bash',
        code: 'secscan http://127.0.0.1:3000 --allow-private --oast-mode local-dns-http --json'
      },
      {
        label: 'Public Target via Interactsh or Remote Relay',
        lang: 'bash',
        code: 'SECSCAN_OAST_TOKEN="<TOKEN>" secscan https://app.example.com --oast-mode interactsh --oast-relay https://oast.example.com --spa --html'
      },
      {
        label: 'OAST Workbench Start, Probe & Self-Test via REST API',
        lang: 'bash',
        code: [
          'curl -s -X POST http://127.0.0.1:4321/api/oast/workbench/start \\',
          '  -H "Content-Type: application/json" \\',
          '  -d \'{"mode":"local-dns-http"}\'',
          '',
          'curl -s -X POST http://127.0.0.1:4321/api/oast/workbench/probe \\',
          '  -H "Content-Type: application/json" \\',
          '  -d \'{"checkId":"ssrf-surface","parameter":"webhookUrl"}\'',
          '',
          'curl -s -X POST http://127.0.0.1:4321/api/oast/workbench/self-test \\',
          '  -H "Content-Type: application/json" \\',
          '  -d \'{}\''
        ].join('\n')
      }
    ],
    apiEndpoints: [
      {
        method: 'GET',
        path: '/api/oast/workbench/status',
        permission: 'scans:read',
        description: 'Return tenant listener state (running, mode, httpBaseUrl, dnsPort, probes, masked interactions, idleTimeoutMs).'
      },
      {
        method: 'POST',
        path: '/api/oast/workbench/start',
        permission: 'scans:write',
        description: 'Start tenant-scoped loopback-only (127.0.0.1:0) OAST listener in local-http or local-dns-http mode.'
      },
      {
        method: 'POST',
        path: '/api/oast/workbench/probe',
        permission: 'scans:write',
        description: 'Mint an HMAC-SHA256 signed callback URL and DNS host (HTTP 201) with masked hmacPreview.'
      },
      {
        method: 'POST',
        path: '/api/oast/workbench/self-test',
        permission: 'scans:write',
        description: 'Run zero-SSRF loopback test verifying HTTP 200 valid ack vs. HTTP 403 spoofed signature rejection.'
      },
      {
        method: 'POST',
        path: '/api/oast/workbench/stop',
        permission: 'scans:write',
        description: 'Stop caller tenant OAST workbench listener immediately ({ stopped: true, running: false }).'
      }
    ],
    parametersTable: [
      {
        name: 'auto',
        defaultVal: 'Default',
        description: 'Resolves to local-http on localhost/private targets, remote-relay if oastRelay is provided, or off for public sites without a relay.'
      },
      {
        name: 'off',
        defaultVal: 'Optional',
        description: 'Disables OAST listener startup and out-of-band callback probes.'
      },
      {
        name: 'local-http',
        defaultVal: 'Optional',
        description: 'Ephemeral OastServer HTTP listener bound to 127.0.0.1:0.'
      },
      {
        name: 'local-dns-http',
        defaultVal: 'Optional',
        description: 'Ephemeral loopback HTTP server plus RFC 1035 UDP DNS listener (OastDnsServer).'
      },
      {
        name: 'interactsh',
        defaultVal: 'Optional',
        description: 'External Interactsh-compatible relay via --oast-relay (#opt-oast-relay) and SECSCAN_OAST_TOKEN.'
      },
      {
        name: 'remote-relay',
        defaultVal: 'Optional',
        description: 'Self-hosted HTTPS relay via --oast-relay (#opt-oast-relay) and SECSCAN_OAST_TOKEN.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'HTTP 400 Bad Request on Workbench or Scan',
        cause: 'Invalid mode (must be local-http or local-dns-http), non-string probe label, or passing disallowed SSRF keys (url, callbackUrl, httpUrl, targetUrl, endpoint, host, port) to /self-test.',
        fix: 'Send {} (or only tenantId) to /api/oast/workbench/self-test and valid mode strings to /start.'
      },
      {
        symptom: 'HTTP 403 Forbidden (HMAC, Origin, or RBAC)',
        cause: 'Tampered /oast/<tokenId>/<hmacSig> signature ({"verified":false}), mismatched Host/Origin header, cross-tenant tenantId, or missing scans:write permission.',
        fix: 'Use unmodified signed probe URLs, send requests from 127.0.0.1/localhost, and provide a valid bearer token when SECSCAN_AUTH_ENABLED=1.'
      },
      {
        symptom: 'HTTP 409 Conflict (Listener is not running)',
        cause: 'Called /probe or /self-test before starting the listener or after the listener stopped mid-test.',
        fix: 'Call POST /api/oast/workbench/start first (or click Start Local Listener in #es-oast-workbench-card).'
      },
      {
        symptom: 'HTTP 415 Unsupported Media Type',
        cause: 'Sent a POST request to /api/oast/workbench/* without Content-Type: application/json.',
        fix: 'Include header Content-Type: application/json on all JSON POST calls.'
      },
      {
        symptom: 'HTTP 429 Too Many Requests (Workbench Limit)',
        cause: 'Maximum concurrent tenant OAST workbenches (4 tenants) is already active.',
        fix: 'Stop an unused workbench with POST /api/oast/workbench/stop or wait for the 15-minute idle auto-stop.'
      }
    ]
  },
  {
    id: 'scan-results',
    number: 3,
    icon: '📊',
    title: 'Scan Results, Runtime SCA, Menus/Forms & S1 Evidence Drawer',
    shortTitle: 'Scan Results & Evidence',
    category: 'scanning',
    summary:
      'Audit security grades (A+ to F), branch-aware Runtime SCA dependencies, crawled menus/submenus/forms with RBAC/BFLA status, persisted OAST callbacks, S1 verbatim evidence receipts with 1-Click Retest, and 5 export formats including OASIS SARIF v2.1.0.',
    tabTarget: 'scan-results',
    subtabTarget: null,
    mp4Url: '/docs/media/03-scan-results-and-evidence.mp4',
    gifUrl: '/docs/media/03-scan-results-and-evidence.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Inspect Health Grade & Quick Jump',
        detail:
          'Review overall A+ to F grade, risk score, and use the executive quick-jump bar to navigate sections or launch Verify Open Issues Only.',
        selector: '#results-quick-jump-bar'
      },
      {
        title: 'Review Runtime SCA Findings',
        detail:
          'Inspect detected client/server libraries (jQuery, Bootstrap, Lodash, AngularJS, etc.), highest CVSS, and branch-aware upgrade paths.',
        selector: '#results-runtime-sca-card'
      },
      {
        title: 'Inspect Menus, Submenus & Tested Forms',
        detail:
          'Filter crawled top menus, dropdown submenus, SPA views, tested forms, CSRF tokens, and RBAC / BFLA access flags.',
        selector: '#results-crawl-inventory-card'
      },
      {
        title: 'Review OAST Telemetry & CVE Coverage',
        detail:
          'Verify confirmed out-of-band callbacks in #results-oast-card and open missing CVE advisories in #results-cve-coverage-banner.',
        selector: '#results-oast-card'
      },
      {
        title: 'Open S1 Evidence Drawer & 1-Click Retest',
        detail:
          'Inspect bound HTTP snapshots, verbatim >= 8-char quotes, secret-redacted curl commands, and re-verify fixes live (reproduced, fixed, or inconclusive).',
        selector: '#evidence-drawer-backdrop'
      },
      {
        title: 'Export JSON, HTML, Markdown, CSV or SARIF',
        detail:
          'Download formula-safe UTF-8 CSV, dark-mode HTML, Markdown, raw JSON, or OASIS SARIF v2.1.0 reports.',
        selector: '#btn-export-sarif'
      }
    ],
    cliSnippets: [
      {
        label: 'Export All 5 Report Formats with Dual-Audience AI Fix',
        lang: 'bash',
        code: 'secscan https://example.com --json --html --markdown --csv --sarif --ai-fix --audience pro'
      },
      {
        label: 'Download SARIF v2.1.0 from REST API',
        lang: 'bash',
        code: 'curl -s "http://127.0.0.1:4321/api/scan/<SCAN_ID>/export?format=sarif" -o secscan-report.sarif'
      }
    ],
    apiEndpoints: [
      {
        method: 'GET',
        path: '/api/scan/:id',
        permission: 'scans:read',
        description: 'Retrieve completed scan findings, Runtime SCA table, crawlInventory, and oastSummary.'
      },
      {
        method: 'GET',
        path: '/api/scan/:id/export?format=json|html|markdown|csv|sarif',
        permission: 'reports:read',
        description: 'Export scan or history record in JSON, HTML, Markdown, formula-safe CSV, or SARIF v2.1.0.'
      },
      {
        method: 'GET|POST',
        path: '/api/findings/:id/evidence',
        permission: 'scans:read / scans:write',
        description: 'Fetch or bind S1 HTTP snapshot receipts and verbatim evidence quotes (>= 8 chars).'
      },
      {
        method: 'POST',
        path: '/api/findings/:id/retest',
        permission: 'scans:write',
        description: 'Re-execute finding probe and return verdict: reproduced, fixed, or inconclusive.'
      },
      {
        method: 'POST',
        path: '/api/ai/remediate',
        permission: 'scans:write',
        description: 'Generate dual-audience (beginner / pro) remediation playbook or LLM fix snippet.'
      }
    ],
    parametersTable: [
      {
        name: 'format',
        defaultVal: 'json',
        description: 'Supported export formats: json, html, markdown, csv, sarif.'
      },
      {
        name: 'audience',
        defaultVal: 'pro',
        description: 'Guidance tone for --ai-fix: beginner (Regular Person View) or pro (Developer View).'
      },
      {
        name: 'poeLevel',
        defaultVal: '3',
        description: 'S1 Proof-of-Execution verification level (1–4; requires verbatim >= 8-char quotes at level >= 3).'
      }
    ],
    troubleshooting: [
      {
        symptom: 'Retest verdict returns "inconclusive"',
        cause: 'Target requires fresh authentication cookies, JWTs, or single-use CSRF tokens.',
        fix: 'Re-harvest session credentials in Tab 1 or Tab 4 before retesting.'
      },
      {
        symptom: 'Evidence drawer displays "reportStale"',
        cause: 'Finding payload changed or was superseded after the snapshot binding was recorded.',
        fix: 'Run Verify Open Issues Only (#btn-results-verify-open-issues) to capture fresh receipts.'
      },
      {
        symptom: 'CSV cell values start with leading single quote',
        cause: 'Intentional spreadsheet formula neutralization for values starting with =, +, -, @, tab, or CR.',
        fix: 'Preserve escaping when opening CSV exports in Excel or Google Sheets.'
      }
    ]
  },
  {
    id: 'saved-scans',
    number: 4,
    icon: '🗓️',
    title: 'Saved Target Systems, 1-Click Clone & Recurring Schedules',
    shortTitle: 'Saved Scans & Schedules',
    category: 'scanning',
    summary:
      'Persist full target configurations (.lsr login sequences, profiles, headers), clone setups for staging/QA with schedules safely paused, schedule recurring checks, and run Verify Open Issues Only delta scans.',
    tabTarget: 'saved-scans',
    subtabTarget: null,
    mp4Url: '/docs/media/04-saved-scans-and-schedules.mp4',
    gifUrl: '/docs/media/04-saved-scans-and-schedules.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Open Save Scan & Schedule Modal',
        detail:
          'Click Save Scan & Schedule from Tab 1 (or Save as Target System in Tab 2) to capture the active URL, profile, depth, and .lsr sequence.',
        selector: '#btn-open-save-scan-modal'
      },
      {
        title: 'Choose Interval & Scheduled Run Mode',
        detail:
          'Set interval (manual, hourly, every_6h, daily, weekly) and choose open_issues_only (recommended delta check) or full_profile.',
        selector: '#save-scan-schedule-modal'
      },
      {
        title: 'Manage Cards in Saved Scans Tab',
        detail:
          'Review saved target cards, open issue counts, last grade, linked .lsr badges, and next scheduled timestamps in Tab 3.',
        selector: '#target-systems-manager-card'
      },
      {
        title: 'Clone & Tweak Configuration',
        detail:
          'Clone any saved target into staging/QA; clones start safely paused (manual) so they never fire unintended background scans.',
        selector: '#target-system-editor-panel'
      },
      {
        title: 'Verify Open Issues Only in 1 Click',
        detail:
          'Re-run only tracked unfixedCheckIds (VULNERABLE/SUSPICIOUS) until unfixed count drops to zero.',
        selector: '#btn-run-target-system-fixes'
      }
    ],
    cliSnippets: [
      {
        label: 'List & Clone a Saved Target System into Staging',
        lang: 'bash',
        code: [
          'curl -s http://127.0.0.1:4321/api/target-systems',
          'curl -s -X POST http://127.0.0.1:4321/api/target-systems/<SYSTEM_ID>/clone \\',
          '  -H "Content-Type: application/json" \\',
          '  -d \'{"name":"App Staging","environment":"staging","targetUrl":"https://staging.example.com"}\''
        ].join('\n')
      },
      {
        label: 'Run Fast Delta Fix Verification (Open Issues Only)',
        lang: 'bash',
        code: [
          'curl -s -X POST http://127.0.0.1:4321/api/target-systems/<SYSTEM_ID>/run \\',
          '  -H "Content-Type: application/json" \\',
          '  -d \'{"mode":"open_issues_only"}\''
        ].join('\n')
      }
    ],
    apiEndpoints: [
      {
        method: 'GET',
        path: '/api/target-systems',
        permission: 'scans:read',
        description: 'List all saved Target Systems with sensitive headers masked as [REDACTED].'
      },
      {
        method: 'POST',
        path: '/api/target-systems',
        permission: 'scans:write',
        description: 'Validate and create a new Saved Target System (HTTP 201).'
      },
      {
        method: 'PUT|DELETE',
        path: '/api/target-systems/:id',
        permission: 'scans:write',
        description: 'Update configuration/schedule or delete a Saved Target System.'
      },
      {
        method: 'POST',
        path: '/api/target-systems/:id/clone',
        permission: 'scans:write',
        description: 'Clone a saved Target System with schedule.enabled forced to false (HTTP 201).'
      },
      {
        method: 'POST',
        path: '/api/target-systems/:id/run',
        permission: 'scans:write',
        description: 'Trigger immediate open_issues_only or full_profile scan (HTTP 202).'
      }
    ],
    parametersTable: [
      {
        name: 'schedule.interval',
        defaultVal: 'manual',
        description: 'Supported intervals: manual, hourly (60m), every_6h (360m), daily (1440m), weekly (10080m), custom (1–43200m).'
      },
      {
        name: 'schedule.mode',
        defaultVal: 'open_issues_only',
        description: 'open_issues_only executes tracked unfixedCheckIds (falls back to full_profile if none yet); full_profile runs the full preset.'
      },
      {
        name: 'environment',
        defaultVal: 'production',
        description: 'Target environment badge: production, staging, development, or qa.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'Scheduled scan waits past nextRunAt',
        cause: 'Server scheduler polls every 15s and limits concurrent running jobs to fewer than 3.',
        fix: 'Once an active scan finishes, due Target Systems launch automatically on the next 15s poll.'
      },
      {
        symptom: 'Cloned Target System stays in Manual mode',
        cause: 'Clones intentionally reset schedule.enabled to false to avoid scanning cloned targets prematurely.',
        fix: 'Edit the cloned system in #target-system-editor-panel and select a recurring interval.'
      },
      {
        symptom: 'Secret headers display [REDACTED]',
        cause: 'API responses mask Authorization, Cookie, X-Api-Key, and Proxy-Authorization headers.',
        fix: 'Keep [REDACTED] in PUT requests to retain existing credentials without re-entering them.'
      }
    ]
  },
  {
    id: 'login-lsr',
    number: 5,
    icon: '🔐',
    title: 'Visual .lsr Login Studio, System Variables & TOTP MFA',
    shortTitle: 'Login & LSR Studio',
    category: 'auth-replay',
    summary:
      'Build multi-step .lsr login sequences with safe DOM form inspection, shared System Variables ({{VAR:name}} / {{SECRET:name}}), RFC 6238 TOTP MFA generation, logout route restrictions, and automatic cookie/JWT harvesting.',
    tabTarget: 'login-lsr',
    subtabTarget: null,
    mp4Url: '/docs/media/05-login-lsr-studio.mp4',
    gifUrl: '/docs/media/05-login-lsr-studio.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Browse Configured Targets',
        detail:
          'Review saved .lsr sequences in the Master Targets view, load a working example, or click Add Target Login.',
        selector: '#lsr-studio-targets-master-card'
      },
      {
        title: 'Configure Target & Sequence Detail',
        detail:
          'Link an existing Saved Target System or enter a login URL and .lsr sequence name.',
        selector: '#lsr-studio-detail-config-view'
      },
      {
        title: 'Record Steps in Visual Builder',
        detail:
          'Open the Visual Login Sequence Recorder (#lsr-recorder-backdrop), inspect login forms safely, and add navigate, change_input, fill_otp, click_button, or extract_token steps.',
        selector: '#lsr-recorder-backdrop'
      },
      {
        title: 'Bind System Variables & TOTP MFA',
        detail:
          'Define reusable {{VAR:name}} / {{SECRET:name}} credentials in #sys-vars-panel and verify live 6/8-digit RFC 6238 TOTP codes in #lsr-otp-config-panel.',
        selector: '#sys-vars-panel'
      },
      {
        title: 'Harvest Tokens & Restrict Logout Paths',
        detail:
          'Add /logout guards in Restrictions, click Get Token / Cookie from Login, and inspect harvested tokens in #lsr-studio-token-vault-card.',
        selector: '#lsr-studio-token-vault-card'
      }
    ],
    cliSnippets: [
      {
        label: 'Record Authenticated Session via CLI & Save JSON',
        lang: 'bash',
        code: [
          'secscan https://example.com \\',
          '  --login-url https://example.com/login \\',
          '  --username "<USERNAME>" \\',
          '  --password "<PASSWORD>" \\',
          '  --save-session ./session.json \\',
          '  --record-session'
        ].join('\n')
      },
      {
        label: 'Run Authenticated Scan from Saved Session',
        lang: 'bash',
        code: 'secscan https://example.com --load-session ./session.json --profile smart --html'
      }
    ],
    apiEndpoints: [
      {
        method: 'GET|POST|DELETE',
        path: '/api/auth/sequences',
        permission: 'vault:read / vault:write',
        description: 'List saved .lsr definitions (secrets masked), save/validate sequences, or delete by ID.'
      },
      {
        method: 'POST',
        path: '/api/auth/inspect-page',
        permission: 'scans:write',
        description: 'Safely inspect login URL DOM returning sanitized forms, inputs, OTP fields, buttons, and CSRF tokens.'
      },
      {
        method: 'POST',
        path: '/api/auth/otp-preview',
        permission: 'scans:write',
        description: 'Validate RFC 6238 Base32 TOTP secret (SHA1/SHA256/SHA512, 6/8 digits) and return live OTP preview.'
      },
      {
        method: 'GET|POST|PUT|DELETE',
        path: '/api/auth/variables',
        permission: 'vault:read / vault:write',
        description: 'Manage shared System Variables ({{VAR:name}}) across all .lsr sequences.'
      },
      {
        method: 'POST',
        path: '/api/auth/record-session',
        permission: 'vault:write',
        description: 'Execute login macro or .lsr sequence and harvest cookies, JWTs, CSRF tokens, and storage items.'
      }
    ],
    parametersTable: [
      {
        name: 'loginType / --login-type',
        defaultVal: 'auto',
        description: 'Submission format: auto, form (application/x-www-form-urlencoded), or json (application/json).'
      },
      {
        name: 'otp.algorithm',
        defaultVal: 'SHA1',
        description: 'RFC 6238 HMAC digest algorithm: SHA1, SHA256, or SHA512.'
      },
      {
        name: 'otp.digits / period',
        defaultVal: '6 / 30s',
        description: 'OTP length (6 or 8 digits) and step period (15–120 seconds).'
      },
      {
        name: 'sessionDetection.statusCodes',
        defaultVal: '401, 403',
        description: 'HTTP codes that signal session expiry and trigger automatic .lsr re-login.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'Login playback fails with HTTP_AUTH_ERROR',
        cause: 'Outdated CSS/field selector, missing CSRF token step, or wrong {{VAR:name}} credential.',
        fix: 'Re-run Load Page Forms (#btn-lsr-inspect-go) and verify System Variables in #sys-vars-panel.'
      },
      {
        symptom: 'TOTP MFA step rejected by target',
        cause: 'Incorrect Base32 secret, algorithm mismatch (SHA256 vs SHA1), or host clock drift.',
        fix: 'Click Verify & Preview TOTP (#btn-test-otp-preview) to compare generated digits with your authenticator app.'
      },
      {
        symptom: 'Authenticated crawl loses session mid-scan',
        cause: 'Scanner crawled a logout or sign-out endpoint during discovery.',
        fix: 'Add /logout and /signout patterns to Restrictions (#lsr-restriction-input).'
      }
    ]
  },
  {
    id: 'traffic-workbench',
    number: 6,
    icon: '📡',
    title: 'Agent Tasks, Dual-Graph DSL & Burp-Class Traffic Replay',
    shortTitle: 'Tasks, Dual-Graph & Replay',
    category: 'auth-replay',
    summary:
      'Steer autonomous --agent planner-worker loops with /btw side questions, explore SQLite Exploration DAGs and the 19-field Asset DSL, search FTS5 HTTP traffic, replay requests via RFC-9110 Repeater, and run Intruder §, Autorize 3-context BOLA tests, 17-op Decoder, and HAR 1.2 exports.',
    tabTarget: 'traffic-replay',
    subtabTarget: null,
    mp4Url: '/docs/media/06-traffic-burp-workbench.mp4',
    gifUrl: '/docs/media/06-traffic-burp-workbench.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Control Autonomous Agent Tasks (Tab 5)',
        detail:
          'Launch --agent verification tasks, assign per-task Multi-LLM failover chains, steer or cancel intents, and ask read-only /btw side questions.',
        selector: '#tab-tasks-sessions'
      },
      {
        title: 'Query Dual-Graph & 19-Field DSL (Tab 6)',
        detail:
          'Inspect folded Exploration DAG reasoning lineage (#dg-exploration-view), query 19 Asset DSL fields, or ingest nmap/nuclei/httpx/ffuf/bbot JSON.',
        selector: '#tab-dual-graph'
      },
      {
        title: 'Search Captured HTTP Traffic (Tab 7)',
        detail:
          'Filter captured exchanges by full-text FTS5 query, host, method, or 2xx–5xx status band.',
        selector: '#traffic-inspector-root [data-role="tr-search"]'
      },
      {
        title: 'Inspect & Replay via RFC-9110 Repeater',
        detail:
          'Click any captured exchange row to view split request/response headers & bodies side-by-side and replay edits under SSRF/scope guardrails.',
        selector: '#traffic-inspector-root [data-role="tr-detail"]'
      },
      {
        title: 'Run Intruder §, Autorize & Decoder',
        detail:
          'Open Intruder § (Sniper / Battering Ram / Pitchfork / Cluster Bomb), Autorize 3-Context BOLA Matrix, 17-op Decoder & JWT Inspector, Rewrite Rules, or Export HAR 1.2.',
        selector: '#traffic-inspector-root [data-tr-action="toggle-intruder"]'
      }
    ],
    cliSnippets: [
      {
        label: 'Run Autonomous Agent Planner-Worker Loop',
        lang: 'bash',
        code: 'secscan https://example.com --agent --goal "Verify API auth, CORS, and Next.js middleware controls" --noise-profile quiet'
      },
      {
        label: 'Run Burp Intruder § & Autorize 3-Context Differential Matrix',
        lang: 'bash',
        code: [
          'secscan --intruder "https://example.com/api/items?id=§1§" --payloads "1,2,999" --attack-mode sniper',
          'secscan --autorize https://example.com/api/admin/users --auth "Bearer <TOKEN>" --auth-low "Bearer <LOW_PRIV_TOKEN>"'
        ].join('\n')
      },
      {
        label: 'Query 19-Field Asset DSL via REST',
        lang: 'bash',
        code: 'curl -s "http://127.0.0.1:4321/api/assets?dsl=port%3D443%20AND%20verified%3Dtrue"'
      }
    ],
    apiEndpoints: [
      {
        method: 'GET|POST',
        path: '/api/tasks & /api/tasks/:id/sidequestion',
        permission: 'scans:read / scans:write',
        description: 'Manage --agent tasks, steer/cancel intents, and execute read-only /btw side questions.'
      },
      {
        method: 'GET|POST',
        path: '/api/assets?dsl=... & /api/assets/ingest',
        permission: 'scans:read / scans:write',
        description: 'Filter Asset Coverage Graph with 19-field boolean DSL or ingest nmap/nuclei/httpx/ffuf/bbot data.'
      },
      {
        method: 'GET|POST',
        path: '/api/traffic, /api/traffic/:id/replay & /export.har',
        permission: 'scans:read / scans:write',
        description: 'Query FTS5 exchanges, execute live RFC-9110 replay, manage HMAC rewrite rules, and export HAR 1.2.'
      },
      {
        method: 'POST',
        path: '/api/intruder/run & /api/autorize/run',
        permission: 'scans:write',
        description: 'Execute §marker§ parameterized fuzzing or 3-context BOLA/IDOR/BFLA differential verification.'
      },
      {
        method: 'POST',
        path: '/api/tools/decode & /api/tools/compare',
        permission: 'scans:read',
        description: 'Run 17-operation Decoder + JWT analyzer or byte/word/line/JSON diff comparer.'
      }
    ],
    parametersTable: [
      {
        name: 'attackMode / --attack-mode',
        defaultVal: 'sniper',
        description: 'Intruder § mode: sniper, battering_ram, pitchfork, or cluster_bomb.'
      },
      {
        name: 'dsl',
        defaultVal: '—',
        description: '19 Asset DSL fields: domain, host, ip, port, service, protocol, url, path, title, status, source, company, c_segment, type, scope, confidence, verified, severity, finding.'
      },
      {
        name: 'fold',
        defaultVal: 'false',
        description: 'Pass ?fold=true on GET /api/graph/exploration/:taskId to collapse older completed rounds into digest nodes.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'Replay or Intruder target blocked by guardrails',
        cause: 'Target violates Scope/Deny Asset Gate or targets a private IP without --allow-private.',
        fix: 'Update Scope Rules in Tab 9 (#catalog-guardrails-view) or authorize internal targets only when permitted.'
      },
      {
        symptom: 'HTTP 400 Invalid Asset DSL query',
        cause: 'Unbalanced parentheses, invalid operator, or unknown field outside the 19 supported fields.',
        fix: 'Use autocomplete field suggestions inside #dg-dsl-search-root.'
      }
    ]
  },
  {
    id: 'checks-cve-audit',
    number: 7,
    icon: '🛠️',
    title: 'Past Scans Diff, 86 Security Checks, 132-CVE DB Audit & Guardrails',
    shortTitle: 'Checks, 132-CVE Audit & Diff',
    category: 'enterprise',
    summary:
      'Compare historical scans side-by-side, browse all 86 built-in checks across 14 categories, scaffold new check modules, audit 132 curated CVEs against OSV/NVD/GHSA/CISA KEV (on-demand or cron), and configure Multi-LLM Pool failover, Noise Governor, and Scope/JEV guardrails.',
    tabTarget: 'catalog',
    subtabTarget: null,
    mp4Url: '/docs/media/07-checks-cve-audit-guardrails.mp4',
    gifUrl: '/docs/media/07-checks-cve-audit-guardrails.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Diff Past Scans (Tab 8)',
        detail:
          'Select Scan A (Baseline) and Scan B (Current) in Tab 8 (#tab-history) to compute New, Fixed, and Status-Changed findings.',
        selector: '#btn-run-diff'
      },
      {
        title: 'Search 86 Built-In Checks (Tab 9)',
        detail:
          'Filter checks across 14 category pills or search by check ID, CVE ID, or technology tag.',
        selector: '#catalog-search-input'
      },
      {
        title: 'Audit 132 CVEs vs External DBs',
        detail:
          'Switch to CVE vs DB & Coverage Audit, select OSV/CISA KEV/NVD/GHSA, and run Click & Check vs DB Now or configure automated cron sync.',
        selector: '#btn-cve-db-check-now'
      },
      {
        title: 'Configure Multi-LLM Pool & Guardrails',
        detail:
          'Open System Guardrails & Multi-LLM Pool to manage gemini, anthropic, openai, openai-responses, and ollama profiles, circuit breakers, Scope/Deny rules, and 8-question JEV evaluation.',
        selector: '#btn-view-catalog-guardrails'
      }
    ],
    cliSnippets: [
      {
        label: 'Audit 132 Curated CVEs vs OSV.dev & Fail on Missing',
        lang: 'bash',
        code: 'secscan --cve-audit --cve-db osv --tech nextjs,django --fail-on-missing-cves --json'
      },
      {
        label: 'Scaffold New Check Plugin & Unit Test Suite',
        lang: 'bash',
        code: 'secscan --new-check fastapi-debug'
      },
      {
        label: 'Run 9-Probe Fenceline LLM Posture & VDP Report Review',
        lang: 'bash',
        code: [
          'secscan --posture-check',
          'secscan --review-report ./reports/my-finding-report.md --json'
        ].join('\n')
      }
    ],
    apiEndpoints: [
      {
        method: 'GET|POST',
        path: '/api/history & /api/diff',
        permission: 'scans:read',
        description: 'Browse historical reports and compute baseline vs. current finding diffs.'
      },
      {
        method: 'GET|POST',
        path: '/api/cves/coverage, /api/cves/audit & /api/cves/confirm-db',
        permission: 'scans:read / scans:write',
        description: 'Inspect 132-CVE coverage, audit custom advisory catalogs, and cross-check OSV/NVD/GHSA/KEV.'
      },
      {
        method: 'GET|PUT|POST',
        path: '/api/cves/db-sync, /db-sync/schedule & /db-sync/run',
        permission: 'scans:read / admin:manage / scans:write',
        description: 'Inspect CVE DB sync status, manage automated cron interval, or run immediate DB comparison.'
      },
      {
        method: 'POST',
        path: '/api/checks/scaffold',
        permission: 'admin:manage',
        description: 'Preview (dryRun) or write checks/<id>.js and tests/checks/<id>.test.js.'
      },
      {
        method: 'GET|PUT',
        path: '/api/llm/pool & /api/guard/settings',
        permission: 'admin:manage',
        description: 'Configure Multi-LLM failover profiles, reset circuit breakers, and update Noise Governor & Scope rules.'
      }
    ],
    parametersTable: [
      {
        name: '--cve-db',
        defaultVal: 'osv',
        description: 'External advisory provider: osv, nvd, ghsa, cisa-kev, or custom JSON URL.'
      },
      {
        name: '--noise-profile',
        defaultVal: 'balanced',
        description: 'NoiseGovernor throttling profile: off, quiet, balanced, or aggressive.'
      },
      {
        name: 'scaffold-name',
        defaultVal: '^[a-z0-9-]{2,40}$',
        description: 'Strict lowercase alphanumeric + hyphen check ID pattern enforced by POST /api/checks/scaffold.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'HTTP 429 CVE database sync already in progress',
        cause: 'An on-demand or scheduled CVE DB comparison is currently executing.',
        fix: 'Wait a few seconds for the active DB check to complete before clicking #btn-cve-db-check-now again.'
      },
      {
        symptom: 'External CVE DB sync falls back to offline catalog',
        cause: 'Upstream NVD/OSV/GHSA endpoint is unreachable or rate-limited.',
        fix: 'Scanner gracefully falls back to the built-in 132-CVE catalog and .secscan-history/advisory-cache.json.'
      },
      {
        symptom: 'LLM profile enters circuit-breaker cooldown',
        cause: 'Provider returned HTTP 402 or exhausted 429 (60s -> 300s -> 1800s backoff ladder).',
        fix: 'Reset the breaker in #catalog-guardrails-view or add a local ollama failover profile.'
      }
    ]
  },
  {
    id: 'enterprise-suite',
    number: 8,
    icon: '🏢',
    title: 'DevSecOps & Enterprise P0–P3 Suite',
    shortTitle: 'Enterprise P0–P3 Suite',
    category: 'enterprise',
    summary:
      'Operate the 5-panel Enterprise AppSec control plane: 11 Tri-State CVE Labs (33 personas), CycloneDX SBOM + DAST reachability correlation, differential CI PR gates, safe Nuclei-v3 YAML templates, Jira/Linear/GitHub issue sync, Multi-Tenant RBAC, AES-256-GCM Secret Vault rotation, Findings Triage, VPC Runners, EASM drift, and printable Board Reports.',
    tabTarget: 'enterprise-suite',
    subtabTarget: 'labs',
    mp4Url: '/docs/media/08-enterprise-p0-p3-suite.mp4',
    gifUrl: '/docs/media/08-enterprise-p0-p3-suite.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Run 11 Tri-State CVE Labs (33 Personas)',
        detail:
          'Verify precision and 0% false-positive rate across vulnerable, patched, and fp_trap personas with S1 PoE L3 receipts.',
        selector: '#es-subtab-btn-labs'
      },
      {
        title: 'Correlate CycloneDX SBOM & CI Baseline Gate',
        detail:
          'Switch to SBOM & CI Gate, correlate inline CycloneDX JSON (<= 2 MiB) against DAST reachability tiers, and preview PR gate verdicts honoring Triage suppressions.',
        selector: '#es-subtab-btn-p1-sbom-ci'
      },
      {
        title: 'Run Safe YAML Templates & Issue Tracker Sync',
        detail:
          'Execute Nuclei-v3 declarative HTTP templates under ReDoS/SSRF guardrails and preview dry-run Jira, Linear, or GitHub issue reconciliation.',
        selector: '#es-subtab-btn-p2-templates-sync'
      },
      {
        title: 'Manage RBAC, Secret Vault Rotation, Triage, VPC & EASM',
        detail:
          'Open Enterprise Ops for multi-tenant RBAC, zero-downtime AES-256-GCM vault key re-encryption, Findings Triage expiry rules, outbound VPC runners, EASM drift, and printable HTML/PDF Board Reports.',
        selector: '#es-subtab-btn-p3-enterprise'
      }
    ],
    cliSnippets: [
      {
        label: 'Run All 11 Tri-State CVE Labs Benchmark (33 Personas)',
        lang: 'bash',
        code: 'secscan --cve-lab all --cve-lab-mode emulated --json'
      },
      {
        label: 'SBOM Reachability Correlation & CI Differential PR Gate',
        lang: 'bash',
        code: [
          'secscan --repo ./my-app --sbom ./sbom.cdx.json --json',
          'secscan https://staging.example.com --baseline ./reports/main-baseline.json --fail-on-new high --pr-comment ./pr-comment.md'
        ].join('\n')
      },
      {
        label: 'EASM Drift, Executive Board Report & Vault Key Rotation',
        lang: 'bash',
        code: [
          'secscan --easm example.com --json',
          'secscan --executive-report ./reports/executive-board-report.html',
          'SECSCAN_VAULT_KEY="<NEW_KEY>" SECSCAN_VAULT_PREVIOUS_KEYS="<OLD_KEY>" node bin/cli.js --vault-rotate'
        ].join('\n')
      }
    ],
    apiEndpoints: [
      {
        method: 'GET|POST',
        path: '/api/cves/labs & /api/cves/labs/run',
        permission: 'scans:read / scans:write',
        description: 'Inspect 11 Tri-State CVE Labs and run all 33 personas (vulnerable, patched, fp_trap).'
      },
      {
        method: 'POST',
        path: '/api/sbom/correlate & /api/ci/diff',
        permission: 'scans:read',
        description: 'Correlate inline CycloneDX SBOM JSON (<= 2 MiB) and run CI baseline diff honoring active Triage rules.'
      },
      {
        method: 'POST',
        path: '/api/templates/run & /api/issues/sync',
        permission: 'scans:write / issues:sync',
        description: 'Execute safe HTTP YAML templates and reconcile findings with Jira, Linear, or GitHub (supports dryRun).'
      },
      {
        method: 'GET|POST|DELETE',
        path: '/api/vault/secrets, /api/vault/status & /api/vault/reencrypt',
        permission: 'vault:read / vault:write',
        description: 'Tenant-scoped AES-256-GCM Secret Vault CRUD and zero-downtime key rotation across vault & system variables.'
      },
      {
        method: 'GET|POST|DELETE',
        path: '/api/findings/triage, /api/easm/diff & /api/reports/executive',
        permission: 'scans:read|write / easm:read / reports:read',
        description: 'Persist finding suppressions with expiry, detect CT EASM drift, and export HTML/JSON Executive Board Reports.'
      }
    ],
    parametersTable: [
      {
        name: 'MAX_SBOM_CLIENT_BYTES',
        defaultVal: '2 MiB',
        description: 'Client/API inline CycloneDX JSON limit; HTTP endpoints reject filesystem repoPath.'
      },
      {
        name: '--fail-on-new',
        defaultVal: 'high',
        description: 'CI gate failure threshold: critical, high, medium, low, any, or none.'
      },
      {
        name: 'SECSCAN_AUTH_ENABLED',
        defaultVal: '0',
        description: 'Set to 1 to enforce multi-tenant bearer tokens and RBAC roles (admin, analyst, viewer, runner).'
      },
      {
        name: 'SECSCAN_VAULT_KEY',
        defaultVal: '—',
        description: 'Server master key for AES-256-GCM Secret Vault encryption and zero-downtime rotation.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'HTTP 400 repoPath is not permitted over HTTP API',
        cause: 'Submitted a filesystem path to /api/sbom/correlate or /api/ci/diff.',
        fix: 'Pass inline CycloneDX JSON / findings arrays over HTTP, or run CLI --repo <path> locally.'
      },
      {
        symptom: 'HTTP 400 UNSAFE_TEMPLATE on YAML execution',
        cause: 'Template contains forbidden keys (code, file, javascript, headless, exec, shell) or unsafe regex.',
        fix: 'Use declarative HTTP matchers (status, word, regex) only.'
      },
      {
        symptom: 'HTTP 429 CVE lab benchmark already in progress',
        cause: 'Concurrent Tri-State lab benchmark execution is locked to one run at a time.',
        fix: 'Wait for the current lab benchmark run to complete before retrying.'
      }
    ]
  },
  {
    id: 'cli-api',
    number: 9,
    icon: '🧰',
    title: 'CLI Automation, .secscanrc, REST API & CI/CD Recipes',
    shortTitle: 'CLI, .secscanrc & REST API',
    category: 'cli-api',
    summary:
      'Automate Security Scanner in CI/CD pipelines, Docker containers, and scripts using verified CLI flags, .secscanrc configuration files, System Doctor preflight checks, and localhost-hardened REST endpoints.',
    tabTarget: 'new-scan',
    subtabTarget: null,
    mp4Url: '/docs/media/cli-oast-demo.mp4',
    gifUrl: '/docs/media/cli-oast-demo.gif',
    durationLabel: 'Walkthrough · 15 FPS MP4 / GIF',
    steps: [
      {
        title: 'Run System Doctor Preflight',
        detail:
          'Verify Node.js >= 22, native node:sqlite DatabaseSync, .secscan-history/ write permissions, proxy masking, and Multi-LLM Pool readiness.',
        selector: '#btn-open-system-doctor'
      },
      {
        title: 'Configure Project .secscanrc',
        detail:
          'Persist default profile, concurrency, depth, noiseProfile, oastMode, failOnNew, and scopeRules in project root .secscanrc JSON.',
        selector: '#target-url'
      },
      {
        title: 'Run Headless CLI & CI/CD Gates',
        detail:
          'Combine --oast-mode, --baseline, --fail-on-new, --sarif, and --pr-comment in CI pipelines or Docker Compose.',
        selector: '#btn-start-scan'
      },
      {
        title: 'Integrate via REST API',
        detail:
          'Authenticate against POST /api/auth/login (when SECSCAN_AUTH_ENABLED=1) and trigger scans or exports via HTTP.',
        selector: '#server-status-text'
      }
    ],
    cliSnippets: [
      {
        label: 'System Doctor Preflight & Local Web UI Launch',
        lang: 'bash',
        code: [
          'secscan --doctor',
          'npm run ui'
        ].join('\n')
      },
      {
        label: '.secscanrc Project Configuration File',
        lang: 'json',
        code: [
          '{',
          '  "profile": "smart",',
          '  "concurrency": 5,',
          '  "timeout": 10000,',
          '  "maxDepth": 3,',
          '  "noiseProfile": "balanced",',
          '  "spa": false,',
          '  "oastMode": "auto",',
          '  "failOnNew": "high",',
          '  "sarif": true,',
          '  "scopeRules": ["deny:admin.internal.local"]',
          '}'
        ].join('\n')
      },
      {
        label: 'CI/CD Pipeline Scan with OAST Relay, Baseline Gate & SARIF',
        lang: 'bash',
        code: [
          'SECSCAN_OAST_TOKEN="<TOKEN>" secscan https://staging.example.com \\',
          '  --oast-mode interactsh \\',
          '  --oast-relay https://oast.example.com \\',
          '  --baseline ./reports/main-baseline.json \\',
          '  --fail-on-new high \\',
          '  --sarif ./reports/secscan.sarif \\',
          '  --pr-comment ./pr-comment.md'
        ].join('\n')
      },
      {
        label: 'Docker Compose Live Auto-Sync Execution',
        lang: 'bash',
        code: [
          'npm run docker:up',
          'docker compose exec secscan node bin/cli.js https://example.com --html --json'
        ].join('\n')
      }
    ],
    apiEndpoints: [
      {
        method: 'GET',
        path: '/api/health (and /healthz)',
        permission: 'Public',
        description: 'Return server liveness status and authEnabled flag.'
      },
      {
        method: 'POST',
        path: '/api/auth/login',
        permission: 'Public',
        description: 'Exchange tenant credentials for an HMAC-SHA256 bearer session token when SECSCAN_AUTH_ENABLED=1.'
      },
      {
        method: 'GET',
        path: '/api/meta',
        permission: 'scans:read',
        description: 'Return scanner version, 22 profiles, presets, CVE coverage summary, and 86-check catalog.'
      },
      {
        method: 'GET',
        path: '/api/system/doctor',
        permission: 'admin:manage',
        description: 'Return Node runtime, SQLite, storage permission, proxy, and Multi-LLM pool diagnostics.'
      },
      {
        method: 'POST|GET',
        path: '/api/scan & /api/scan/:id',
        permission: 'scans:write / scans:read',
        description: 'Launch scans programmatically and fetch JSON results plus oastSummary telemetry.'
      }
    ],
    parametersTable: [
      {
        name: '--ui / --port',
        defaultVal: '4321',
        description: 'Starts localhost-bound (127.0.0.1) Web UI and REST API server.'
      },
      {
        name: '--oast-mode',
        defaultVal: 'auto',
        description: 'Selects auto, off, local-http, local-dns-http, interactsh, or remote-relay.'
      },
      {
        name: '--history-dir',
        defaultVal: '.secscan-history',
        description: 'Directory for scan history, SQLite graphs, Target Systems, and encrypted vault files.'
      },
      {
        name: 'SECSCAN_OAST_TOKEN',
        defaultVal: '—',
        description: 'Bearer credential sent to external interactsh or remote-relay servers.'
      }
    ],
    troubleshooting: [
      {
        symptom: 'HTTP 403 Invalid Origin or Host header',
        cause: 'Server enforces strict 127.0.0.1 / localhost / [::1] anti-CSRF and DNS-rebinding protection.',
        fix: 'Connect to http://127.0.0.1:4321 or http://localhost:4321 with matching Host and Origin headers.'
      },
      {
        symptom: 'HTTP 401 Unauthorized on REST endpoints',
        cause: 'SECSCAN_AUTH_ENABLED=1 is active and Authorization: Bearer <TOKEN> was omitted or invalid.',
        fix: 'Call POST /api/auth/login and include Authorization: Bearer <TOKEN>.'
      },
      {
        symptom: 'HTTP 413 Payload too large',
        cause: 'JSON request body exceeded the 64 KB default limit (or 2 MiB SBOM limit).',
        fix: 'Trim large payloads or run local CLI commands (--repo / --sbom) for large repositories.'
      }
    ]
  }
];

const DOCS_GUIDE_BY_ID = new Map(DOCS_GUIDES.map(g => [g.id, g]));
const DOCS_CATEGORY_BY_ID = new Map(DOCS_CATEGORIES.map(c => [c.id, c]));
const PROGRESS_STORAGE_KEY = 'secscan_docs_checklist_progress_v1';

/**
 * Escapes HTML special characters for 100% XSS-safe template interpolation.
 */
export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Resolves a URL hash string strictly to 'overview' or an allowlisted guide ID.
 */
export function resolveGuideIdFromHash(hashString) {
  if (typeof hashString !== 'string') return 'overview';
  const cleaned = hashString.trim().replace(/^#+/, '').trim();
  if (!cleaned || cleaned === 'overview') return 'overview';
  return DOCS_GUIDE_BY_ID.has(cleaned) ? cleaned : 'overview';
}

function normalizeGuideSearchBlob(guide) {
  const parts = [
    guide.id,
    guide.title,
    guide.shortTitle,
    guide.category,
    guide.summary,
    guide.tabTarget,
    guide.subtabTarget
  ];
  for (const s of guide.steps || []) {
    parts.push(s.title, s.detail, s.selector);
  }
  for (const c of guide.cliSnippets || []) {
    parts.push(c.label, c.code);
  }
  for (const e of guide.apiEndpoints || []) {
    parts.push(e.method, e.path, e.permission, e.description);
  }
  for (const p of guide.parametersTable || []) {
    parts.push(p.name, p.defaultVal, p.description);
  }
  for (const t of guide.troubleshooting || []) {
    parts.push(t.symptom, t.cause, t.fix);
  }
  return parts.filter(Boolean).join('\n').toLowerCase();
}

/**
 * Pure filter helper across guide metadata, steps, CLI snippets, API endpoints, parameters, and troubleshooting.
 */
export function filterDocsGuides(guides, { query = '', category = 'all' } = {}) {
  if (!Array.isArray(guides)) return [];
  const normCategory = typeof category === 'string' && category.trim()
    ? category.trim().toLowerCase()
    : 'all';
  const normQuery = typeof query === 'string' ? query.trim().toLowerCase() : '';

  return guides.filter(guide => {
    if (!guide || typeof guide !== 'object') return false;
    if (normCategory !== 'all' && String(guide.category || '').toLowerCase() !== normCategory) {
      return false;
    }
    if (!normQuery) return true;
    return normalizeGuideSearchBlob(guide).includes(normQuery);
  });
}

function loadSavedProgressMap() {
  const map = new Map();
  if (typeof localStorage === 'undefined') return map;
  try {
    const raw = localStorage.getItem(PROGRESS_STORAGE_KEY);
    if (!raw) return map;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return map;
    for (const guide of DOCS_GUIDES) {
      const arr = parsed[guide.id];
      if (!Array.isArray(arr)) continue;
      const valid = new Set(
        arr
          .map(n => Number(n))
          .filter(n => Number.isInteger(n) && n >= 0 && n < guide.steps.length)
      );
      if (valid.size > 0) map.set(guide.id, valid);
    }
  } catch {
    // Ignore storage read errors in restricted environments
  }
  return map;
}

function persistProgressMap(progressMap) {
  if (typeof localStorage === 'undefined') return;
  try {
    const out = {};
    for (const [guideId, stepSet] of progressMap.entries()) {
      if (stepSet.size > 0) {
        out[guideId] = Array.from(stepSet).sort((a, b) => a - b);
      }
    }
    localStorage.setItem(PROGRESS_STORAGE_KEY, JSON.stringify(out));
  } catch {
    // Ignore storage quota errors
  }
}

async function copyTextSafe(text) {
  const str = String(text ?? '');
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(str);
      return true;
    } catch {
      // Fallback below
    }
  }
  if (typeof document !== 'undefined' && typeof document.createElement === 'function') {
    try {
      const ta = document.createElement('textarea');
      ta.value = str;
      ta.setAttribute('readonly', 'true');
      ta.className = 'docs-sr-only';
      document.body?.appendChild?.(ta);
      ta.select?.();
      const copied = typeof document.execCommand === 'function' ? document.execCommand('copy') : false;
      ta.remove?.();
      return Boolean(copied);
    } catch {
      return false;
    }
  }
  return false;
}

function buildScannerJumpHref(guide) {
  const tab = encodeURIComponent(guide.tabTarget || 'new-scan');
  const subtab = guide.subtabTarget ? `&subtab=${encodeURIComponent(guide.subtabTarget)}` : '';
  return `/#tab=${tab}${subtab}`;
}

function getCategoryMeta(catId) {
  return DOCS_CATEGORY_BY_ID.get(catId) || { id: catId, label: catId, icon: '📖' };
}

function buildNavListHtml(filteredGuides, activeGuideId, progressMap) {
  if (filteredGuides.length === 0) {
    return `
      <div class="docs-nav-empty">
        <p class="docs-muted">No guides match the current filter.</p>
        <button type="button" class="docs-btn docs-btn--secondary docs-btn--sm" data-docs-action="clear-filters">Clear Filters</button>
      </div>
    `;
  }

  return filteredGuides.map(guide => {
    const isActive = guide.id === activeGuideId;
    const doneSet = progressMap.get(guide.id);
    const doneCount = doneSet ? doneSet.size : 0;
    const totalCount = guide.steps.length;
    const isComplete = totalCount > 0 && doneCount === totalCount;
    const progressLabel = isComplete ? `✓ ${doneCount}/${totalCount}` : `${doneCount}/${totalCount}`;

    return `
      <button
        type="button"
        id="docs-nav-${escapeHtml(guide.id)}"
        class="docs-nav-item${isActive ? ' is-active' : ''}"
        data-docs-guide="${escapeHtml(guide.id)}"
        ${isActive ? 'aria-current="page"' : ''}
      >
        <span class="docs-nav-num">${escapeHtml(guide.number)}</span>
        <span class="docs-nav-main">
          <span class="docs-nav-title">${escapeHtml(guide.icon)} ${escapeHtml(guide.shortTitle)}</span>
        </span>
        <span class="docs-nav-progress${isComplete ? ' is-complete' : ''}">${escapeHtml(progressLabel)}</span>
      </button>
    `;
  }).join('');
}

function buildOverviewStageHtml(filteredGuides, { query, category, progressMap, standalone }) {
  const quickLaunchCmd = 'npm run ui';
  const quickCliCmd = 'secscan https://example.com --profile smart --html --json';
  const filterNote = query || category !== 'all'
    ? `Showing ${filteredGuides.length} of ${DOCS_GUIDES.length} feature guides`
    : `All ${DOCS_GUIDES.length} Interactive Feature Guides`;

  return `
    <div class="docs-overview">
      <section class="docs-quickstart-banner" aria-label="Quickstart Launch">
        <div class="docs-quickstart-head">
          <div>
            <span class="docs-eyebrow">Interactive Documentation &amp; Video Hub · Security Scanner v2.8</span>
            <h2 class="docs-stage-title">Launch &amp; Verify in 3 Steps</h2>
            <p class="docs-muted">Every capability includes a 15 FPS HD MP4 walkthrough, animated GIF, interactive follow-along checklist, verified CLI/REST recipes, and error-state reference.</p>
          </div>
          ${!standalone ? '<a class="docs-btn docs-btn--secondary docs-btn--sm" href="/docs" target="_blank" rel="noopener noreferrer">Open Standalone Page ↗</a>' : ''}
        </div>

        <div class="docs-quickstart-steps">
          <div class="docs-qs-step">
            <div class="docs-qs-step-top">
              <span class="docs-qs-num">1</span>
              <strong>Start Local Server</strong>
            </div>
            <div class="docs-qs-code-row">
              <code class="docs-code-inline">${escapeHtml(quickLaunchCmd)}</code>
              <button type="button" class="docs-btn docs-btn--ghost docs-btn--xs" data-docs-copy-literal="${escapeHtml(quickLaunchCmd)}">📋 Copy</button>
            </div>
          </div>
          <div class="docs-qs-step">
            <div class="docs-qs-step-top">
              <span class="docs-qs-num">2</span>
              <strong>Open Web Dashboard</strong>
            </div>
            <div class="docs-qs-code-row">
              <code class="docs-code-inline">http://127.0.0.1:4321</code>
              <span class="docs-pill docs-pill--neutral">Loopback-Hardened</span>
            </div>
          </div>
          <div class="docs-qs-step">
            <div class="docs-qs-step-top">
              <span class="docs-qs-num">3</span>
              <strong>Or Run Headless CLI</strong>
            </div>
            <div class="docs-qs-code-row">
              <code class="docs-code-inline">${escapeHtml(quickCliCmd)}</code>
              <button type="button" class="docs-btn docs-btn--ghost docs-btn--xs" data-docs-copy-literal="${escapeHtml(quickCliCmd)}">📋 Copy</button>
            </div>
          </div>
        </div>
      </section>

      <section class="docs-catalog-section" aria-label="Feature Guides Grid">
        <div class="docs-section-bar">
          <h3 class="docs-section-heading">${escapeHtml(filterNote)}</h3>
          ${(query || category !== 'all')
            ? '<button type="button" class="docs-btn docs-btn--secondary docs-btn--sm" data-docs-action="clear-filters">↺ Reset Search &amp; Category</button>'
            : ''}
        </div>

        ${filteredGuides.length === 0 ? `
          <div class="docs-empty-panel">
            <p class="docs-empty-title">No guides matched &ldquo;${escapeHtml(query)}&rdquo;</p>
            <p class="docs-muted">Try searching for OAST, SARIF, LSR, SBOM, 403, or clear the active category filter.</p>
            <button type="button" class="docs-btn docs-btn--primary docs-btn--sm" data-docs-action="clear-filters">Show All 9 Guides</button>
          </div>
        ` : `
          <div class="docs-overview-grid">
            ${filteredGuides.map(guide => {
              const catMeta = getCategoryMeta(guide.category);
              const doneSet = progressMap.get(guide.id);
              const doneCount = doneSet ? doneSet.size : 0;
              const totalCount = guide.steps.length;
              return `
                <article class="docs-feature-card" data-docs-card-guide="${escapeHtml(guide.id)}">
                  <div class="docs-card-top">
                    <span class="docs-card-num">Guide ${escapeHtml(guide.number)}</span>
                    <span class="docs-pill docs-pill--accent">${escapeHtml(catMeta.icon)} ${escapeHtml(catMeta.label)}</span>
                  </div>
                  <h4 class="docs-card-title">${escapeHtml(guide.icon)} ${escapeHtml(guide.shortTitle)}</h4>
                  <p class="docs-card-summary">${escapeHtml(guide.summary)}</p>
                  <div class="docs-card-meta">
                    <span class="docs-pill docs-pill--neutral">🎥 MP4 + GIF</span>
                    <span class="docs-pill ${doneCount === totalCount ? 'docs-pill--success' : 'docs-pill--neutral'}">✅ ${escapeHtml(doneCount)}/${escapeHtml(totalCount)} Steps</span>
                  </div>
                  <div class="docs-card-actions">
                    <button type="button" class="docs-btn docs-btn--primary docs-btn--sm" data-docs-guide="${escapeHtml(guide.id)}">
                      Open Guide &amp; Video →
                    </button>
                  </div>
                </article>
              `;
            }).join('')}
          </div>
        `}
      </section>
    </div>
  `;
}

function buildGuideStageHtml(guide, { mediaMode, progressSet, standalone }) {
  const catMeta = getCategoryMeta(guide.category);
  const totalSteps = guide.steps.length;
  const completedCount = progressSet ? progressSet.size : 0;
  const guideIdx = DOCS_GUIDES.findIndex(g => g.id === guide.id);
  const prevGuide = guideIdx > 0 ? DOCS_GUIDES[guideIdx - 1] : null;
  const nextGuide = guideIdx >= 0 && guideIdx < DOCS_GUIDES.length - 1 ? DOCS_GUIDES[guideIdx + 1] : null;
  const isGif = mediaMode === 'gif';
  const activeMediaUrl = isGif ? guide.gifUrl : guide.mp4Url;
  const scannerHref = buildScannerJumpHref(guide);

  return `
    <article class="docs-guide-article" data-docs-active-guide="${escapeHtml(guide.id)}">
      <header class="docs-guide-header">
        <div class="docs-guide-breadcrumbs">
          <button type="button" class="docs-btn docs-btn--secondary docs-btn--sm" data-docs-guide="overview">← All Guides</button>
          <span class="docs-pill docs-pill--neutral">Guide ${escapeHtml(guide.number)} of ${escapeHtml(DOCS_GUIDES.length)}</span>
          <span class="docs-pill docs-pill--accent">${escapeHtml(catMeta.icon)} ${escapeHtml(catMeta.label)}</span>
        </div>

        <div class="docs-guide-title-row">
          <div class="docs-guide-title-group">
            <h2 class="docs-guide-title">${escapeHtml(guide.icon)} ${escapeHtml(guide.title)}</h2>
            <p class="docs-guide-summary">${escapeHtml(guide.summary)}</p>
          </div>
          <div class="docs-guide-cta-group">
            ${standalone
              ? `<a href="${escapeHtml(scannerHref)}" class="docs-btn docs-btn--primary" data-docs-action="try-in-scanner" data-tab-target="${escapeHtml(guide.tabTarget)}" data-subtab-target="${escapeHtml(guide.subtabTarget || '')}">🚀 Try It Now in Scanner</a>`
              : `<button type="button" class="docs-btn docs-btn--primary" data-docs-action="try-in-scanner" data-tab-target="${escapeHtml(guide.tabTarget)}" data-subtab-target="${escapeHtml(guide.subtabTarget || '')}">🚀 Try It Now in Scanner</button>`}
            ${!standalone
              ? `<a href="/docs#${escapeHtml(guide.id)}" target="_blank" rel="noopener noreferrer" class="docs-btn docs-btn--secondary">Open Standalone Page ↗</a>`
              : ''}
          </div>
        </div>
      </header>

      <!-- Interactive Video / GIF Player -->
      <section class="docs-card docs-media-card" aria-label="Video and GIF Walkthrough">
        <div class="docs-card-bar">
          <div>
            <h3 class="docs-card-heading">🎬 Interactive Visual Walkthrough</h3>
            <span class="docs-muted">${escapeHtml(guide.durationLabel)}</span>
          </div>
          <div class="docs-media-controls" role="group" aria-label="Walkthrough Media Format">
            <button
              type="button"
              class="docs-btn docs-btn--sm ${!isGif ? 'docs-btn--primary' : 'docs-btn--secondary'}"
              data-docs-media="mp4"
              aria-pressed="${!isGif ? 'true' : 'false'}"
            >
              🎥 HD Video (MP4 · 15 FPS)
            </button>
            <button
              type="button"
              class="docs-btn docs-btn--sm ${isGif ? 'docs-btn--primary' : 'docs-btn--secondary'}"
              data-docs-media="gif"
              aria-pressed="${isGif ? 'true' : 'false'}"
            >
              🎞️ Animated GIF
            </button>
            <a
              class="docs-btn docs-btn--ghost docs-btn--sm"
              href="${escapeHtml(activeMediaUrl)}"
              target="_blank"
              rel="noopener noreferrer"
              download
            >
              ${isGif ? 'Open GIF ↗' : 'Download MP4 ↓'}
            </a>
          </div>
        </div>

        <div class="docs-player-frame">
          ${isGif
            ? `<img class="docs-gif" src="${escapeHtml(guide.gifUrl)}" alt="${escapeHtml(guide.title)} animated GIF walkthrough">`
            : `<video class="docs-video" controls muted preload="auto" playsinline src="${escapeHtml(guide.mp4Url)}"><source src="${escapeHtml(guide.mp4Url)}" type="video/mp4"></video>`}
        </div>
        <div class="docs-media-alert docs-hidden" data-docs-role="media-alert" role="alert"></div>
      </section>

      <!-- Interactive Step-by-Step Checklist -->
      <section class="docs-card docs-checklist-card" aria-label="Step-by-Step Follow-Along Checklist">
        <div class="docs-card-bar">
          <div>
            <h3 class="docs-card-heading">✅ Step-by-Step Follow-Along Checklist</h3>
            <span class="docs-progress-text" data-docs-role="progress-text">${escapeHtml(completedCount)} / ${escapeHtml(totalSteps)} Steps Completed</span>
          </div>
          <div class="docs-progress-controls">
            <progress class="docs-progress" value="${escapeHtml(completedCount)}" max="${escapeHtml(totalSteps)}" aria-label="Guide checklist completion"></progress>
            <button type="button" class="docs-btn docs-btn--secondary docs-btn--sm" data-docs-action="reset-checklist">↺ Reset Checklist</button>
          </div>
        </div>

        <ol class="docs-steps-list">
          ${guide.steps.map((step, idx) => {
            const isDone = Boolean(progressSet?.has(idx));
            const inputId = `docs-step-${guide.id}-${idx}`;
            return `
              <li class="docs-step-item${isDone ? ' is-done' : ''}">
                <label class="docs-step-label" for="${escapeHtml(inputId)}">
                  <input
                    type="checkbox"
                    id="${escapeHtml(inputId)}"
                    class="docs-step-check"
                    data-docs-step-index="${escapeHtml(idx)}"
                    ${isDone ? 'checked' : ''}
                  >
                  <span class="docs-step-num">${escapeHtml(idx + 1)}</span>
                  <span class="docs-step-body">
                    <strong class="docs-step-title">${escapeHtml(step.title)}</strong>
                    <span class="docs-step-detail">${escapeHtml(step.detail)}</span>
                    <code class="docs-selector-pill">${escapeHtml(step.selector)}</code>
                  </span>
                </label>
              </li>
            `;
          }).join('')}
        </ol>
      </section>

      <!-- Copy-Paste CLI & REST API Recipes -->
      <section class="docs-card docs-recipes-card" aria-label="CLI and REST API Recipes">
        <h3 class="docs-card-heading">💻 Copy-Paste CLI &amp; REST API Recipes</h3>
        <div class="docs-snippets-stack">
          ${guide.cliSnippets.map((snippet, idx) => `
            <div class="docs-snippet-box">
              <div class="docs-snippet-head">
                <div class="docs-snippet-meta">
                  <span class="docs-pill docs-pill--accent">${escapeHtml(snippet.lang)}</span>
                  <strong class="docs-snippet-label">${escapeHtml(snippet.label)}</strong>
                </div>
                <button type="button" class="docs-btn docs-btn--secondary docs-btn--xs" data-docs-copy-index="${escapeHtml(idx)}">📋 Copy</button>
              </div>
              <pre class="docs-code-block"><code class="language-${escapeHtml(snippet.lang)}">${escapeHtml(snippet.code)}</code></pre>
            </div>
          `).join('')}
        </div>
      </section>

      <!-- Options / Modes / Parameters Table -->
      <section class="docs-card" aria-label="Options, Modes and Parameters">
        <h3 class="docs-card-heading">🎛️ Options, Modes &amp; Parameters</h3>
        <div class="docs-table-wrap">
          <table class="docs-table">
            <thead>
              <tr>
                <th>Option / Mode</th>
                <th>Default</th>
                <th>Behavior &amp; Scope</th>
              </tr>
            </thead>
            <tbody>
              ${guide.parametersTable.map(row => `
                <tr>
                  <td><code class="docs-code-inline">${escapeHtml(row.name)}</code></td>
                  <td><span class="docs-pill docs-pill--neutral">${escapeHtml(row.defaultVal)}</span></td>
                  <td>${escapeHtml(row.description)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>

      <!-- REST API Endpoints & RBAC Table -->
      <section class="docs-card" aria-label="REST API Endpoints and RBAC Permissions">
        <h3 class="docs-card-heading">🔌 REST API Endpoints &amp; RBAC Permissions</h3>
        <div class="docs-table-wrap">
          <table class="docs-table">
            <thead>
              <tr>
                <th>Method &amp; Path</th>
                <th>RBAC Permission</th>
                <th>Purpose</th>
              </tr>
            </thead>
            <tbody>
              ${guide.apiEndpoints.map(ep => `
                <tr>
                  <td><span class="docs-pill docs-pill--accent">${escapeHtml(ep.method)}</span> <code class="docs-code-inline">${escapeHtml(ep.path)}</code></td>
                  <td><code class="docs-code-inline">${escapeHtml(ep.permission)}</code></td>
                  <td>${escapeHtml(ep.description)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>

      <!-- Troubleshooting & Error States Table -->
      <section class="docs-card" aria-label="Troubleshooting and HTTP Error States">
        <h3 class="docs-card-heading">🛟 Troubleshooting &amp; Error States</h3>
        <div class="docs-table-wrap">
          <table class="docs-table">
            <thead>
              <tr>
                <th>Symptom / HTTP Error</th>
                <th>Cause</th>
                <th>Fix / Remediation</th>
              </tr>
            </thead>
            <tbody>
              ${guide.troubleshooting.map(item => `
                <tr>
                  <td><strong>${escapeHtml(item.symptom)}</strong></td>
                  <td>${escapeHtml(item.cause)}</td>
                  <td>${escapeHtml(item.fix)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>

      <!-- Sequential Course Navigation Footer -->
      <nav class="docs-guide-footer" aria-label="Guide Sequential Navigation">
        ${prevGuide
          ? `<button type="button" class="docs-btn docs-btn--secondary" data-docs-guide="${escapeHtml(prevGuide.id)}">← Prev Guide: ${escapeHtml(prevGuide.shortTitle)}</button>`
          : `<button type="button" class="docs-btn docs-btn--secondary" data-docs-guide="overview">← Overview</button>`}
        <span class="docs-muted">Guide ${escapeHtml(guide.number)} of ${escapeHtml(DOCS_GUIDES.length)}</span>
        ${nextGuide
          ? `<button type="button" class="docs-btn docs-btn--primary" data-docs-guide="${escapeHtml(nextGuide.id)}">Next Guide: ${escapeHtml(nextGuide.shortTitle)} →</button>`
          : `<button type="button" class="docs-btn docs-btn--primary" data-docs-guide="overview">🏠 Back to Overview →</button>`}
      </nav>
    </article>
  `;
}

/**
 * Mounts the 2-column Interactive Documentation & Video Guides workspace into `rootEl`.
 */
export function renderDocsHubPanel(rootEl, options = {}) {
  if (!rootEl) return null;

  const standalone = Boolean(options.standalone);
  const onNavigateToFeature = typeof options.onNavigateToFeature === 'function'
    ? options.onNavigateToFeature
    : null;

  let activeGuideId = options.initialGuideId
    ? resolveGuideIdFromHash(String(options.initialGuideId))
    : 'overview';
  let searchQuery = '';
  let activeCategory = 'all';
  const mediaModeByGuide = new Map();
  const progressMap = loadSavedProgressMap();

  const initialFiltered = filterDocsGuides(DOCS_GUIDES, { query: searchQuery, category: activeCategory });
  const initialStageHtml = activeGuideId === 'overview'
    ? buildOverviewStageHtml(initialFiltered, { query: searchQuery, category: activeCategory, progressMap, standalone })
    : buildGuideStageHtml(DOCS_GUIDE_BY_ID.get(activeGuideId), {
        mediaMode: mediaModeByGuide.get(activeGuideId) || 'mp4',
        progressSet: progressMap.get(activeGuideId),
        standalone
      });

  rootEl.innerHTML = `
    <div class="docs-hub-shell" data-docs-standalone="${standalone ? 'true' : 'false'}">
      <aside class="docs-sidebar" aria-label="Documentation Guide Navigator">
        <div class="docs-sidebar-head">
          <h2 class="docs-sidebar-title">📚 Guides &amp; Videos</h2>
          <span class="docs-pill docs-pill--accent">9 Modules</span>
        </div>

        <div class="docs-search-wrap">
          <label for="docs-search-input" class="docs-sr-only">Search documentation guides, CLI flags, API routes, or error codes</label>
          <input
            type="search"
            id="docs-search-input"
            class="docs-search-input"
            placeholder="Search guides, flags, HTTP codes..."
            autocomplete="off"
            spellcheck="false"
          >
        </div>

        <div class="docs-category-pills" role="group" aria-label="Filter guides by category">
          ${DOCS_CATEGORIES.map(cat => `
            <button
              type="button"
              class="docs-cat-pill${cat.id === 'all' ? ' is-active' : ''}"
              data-docs-category="${escapeHtml(cat.id)}"
              aria-pressed="${cat.id === 'all' ? 'true' : 'false'}"
            >
              ${escapeHtml(cat.icon)} ${escapeHtml(cat.label)}
            </button>
          `).join('')}
        </div>

        <button
          type="button"
          id="docs-nav-overview"
          class="docs-nav-overview-btn${activeGuideId === 'overview' ? ' is-active' : ''}"
          data-docs-guide="overview"
          ${activeGuideId === 'overview' ? 'aria-current="page"' : ''}
        >
          <span>🏠 Overview &amp; Quickstart</span>
          <span class="docs-pill docs-pill--neutral">Home</span>
        </button>

        <nav class="docs-nav-list" id="docs-nav-list" aria-label="Feature Guides">
          ${buildNavListHtml(initialFiltered, activeGuideId, progressMap)}
        </nav>
      </aside>

      <section id="docs-stage" class="docs-stage" aria-live="polite">
        ${initialStageHtml}
      </section>
    </div>
  `;

  const searchInputEl = rootEl.querySelector('#docs-search-input');
  const navListEl = rootEl.querySelector('#docs-nav-list');
  const overviewNavBtn = rootEl.querySelector('#docs-nav-overview');
  const stageEl = rootEl.querySelector('#docs-stage');
  const categoryButtons = Array.from(rootEl.querySelectorAll('[data-docs-category]') || []);

  function pausePlayingMedia() {
    try {
      const videos = rootEl.querySelectorAll?.('video');
      if (videos) {
        for (const video of videos) {
          video.pause?.();
        }
      }
    } catch {
      // Ignore media pause failures in non-browser mocks
    }
  }

  function updateSidebarChrome() {
    const filtered = filterDocsGuides(DOCS_GUIDES, { query: searchQuery, category: activeCategory });
    if (overviewNavBtn) {
      const isOverview = activeGuideId === 'overview';
      overviewNavBtn.classList.toggle('is-active', isOverview);
      if (isOverview) overviewNavBtn.setAttribute('aria-current', 'page');
      else overviewNavBtn.removeAttribute('aria-current');
    }

    for (const btn of categoryButtons) {
      const catId = btn.getAttribute('data-docs-category');
      const isActive = catId === activeCategory;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    }

    if (navListEl) {
      navListEl.innerHTML = buildNavListHtml(filtered, activeGuideId, progressMap);
    }
    return filtered;
  }

  function attachMediaErrorHandlers() {
    if (!stageEl || typeof stageEl.querySelector !== 'function') return;
    const alertEl = stageEl.querySelector('[data-docs-role="media-alert"]');
    const videoEl = stageEl.querySelector('video.docs-video');
    const sourceEl = stageEl.querySelector('video.docs-video source');
    const gifEl = stageEl.querySelector('img.docs-gif');

    const showMediaFailure = kind => {
      if (!alertEl) return;
      alertEl.classList.remove('docs-hidden');
      alertEl.textContent = kind === 'mp4'
        ? '⚠️ MP4 video could not load. Click "🎞️ Animated GIF" above, or if running Docker run "docker compose up -d" to mount ./docs/media.'
        : '⚠️ Animated GIF could not load. If running Docker, run "docker compose up -d" to mount ./docs/media into the container.';
    };

    if (videoEl && typeof videoEl.addEventListener === 'function') {
      videoEl.addEventListener('error', () => showMediaFailure('mp4'));
    }
    if (sourceEl && typeof sourceEl.addEventListener === 'function') {
      sourceEl.addEventListener('error', () => showMediaFailure('mp4'));
    }
    if (gifEl && typeof gifEl.addEventListener === 'function') {
      gifEl.addEventListener('error', () => showMediaFailure('gif'));
    }
  }

  function renderStage(filtered) {
    if (!stageEl) return;
    if (activeGuideId === 'overview') {
      stageEl.innerHTML = buildOverviewStageHtml(filtered, {
        query: searchQuery,
        category: activeCategory,
        progressMap,
        standalone
      });
    } else {
      const guide = DOCS_GUIDE_BY_ID.get(activeGuideId);
      if (!guide) {
        activeGuideId = 'overview';
        stageEl.innerHTML = buildOverviewStageHtml(filtered, {
          query: searchQuery,
          category: activeCategory,
          progressMap,
          standalone
        });
        return;
      }
      stageEl.innerHTML = buildGuideStageHtml(guide, {
        mediaMode: mediaModeByGuide.get(guide.id) || 'mp4',
        progressSet: progressMap.get(guide.id),
        standalone
      });
      attachMediaErrorHandlers();
    }
  }

  attachMediaErrorHandlers();

  function setGuide(rawGuideId, { updateHash = standalone } = {}) {
    pausePlayingMedia();
    const resolved = resolveGuideIdFromHash(String(rawGuideId ?? 'overview'));
    activeGuideId = resolved;

    if (standalone && updateHash && typeof window !== 'undefined' && window.history?.replaceState) {
      const targetHash = resolved === 'overview' ? '#overview' : `#${resolved}`;
      if (window.location?.hash !== targetHash) {
        try {
          window.history.replaceState(null, '', targetHash);
        } catch {
          // Ignore restricted history updates
        }
      }
    }

    const filtered = updateSidebarChrome();
    renderStage(filtered);
    try {
      stageEl?.scrollTo?.({ top: 0, behavior: 'smooth' });
    } catch {
      // Ignore scroll errors in mock DOM
    }
  }

  function resetFilters() {
    searchQuery = '';
    activeCategory = 'all';
    if (searchInputEl) searchInputEl.value = '';
    const filtered = updateSidebarChrome();
    if (activeGuideId === 'overview') {
      renderStage(filtered);
    }
  }

  function flashCopyButton(btnEl) {
    if (!btnEl) return;
    const prevText = btnEl.textContent;
    btnEl.textContent = '✓ Copied!';
    btnEl.classList.add('is-copied');
    setTimeout(() => {
      btnEl.textContent = prevText || '📋 Copy';
      btnEl.classList.remove('is-copied');
    }, 1800);
  }

  searchInputEl?.addEventListener?.('input', () => {
    searchQuery = searchInputEl.value || '';
    const filtered = updateSidebarChrome();
    if (activeGuideId === 'overview') {
      renderStage(filtered);
    }
  });

  rootEl.addEventListener?.('click', async evt => {
    const target = evt.target;
    if (!target || typeof target.closest !== 'function') return;

    const catBtn = target.closest('[data-docs-category]');
    if (catBtn) {
      activeCategory = catBtn.getAttribute('data-docs-category') || 'all';
      const filtered = updateSidebarChrome();
      if (activeGuideId === 'overview') {
        renderStage(filtered);
      }
      return;
    }

    const clearBtn = target.closest('[data-docs-action="clear-filters"]');
    if (clearBtn) {
      resetFilters();
      return;
    }

    const mediaBtn = target.closest('[data-docs-media]');
    if (mediaBtn && activeGuideId !== 'overview') {
      const nextMode = mediaBtn.getAttribute('data-docs-media') === 'gif' ? 'gif' : 'mp4';
      pausePlayingMedia();
      mediaModeByGuide.set(activeGuideId, nextMode);
      const filtered = updateSidebarChrome();
      renderStage(filtered);
      return;
    }

    const resetChecklistBtn = target.closest('[data-docs-action="reset-checklist"]');
    if (resetChecklistBtn && activeGuideId !== 'overview') {
      progressMap.delete(activeGuideId);
      persistProgressMap(progressMap);
      const filtered = updateSidebarChrome();
      renderStage(filtered);
      return;
    }

    const copySnippetBtn = target.closest('[data-docs-copy-index]');
    if (copySnippetBtn && activeGuideId !== 'overview') {
      const guide = DOCS_GUIDE_BY_ID.get(activeGuideId);
      const idx = Number(copySnippetBtn.getAttribute('data-docs-copy-index'));
      const snippet = guide?.cliSnippets?.[idx];
      if (snippet) {
        await copyTextSafe(snippet.code);
        flashCopyButton(copySnippetBtn);
      }
      return;
    }

    const copyLiteralBtn = target.closest('[data-docs-copy-literal]');
    if (copyLiteralBtn) {
      await copyTextSafe(copyLiteralBtn.getAttribute('data-docs-copy-literal') || '');
      flashCopyButton(copyLiteralBtn);
      return;
    }

    const tryBtn = target.closest('[data-docs-action="try-in-scanner"]');
    if (tryBtn) {
      const tab = tryBtn.getAttribute('data-tab-target') || 'new-scan';
      const subtab = tryBtn.getAttribute('data-subtab-target') || null;
      if (onNavigateToFeature) {
        evt.preventDefault?.();
        onNavigateToFeature({ tab, subtab, guideId: activeGuideId });
      } else if (typeof window !== 'undefined' && tryBtn.tagName === 'BUTTON') {
        const currentGuide = DOCS_GUIDE_BY_ID.get(activeGuideId);
        if (currentGuide) {
          window.location.assign?.(buildScannerJumpHref(currentGuide));
        }
      }
      return;
    }

    const guideBtn = target.closest('[data-docs-guide]');
    if (guideBtn) {
      setGuide(guideBtn.getAttribute('data-docs-guide'));
      return;
    }

    const cardEl = target.closest('[data-docs-card-guide]');
    if (cardEl && !target.closest('a, button, input')) {
      setGuide(cardEl.getAttribute('data-docs-card-guide'));
    }
  });

  rootEl.addEventListener?.('change', evt => {
    const target = evt.target;
    if (!target || typeof target.matches !== 'function') return;
    if (!target.matches('.docs-step-check') || activeGuideId === 'overview') return;

    const guide = DOCS_GUIDE_BY_ID.get(activeGuideId);
    if (!guide) return;
    const stepIdx = Number(target.getAttribute('data-docs-step-index'));
    if (!Number.isInteger(stepIdx) || stepIdx < 0 || stepIdx >= guide.steps.length) return;

    let set = progressMap.get(guide.id);
    if (!set) {
      set = new Set();
      progressMap.set(guide.id, set);
    }
    if (target.checked) set.add(stepIdx);
    else set.delete(stepIdx);

    persistProgressMap(progressMap);

    const stepItem = target.closest?.('.docs-step-item');
    stepItem?.classList?.toggle?.('is-done', Boolean(target.checked));

    const progressTextEl = stageEl?.querySelector?.('[data-docs-role="progress-text"]');
    if (progressTextEl) {
      progressTextEl.textContent = `${set.size} / ${guide.steps.length} Steps Completed`;
    }
    const progressEl = stageEl?.querySelector?.('.docs-progress');
    if (progressEl) {
      progressEl.value = set.size;
      progressEl.setAttribute?.('value', String(set.size));
    }
    updateSidebarChrome();
  });

  return {
    setGuide,
    getActiveGuideId: () => activeGuideId
  };
}
