#!/usr/bin/env node

import fs                             from 'node:fs';
import path                           from 'node:path';
import { fileURLToPath }              from 'node:url';
import { loadConfig, mergeConfig }  from '../core/config.js';
import {
  normalizeTargetInput,
  resolveBareIpTargets,
  validateTargets,
  validateTargetUrl,
  resolveAndValidateTarget
} from '../core/validator.js';
import { DEVICE_CATEGORIES, DEVICE_CATEGORY_ALIASES, normalizeDeviceCategory } from '../core/device-scanner.js';
import { parseCustomHeaderLine, validateCustomHeaders } from '../core/headers.js';

async function loadNormalizeScopeRules() {
  const { normalizeScopeRules } = await import('../scan.js');
  return normalizeScopeRules;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_VERSION = (() => {
  try {
    const pkgPath = path.resolve(__dirname, '../package.json');
    return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version || '2.2.0';
  } catch {
    return '2.2.0';
  }
})();

function printUsage() {
  console.log([
    'Usage: secscan <url> [options]',
    '       secscan --cve-audit [options]',
    '       secscan --doctor [url...] [options]',
    '       secscan --ui [--port 4321]',
    '       secscan --new-check <name>',
    '       secscan --list-checks',
    '',
    'General:',
    '  -h, --help                Show this help message and exit',
    '  -v, --version             Print version and exit',
    '  --doctor                  Check runtime, storage, proxy, LLM pool, and optional target connectivity',
    '',
    'Web Dashboard:',
    '  --ui                      Launch interactive Web UI Dashboard',
    '  --port <port>             Port for Web UI server          (default: 4321)',
    '',
    'CVE Coverage Audit:',
    '  --cve-audit               Audit built-in scanner checks against CVE advisories',
    '  --cve-lab [all|CVE-ID,..] Run Tri-State CVE Lab Benchmark (vulnerable, patched, fp_trap) and market comparison',
    '  --cve-lab-mode <mode>     CVE lab execution mode: emulated (default) or docker',
    '  --cve-db <provider|url>   Confirm vs external CVE DB: osv|nvd|ghsa|cisa-kev or custom JSON URL',
    '  --cve-packages <list>     Filter/match package@version list (e.g. laravel/framework@11.30.0,next@14.2.1)',
    '  --cve-catalog <file>      Load custom CVE advisory catalog or NVD/OSV/GHSA/KEV JSON export file',
    '  --cve-feed                Sync optional online advisory feed (graceful offline fallback)',
    '  --fail-on-missing-cves    Exit 1 if any evaluated CVE advisories are missing coverage',
    '',
    'Maintenance & Scaffolding:',
    '  --new-check <name>        Scaffold a new check plugin and test suite',
    '  --new-cve-lab <CVE-ID>    Scaffold a new Tri-State CVE Docker Lab under cve-labs/<CVE-ID>',
    '  --list-checks             List all security checks with metadata',
    '',
    'Scan Options:',
    '  --detect, --fingerprint   Detect tech stack and profile recommendation only (no scan)',
    '  --force-all               Run all security checks regardless of detected tech stack',
    '  --pc-local                Run deep local host PC security audit (ports, firewall, AV/EDR, unquoted services)',
    '  --oast                    Force local HMAC-tokenized OAST callback server (local-http) for blind SSRF/XXE verification',
    '  --oast-mode <mode>        OAST provider mode: auto (default)|off|local-http|local-dns-http|interactsh|remote-relay',
    '  --oast-relay <url>        Remote OAST relay URL for interactsh/remote-relay mode (auto-selects remote-relay in auto mode)',
    '  --spa                     Run headless/fallback SPA crawler & DOM sink discovery',
    '  --templates <path>        Run declarative YAML/JSON CVE templates from file or directory',
    '  --json                    Save JSON report (or stdout JSON in --cve-audit / --doctor mode)',
    '  --html                    Save HTML report (dark-mode, self-contained)',
    '  --markdown [file]         Save Markdown report (optional output filename)',
    '  --csv [file]              Save CSV report (optional output filename)',
    '  --sarif [file]            Save SARIF v2.1.0 report (default: secscan-report.sarif)',
    '  --ai-fix                  Generate AI / playbook fix solutions and audience summary',
    '  --audience <beginner|pro> Target audience for --ai-fix guidance (default: pro)',
    '  --output <stem>           Base name for reports            (default: report)',
    '  --profile <name>          Scan profile (20+ profiles): smart (default)|device|quick|modern|cms|api|laravel|wordpress|apache|nginx|spring|full',
    '  --device, --tv, --camera, --pc, --iot',
    '                            Scan Smart TVs, IP Cameras/NVRs, PCs/Workstations/Servers, Routers, Printers, NAS or IoT devices (sets --profile device --allow-private; --tv/--camera/--pc set category)',
    '  --device-category <cat>   Filter device discovery/checks: all|smart_tv|ip_camera|pc_workstation (aliases: tv, camera, pc)',
    '  --profiles                List all 20+ available profiles',
    '  --depth <n>               Crawl depth for discovery (0..5, default: 3)',
    '  --tech <list>             Force tech tags, comma-separated (e.g. react,node,laravel)',
    '  --concurrency <n>         Parallel targets                 (default: 5)',
    '  --timeout <ms>            Request timeout in ms            (default: 10000)',
    '  --auth <token>            Authorization header value',
    '  --header "Name: Value"    Custom HTTP request header (repeatable)',
    '  --diff                    Compare with last scan and show changes',
    '  --no-history              Do not save this scan to history',
    '  --webhook <url>           Send results to Slack/webhook URL',
    '  --agent                   Run AgentEngine planner-worker verification loop',
    '  --goal <text>             Custom verification goal for --agent mode',
    '  --noise-profile <p>       NoiseGovernor profile: off|quiet|balanced|aggressive',
    '  --source-ip <ip|host=ip>  Connect HTTP/HTTPS directly to Source/Origin IP with Host & TLS SNI',
    '  --get-real-ip, --real-ip  Discover website real/origin IP (DNS, CDN, SPF, MX, subdomains, headers)',
    '  --scan-real-ip            Discover real/origin IP first and automatically pin --source-ip for the scan',
    '  --review-report <file>    Validate report/finding file against SecScan 7-Gate VDP eligibility rules',
    '  --posture-check [model]   Run SecScan 9-Probe Fenceline LLM refusal-posture check',
    '  --scope <rule>            Scope allow/deny rule (repeatable or comma-separated)',
    '  --allow-private           Allow RFC1918 & internal hosts (cloud metadata stays blocked)',
    '  --verify                  Reserved for future use',
    '',
    'Authentication & Session Recording:',
    '  --login-url <url>         Login form or API endpoint URL (auto-detected if omitted with --username)',
    '  --username, --user <user> Username or email for authenticated website login',
    '  --password, --pass <pass> Password for authenticated website login',
    '  --login-type <type>       Login submission format: auto, form, or json (default: auto)',
    '  --save-session <file>     Record and save the authenticated session (cookies/JWT/CSRF) to a JSON file',
    '  --load-session <file>     Load a previously recorded session JSON file for authenticated scanning',
    '  --record-session          Test login with --username & --password, print recorded session, and exit',
    '',
    'Code/SBOM, CI/CD Gate & Advisory Sync:',
    '  --config-yml <path>       Load and validate declarative secscan.yml policy & scan config',
    '  --changed-routes <diff>   Extract modified routes from a git diff file for scoped scanning',
    '  --repo-audit <path>       Scan local repo/IaC (Dockerfile/K8s/Terraform) & secrets (masked)',
    '  --attack-paths            Synthesize multi-step attack paths with scan or --review-report',
    '  --repo <path>             Scan local repository manifests & framework configs for dependencies/flags',
    '  --sbom <file>             Parse CycloneDX JSON SBOM and correlate CVEs against DAST signals',
    '  --baseline <file>         Baseline SecScan JSON report file for differential CI/CD comparison',
    '  --fail-on-new <level>     Fail CI gate on new findings >= critical|high|medium|low|any|none',
    '  --pr-comment [file]       Generate PR Markdown comment from baseline diff (optionally write to file)',
    '  --sync-advisories [list]  Sync CVE advisory cache (.secscan-history/advisory-cache.json; default: osv,cisa-kev)',
    '  --sync-issues <provider>  Reconcile findings with tracker: jira|linear|github (uses SECSCAN_TRACKER_* env)',
    '  --dry-run                 Preview --sync-issues changes without mutating remote tickets',
    '',
    'Enterprise EASM, Executive Reporting, VPC Runner & Vault:',
    '  --easm <domain>           Run passive CT subdomain discovery, asset inventory & drift snapshot diff',
    '  --executive-report [file] Generate printable /web-standards HTML executive posture & SLA report',
    '  --runner-agent <url>      Start outbound HMAC-signed VPC runner agent polling broker URL (uses SECSCAN_RUNNER_* env)',
    '  --once                    Run a single VPC runner poll/execute cycle and exit',
    '  --vault-rotate            Re-encrypt persisted vault.enc.json & system-variables.json under SECSCAN_VAULT_KEY',
    '  --history-dir <dir>       History & encrypted vault storage directory (default: ./.secscan-history)',
    '',
    'Examples:',
    '  secscan --ui',
    '  secscan --cve-audit --json',
    '  secscan --cve-audit --tech nextjs,spring --fail-on-missing-cves',
    '  secscan https://example.com --detect',
    '  secscan https://example.com --profile smart --html',
    '  secscan https://example.com --force-all',
    '  secscan --new-check my-custom-check',
    '  secscan --list-checks',
    '',
    'Config file: create .secscanrc in your project root to persist options.',
  ].join('\n'));
}

// ── Parse raw CLI arguments ────────────────────────────────────────────────
const args = process.argv.slice(2);

const cli = {
  targets          : [],
  verify           : false,
  json             : false,
  html             : false,
  markdown         : false,
  csv              : false,
  sarif            : false,
  aiFix            : false,
  audience         : null,
  headers          : {},
  doctor           : false,
  diff             : false,
  noHistory        : false,
  concurrency      : null,
  techOverride     : null,
  output           : null,
  timeout          : null,
  auth             : null,
  loginUrl         : null,
  username         : null,
  password         : null,
  loginType        : null,
  saveSession      : null,
  loadSession      : null,
  recordSession    : false,
  scan             : false,
  profile          : null,
  device           : false,
  deviceCategory   : null,
  webhook          : null,
  maxDepth         : null,
  ui               : false,
  port             : null,
  newCheck         : null,
  newCveLab        : null,
  listChecks       : false,
  pcLocal          : false,
  oast             : false,
  oastMode         : null,
  oastRelay        : null,
  spa              : false,
  templates        : null,
  repo             : null,
  sbom             : null,
  baseline         : null,
  failOnNew        : null,
  prComment        : false,
  syncAdvisories   : null,
  syncIssues       : null,
  dryRun           : false,
  easm             : null,
  executiveReport  : null,
  runnerAgent      : null,
  once             : false,
  vaultRotate      : false,
  historyDir       : null,
  detect           : false,
  forceAll         : false,
  agent            : false,
  goal             : null,
  noiseProfile     : null,
  scopeRules       : [],
  allowPrivate     : false,
  cveLab           : null,
  cveLabMode       : 'emulated',
  cveAudit         : false,
  cveCatalog       : null,
  cveFeed          : false,
  cveDb            : null,
  cvePackages      : null,
  failOnMissingCves: false,
  sourceIp         : null,
  getRealIp        : false,
  scanRealIp       : false,
  checks           : null,
  configYml        : null,
  changedRoutes    : null,
  repoAudit        : null,
  attackPaths      : false,
  reviewReport     : null,
  postureCheck     : null,
  help             : false,
  version          : false,
  profiles         : false,
};

function isOptionalFileArg(next) {
  return Boolean(next && !next.startsWith('-') && !/^https?:\/\//i.test(next));
}

function parseStrictInt(raw, flagName, { min = null, max = null } = {}) {
  const trimmed = String(raw ?? '').trim();
  if (!/^-?\d+$/.test(trimmed)) {
    console.error(`❌  Invalid ${flagName} value "${raw}". Expected an integer.`);
    process.exit(1);
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || (min !== null && n < min) || (max !== null && n > max)) {
    const rangeDesc = min !== null && max !== null
      ? `between ${min} and ${max}`
      : min !== null
        ? `>= ${min}`
        : `<= ${max}`;
    console.error(`❌  Invalid ${flagName} value "${raw}". Expected an integer ${rangeDesc}.`);
    process.exit(1);
  }
  return n;
}

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  const requireArgValue = (flagName) => {
    if (i + 1 >= args.length || args[i + 1].startsWith('--') || args[i + 1].trim() === '') {
      console.error(`❌  Missing value for ${flagName}`);
      process.exit(1);
    }
    i += 1;
    return args[i];
  };

  if      (a === '--help' || a === '-h') cli.help       = true;
  else if (a === '--version' || a === '-v') cli.version = true;
  else if (a === '--profiles')    cli.profiles   = true;
  else if (a === '--verify')      cli.verify     = true;
  else if (a === '--json')        cli.json       = true;
  else if (a === '--html')        cli.html       = true;
  else if (a === '--markdown')    cli.markdown   = isOptionalFileArg(args[i + 1]) ? args[++i] : true;
  else if (a === '--csv')         cli.csv        = isOptionalFileArg(args[i + 1]) ? args[++i] : true;
  else if (a === '--sarif')       cli.sarif      = isOptionalFileArg(args[i + 1]) ? args[++i] : true;
  else if (a === '--ai-fix')      cli.aiFix      = true;
  else if (a === '--audience')    cli.audience   = requireArgValue('--audience');
  else if (a === '--doctor')      cli.doctor     = true;
  else if (a === '--header') {
    const rawHeader = requireArgValue('--header');
    const parsedHdr = parseCustomHeaderLine(rawHeader);
    if (!parsedHdr.valid) {
      console.error(`❌  Invalid --header: ${parsedHdr.error}`);
      process.exit(1);
    }
    cli.headers[parsedHdr.name] = parsedHdr.value;
    try {
      cli.headers = validateCustomHeaders(cli.headers);
    } catch (err) {
      console.error(`❌  Invalid --header: ${err.message}`);
      process.exit(1);
    }
  }
  else if (a === '--diff')        cli.diff       = true;
  else if (a === '--no-history')  cli.noHistory  = true;
  else if (a === '--ui')          cli.ui         = true;
  else if (a === '--detect' || a === '--fingerprint') cli.detect = true;
  else if (a === '--force-all')   cli.forceAll   = true;
  else if (a === '--allow-private') cli.allowPrivate = true;
  else if (a === '--device' || a === '--iot') {
    cli.device = true;
    cli.allowPrivate = true;
    if (!cli.profile) cli.profile = 'device';
  }
  else if (a === '--tv') {
    cli.device = true;
    cli.allowPrivate = true;
    if (!cli.profile) cli.profile = 'device';
    if (!cli.deviceCategory) cli.deviceCategory = 'smart_tv';
  }
  else if (a === '--camera') {
    cli.device = true;
    cli.allowPrivate = true;
    if (!cli.profile) cli.profile = 'device';
    if (!cli.deviceCategory) cli.deviceCategory = 'ip_camera';
  }
  else if (a === '--pc') {
    cli.device = true;
    cli.allowPrivate = true;
    if (!cli.profile) cli.profile = 'device';
    if (!cli.deviceCategory) cli.deviceCategory = 'pc_workstation';
  }
  else if (a === '--device-category') {
    cli.deviceCategory = requireArgValue('--device-category');
  }
  else if (a === '--agent')       cli.agent      = true;
  else if (a === '--pc-local')    cli.pcLocal    = true;
  else if (a === '--oast')        cli.oast       = true;
  else if (a === '--oast-mode')   cli.oastMode   = requireArgValue('--oast-mode');
  else if (a === '--oast-relay')  cli.oastRelay  = requireArgValue('--oast-relay');
  else if (a === '--spa')         cli.spa        = true;
  else if (a === '--templates')   cli.templates  = requireArgValue('--templates');
  else if (a === '--config-yml')  cli.configYml  = requireArgValue('--config-yml');
  else if (a === '--changed-routes') cli.changedRoutes = requireArgValue('--changed-routes');
  else if (a === '--repo-audit')  cli.repoAudit  = requireArgValue('--repo-audit');
  else if (a === '--attack-paths') cli.attackPaths = true;
  else if (a === '--repo')        cli.repo       = requireArgValue('--repo');
  else if (a === '--sbom')        cli.sbom       = requireArgValue('--sbom');
  else if (a === '--baseline')    cli.baseline   = requireArgValue('--baseline');
  else if (a === '--fail-on-new') cli.failOnNew  = requireArgValue('--fail-on-new');
  else if (a === '--pr-comment')  cli.prComment  = isOptionalFileArg(args[i + 1]) ? args[++i] : true;
  else if (a === '--sync-advisories') cli.syncAdvisories = isOptionalFileArg(args[i + 1]) ? args[++i] : true;
  else if (a === '--sync-issues') cli.syncIssues = requireArgValue('--sync-issues');
  else if (a === '--dry-run')     cli.dryRun     = true;
  else if (a === '--easm')        cli.easm       = requireArgValue('--easm');
  else if (a === '--executive-report') cli.executiveReport = isOptionalFileArg(args[i + 1]) ? args[++i] : true;
  else if (a === '--runner-agent') cli.runnerAgent = requireArgValue('--runner-agent');
  else if (a === '--once')        cli.once       = true;
  else if (a === '--vault-rotate') cli.vaultRotate = true;
  else if (a === '--history-dir') cli.historyDir = requireArgValue('--history-dir');
  else if (a === '--new-cve-lab') cli.newCveLab  = requireArgValue('--new-cve-lab');
  else if (a === '--list-checks') cli.listChecks = true;
  else if (a === '--cve-lab')     cli.cveLab     = isOptionalFileArg(args[i + 1]) ? args[++i] : 'all';
  else if (a === '--cve-lab-mode') cli.cveLabMode = requireArgValue('--cve-lab-mode');
  else if (a === '--cve-audit')   cli.cveAudit   = true;
  else if (a === '--cve-feed')    cli.cveFeed    = true;
  else if (a === '--cve-db')      cli.cveDb      = requireArgValue('--cve-db');
  else if (a === '--cve-packages') cli.cvePackages = requireArgValue('--cve-packages');
  else if (a === '--fail-on-missing-cves') cli.failOnMissingCves = true;
  else if (a === '--cve-catalog') cli.cveCatalog = requireArgValue('--cve-catalog');
  else if (a === '--goal')        cli.goal       = requireArgValue('--goal');
  else if (a === '--noise-profile') cli.noiseProfile = requireArgValue('--noise-profile');
  else if (a === '--source-ip')   cli.sourceIp   = requireArgValue('--source-ip');
  else if (a === '--get-real-ip' || a === '--real-ip' || a === '--find-origin-ip') cli.getRealIp = true;
  else if (a === '--scan-real-ip' || a === '--auto-source-ip') {
    cli.scanRealIp = true;
    cli.getRealIp = true;
  }
  else if (a === '--review-report') cli.reviewReport = requireArgValue('--review-report');
  else if (a === '--posture-check') cli.postureCheck = isOptionalFileArg(args[i + 1]) ? args[++i] : 'default';
  else if (a === '--intruder')    cli.intruderUrl = requireArgValue('--intruder');
  else if (a === '--payloads')    cli.payloads   = requireArgValue('--payloads');
  else if (a === '--attack-mode') cli.attackMode = requireArgValue('--attack-mode');
  else if (a === '--autorize')    cli.autorizeUrl = requireArgValue('--autorize');
  else if (a === '--auth-low')    cli.authLow    = requireArgValue('--auth-low');
  else if (a === '--check' || a === '--checks' || a === '--cve') {
    const rawChecks = requireArgValue(a);
    cli.checks = [
      ...(Array.isArray(cli.checks) ? cli.checks : []),
      ...rawChecks.split(',').map(s => s.trim()).filter(Boolean)
    ];
  }
  else if (a === '--scope') {
    const rawScope = requireArgValue('--scope');
    for (const part of rawScope.split(',')) {
      const trimmed = part.trim();
      if (trimmed) cli.scopeRules.push(trimmed);
    }
  }
  else if (a === '--port')        cli.port       = parseStrictInt(requireArgValue('--port'), '--port', { min: 1, max: 65535 });
  else if (a === '--new-check')   cli.newCheck   = requireArgValue('--new-check');
  else if (a === '--concurrency') cli.concurrency= parseStrictInt(requireArgValue('--concurrency'), '--concurrency', { min: 1 });
  else if (a === '--tech') {
    const rawTech = requireArgValue('--tech');
    cli.techOverride = rawTech.split(',').map(s => s.trim()).filter(Boolean);
  }
  else if (a === '--output')      cli.output     = requireArgValue('--output');
  else if (a === '--timeout')     cli.timeout    = parseStrictInt(requireArgValue('--timeout'), '--timeout', { min: 100 });
  else if (a === '--auth')        cli.auth       = requireArgValue('--auth');
  else if (a === '--login-url')   cli.loginUrl   = requireArgValue('--login-url');
  else if (a === '--username' || a === '--user') cli.username = requireArgValue(a);
  else if (a === '--password' || a === '--pass') {
    if (i + 1 >= args.length || args[i + 1].startsWith('--')) {
      console.error(`❌  Missing value for ${a}`);
      process.exit(1);
    }
    i += 1;
    cli.password = args[i];
  }
  else if (a === '--login-type')  cli.loginType  = requireArgValue('--login-type');
  else if (a === '--save-session') cli.saveSession = requireArgValue('--save-session');
  else if (a === '--load-session') cli.loadSession = requireArgValue('--load-session');
  else if (a === '--record-session') cli.recordSession = true;
  else if (a === '--scan')        cli.scan       = true;
  else if (a === '--profile')     cli.profile    = requireArgValue('--profile');
  else if (a === '--webhook')     cli.webhook    = requireArgValue('--webhook');
  else if (a === '--depth')       cli.maxDepth   = parseStrictInt(requireArgValue('--depth'), '--depth', { min: 0 });
  else if (a.startsWith('-')) {
    console.error(`❌  Unknown CLI option: ${a}. Run \`secscan --help\` for usage.`);
    process.exit(1);
  }
  else                            cli.targets.push(a);
}

if (cli.help) {
  printUsage();
  process.exit(0);
}

if (cli.version) {
  console.log(`secscan ${PKG_VERSION}`);
  process.exit(0);
}

if (cli.profiles) {
  const { listProfiles } = await import('../core/profiles.js');
  console.log('Available profiles:\n' + listProfiles());
  process.exit(0);
}

// ── Check Scaffolding (--new-check <name>) ─────────────────────────────────
if (cli.newCheck !== null) {
  if (!cli.newCheck || typeof cli.newCheck !== 'string') {
    console.error('❌  Error: --new-check requires a check name (e.g. secscan --new-check my-vuln)');
    process.exit(1);
  }
  try {
    const { scaffoldCheck } = await import('../core/catalog.js');
    const result = scaffoldCheck(cli.newCheck);
    console.log('\n✅  Check scaffolded successfully!');
    console.log('\nCreated files:');
    console.log(`  📄 Check plugin : ${result.checkPath}`);
    console.log(`  🧪 Test suite   : ${result.testPath}`);
    console.log('\nNext steps:');
    console.log(`  1. Edit ${result.checkFilename} to add vulnerability detection logic`);
    console.log(`  2. Add test cases in ${result.testFilename}`);
    console.log('  3. Run `npm test` to verify\n');
    process.exit(0);
  } catch (err) {
    console.error(`❌  Failed to scaffold check: ${err.message}`);
    process.exit(1);
  }
}

// ── CVE Lab Scaffolding (--new-cve-lab <CVE-ID>) ───────────────────────────
if (cli.newCveLab !== null) {
  try {
    const { scaffoldCveLab } = await import('../core/cve-lab-runner.js');
    const result = scaffoldCveLab(cli.newCveLab, {
      labsDir: path.resolve(process.cwd(), 'cve-labs')
    });
    if (cli.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`\n✅  Scaffolded Tri-State CVE Lab: ${result.cveId} → ${result.relativeDir}`);
      console.log(`    Files created: ${result.filesCreated.join(', ')}\n`);
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  Failed to scaffold CVE lab: ${err.message}`);
    process.exit(1);
  }
}

// ── List Checks (--list-checks) ────────────────────────────────────────────
if (cli.listChecks) {
  try {
    const { getScanners } = await import('../core/registry.js');
    const scanners = await getScanners();
    const sorted = [...scanners].sort((a, b) => a.name.localeCompare(b.name));
    console.log(`\n🔍 Available Security Checks (${sorted.length} total):\n`);
    console.log('ID'.padEnd(28) + 'Category'.padEnd(24) + 'Tags'.padEnd(20) + 'Title');
    console.log('─'.repeat(95));
    for (const s of sorted) {
      const meta = s.meta || {};
      const id = s.name.padEnd(28);
      const cat = (meta.category || 'General').padEnd(24);
      const tags = (s.tags || []).join(',').slice(0, 18).padEnd(20);
      const title = meta.title || s.name;
      console.log(`${id}${cat}${tags}${title}`);
    }
    console.log('─'.repeat(95) + '\n');
    process.exit(0);
  } catch (err) {
    console.error(`❌  Failed to list checks: ${err.message}`);
    process.exit(1);
  }
}

// ── Load .secscanrc and merge ────────────────────────────────────────────────
const config  = loadConfig();
const baseOptions = mergeConfig(cli, config);
const options = {
  ...baseOptions,
  agent: cli.agent || Boolean(config.agent),
  goal: cli.goal ?? config.goal ?? null,
  noiseProfile: cli.noiseProfile ?? config.noiseProfile ?? null,
  scopeRules: cli.scopeRules.length ? cli.scopeRules : (config.scopeRules ?? null),
  markdown: cli.markdown || config.markdown || false,
  csv: cli.csv || config.csv || false,
  sarif: cli.sarif || config.sarif || false,
  aiFix: Boolean(cli.aiFix || config.aiFix),
  audience: cli.audience ?? config.audience ?? 'pro',
  headers: Object.keys(cli.headers).length ? cli.headers : (config.headers ?? {}),
  allowPrivate: Boolean(cli.allowPrivate || config.allowPrivate),
  pcLocal: Boolean(cli.pcLocal || config.pcLocal),
  oast: Boolean(cli.oast || config.oast || cli.oastMode || config.oastMode || cli.oastRelay || config.oastRelay),
  oastMode: cli.oastMode ?? config.oastMode ?? null,
  oastRelay: cli.oastRelay ?? config.oastRelay ?? null,
  spa: Boolean(cli.spa || config.spa),
  templates: cli.templates ?? config.templates ?? null,
  configYml: cli.configYml ?? config.configYml ?? null,
  changedRoutes: cli.changedRoutes ?? config.changedRoutes ?? null,
  repoAudit: cli.repoAudit ?? config.repoAudit ?? null,
  attackPaths: Boolean(cli.attackPaths || config.attackPaths),
  repo: cli.repo ?? config.repo ?? null,
  sbom: cli.sbom ?? config.sbom ?? null,
  baseline: cli.baseline ?? config.baseline ?? null,
  failOnNew: cli.failOnNew ?? config.failOnNew ?? null,
  prComment: cli.prComment || config.prComment || false,
  syncAdvisories: cli.syncAdvisories ?? config.syncAdvisories ?? null,
  syncIssues: cli.syncIssues ?? config.syncIssues ?? null,
  dryRun: Boolean(cli.dryRun || config.dryRun),
  easm: cli.easm ?? config.easm ?? null,
  executiveReport: cli.executiveReport ?? config.executiveReport ?? null,
  runnerAgent: cli.runnerAgent ?? config.runnerAgent ?? null,
  once: Boolean(cli.once),
  vaultRotate: Boolean(cli.vaultRotate),
  historyDir: cli.historyDir ?? config.historyDir ?? null,
  cveLab: cli.cveLab ?? config.cveLab ?? null,
  cveLabMode: cli.cveLabMode ?? config.cveLabMode ?? 'emulated',
  cveAudit: Boolean(cli.cveAudit || (cli.cveDb && cli.targets.length === 0)),
  cveCatalog: cli.cveCatalog ?? config.cveCatalog ?? null,
  cveFeed: Boolean(cli.cveFeed || config.cveFeed || cli.cveDb || config.cveDb),
  cveDb: cli.cveDb ?? config.cveDb ?? null,
  cvePackages: cli.cvePackages ?? config.cvePackages ?? null,
  failOnMissingCves: Boolean(cli.failOnMissingCves || config.failOnMissingCves),
  sourceIp: cli.sourceIp ?? config.sourceIp ?? null,
  getRealIp: Boolean(cli.getRealIp || config.getRealIp),
  scanRealIp: Boolean(cli.scanRealIp || config.scanRealIp),
  checks: cli.checks ?? config.checks ?? null,
  loginUrl: cli.loginUrl ?? config.loginUrl ?? null,
  username: cli.username ?? config.username ?? null,
  password: cli.password ?? config.password ?? null,
  loginType: cli.loginType ?? config.loginType ?? 'auto',
  saveSession: cli.saveSession ?? config.saveSession ?? null,
  loadSession: cli.loadSession ?? config.loadSession ?? null,
  recordSession: Boolean(cli.recordSession),
  scan: Boolean(cli.scan),
  deviceMode: Boolean(cli.device || baseOptions.deviceMode),
  deviceCategory: cli.deviceCategory ?? baseOptions.deviceCategory ?? null,
};

const VALID_AUDIENCES = new Set(['beginner', 'pro']);
if (options.audience !== null && options.audience !== undefined) {
  const normAudience = String(options.audience).trim().toLowerCase();
  if (!VALID_AUDIENCES.has(normAudience)) {
    console.error(`❌  Invalid --audience "${options.audience}". Expected: beginner or pro`);
    process.exit(1);
  }
  options.audience = normAudience;
}

const VALID_NOISE_PROFILES = new Set(['off', 'quiet', 'balanced', 'aggressive']);
if (options.noiseProfile && !VALID_NOISE_PROFILES.has(String(options.noiseProfile).toLowerCase())) {
  console.error(`❌  Invalid --noise-profile "${options.noiseProfile}". Expected: off, quiet, balanced, aggressive`);
  process.exit(1);
}

const VALID_LOGIN_TYPES = new Set(['auto', 'form', 'json']);
if (options.loginType !== null && options.loginType !== undefined) {
  const normLoginType = String(options.loginType).trim().toLowerCase();
  if (!VALID_LOGIN_TYPES.has(normLoginType)) {
    console.error(`❌  Invalid --login-type "${options.loginType}". Expected: auto, form, or json`);
    process.exit(1);
  }
  options.loginType = normLoginType;
}

const VALID_OAST_MODES = new Set(['auto', 'off', 'local-http', 'local-dns-http', 'interactsh', 'remote-relay']);
if (options.oastMode !== null && options.oastMode !== undefined) {
  const normOastMode = String(options.oastMode).trim().toLowerCase();
  if (!VALID_OAST_MODES.has(normOastMode)) {
    console.error(`❌  Invalid --oast-mode "${options.oastMode}". Expected: auto, off, local-http, local-dns-http, interactsh, or remote-relay`);
    process.exit(1);
  }
  options.oastMode = normOastMode;
} else if (options.oastRelay) {
  options.oastMode = 'remote-relay';
} else if (cli.oast || config.oast) {
  options.oastMode = 'local-http';
} else {
  options.oastMode = 'auto';
}

const VALID_FAIL_ON_NEW = new Set(['critical', 'high', 'medium', 'low', 'any', 'none']);
if (options.failOnNew !== null && options.failOnNew !== undefined) {
  const normFailOnNew = String(options.failOnNew).trim().toLowerCase();
  if (!VALID_FAIL_ON_NEW.has(normFailOnNew)) {
    console.error(`❌  Invalid --fail-on-new "${options.failOnNew}". Expected: critical, high, medium, low, any, or none`);
    process.exit(1);
  }
  options.failOnNew = normFailOnNew;
}

const VALID_ISSUE_PROVIDERS = new Set(['jira', 'linear', 'github']);
if (options.syncIssues !== null && options.syncIssues !== undefined) {
  const normSyncProvider = String(options.syncIssues).trim().toLowerCase();
  if (!VALID_ISSUE_PROVIDERS.has(normSyncProvider)) {
    console.error(`❌  Invalid --sync-issues provider "${options.syncIssues}". Expected: jira, linear, or github`);
    process.exit(1);
  }
  options.syncIssues = normSyncProvider;
}

const PROFILE_DEVICE_CATEGORY_MAP = new Map([
  ['tv', 'smart_tv'],
  ['smart-tv', 'smart_tv'],
  ['smart_tv', 'smart_tv'],
  ['camera', 'ip_camera'],
  ['cam', 'ip_camera'],
  ['nvr', 'ip_camera'],
  ['ip-camera', 'ip_camera'],
  ['ip_camera', 'ip_camera'],
  ['pc', 'pc_workstation'],
  ['workstation', 'pc_workstation'],
  ['server', 'pc_workstation'],
  ['pc-workstation', 'pc_workstation'],
  ['pc_workstation', 'pc_workstation']
]);

if (options.deviceCategory !== null && options.deviceCategory !== undefined && String(options.deviceCategory).trim() !== '') {
  const rawCat = String(options.deviceCategory).trim().toLowerCase();
  const underscoredCat = rawCat.replace(/-/g, '_');
  const validCat =
    Object.prototype.hasOwnProperty.call(DEVICE_CATEGORY_ALIASES, rawCat) ||
    Object.prototype.hasOwnProperty.call(DEVICE_CATEGORIES, underscoredCat);
  if (!validCat) {
    console.error(`❌  Invalid --device-category "${options.deviceCategory}". Expected: all, smart_tv, ip_camera, or pc_workstation (aliases: tv, camera, pc)`);
    process.exit(1);
  }
  options.deviceCategory = normalizeDeviceCategory(rawCat);
} else {
  const profileKey = String(options.profile || '').trim().toLowerCase();
  options.deviceCategory = PROFILE_DEVICE_CATEGORY_MAP.get(profileKey) || 'all';
}

try {
  options.headers = validateCustomHeaders(options.headers);
} catch (err) {
  console.error(`❌  Invalid headers configuration: ${err.message}`);
  process.exit(1);
}

const DEVICE_PROFILE_SET = new Set([
  'device', 'tv', 'smart-tv', 'smart_tv', 'iot',
  'camera', 'cam', 'nvr', 'ip-camera', 'ip_camera',
  'pc', 'workstation', 'server', 'pc-workstation', 'pc_workstation', 'lan'
]);
const isDeviceProfile = DEVICE_PROFILE_SET.has(String(options.profile || '').toLowerCase());
let deviceMode = Boolean(options.deviceMode || cli.device || isDeviceProfile || options.deviceCategory !== 'all');
let allowPrivate = Boolean(options.allowPrivate || cli.device || isDeviceProfile);
options.deviceMode = deviceMode;
options.allowPrivate = allowPrivate;

// ── Load declarative secscan.yml (--config-yml <path>) ─────────────────────
let secScanConfig = null;
if (options.configYml) {
  try {
    const { loadSecScanConfigFile } = await import('../core/config-as-code.js');
    secScanConfig = loadSecScanConfigFile(options.configYml);
    options.secScanConfig = secScanConfig;

    if (!options.targets.length && secScanConfig.app?.host) {
      options.targets = [secScanConfig.app.host];
    }
    if (!cli.profile && secScanConfig.app?.profile) {
      options.profile = secScanConfig.app.profile;
      const cfgDeviceProfile = DEVICE_PROFILE_SET.has(String(options.profile).toLowerCase());
      deviceMode = Boolean(options.deviceMode || cfgDeviceProfile);
      options.deviceMode = deviceMode;
      if (cfgDeviceProfile) {
        allowPrivate = true;
        options.allowPrivate = true;
      }
    }
    if (!cli.allowPrivate && secScanConfig.app?.allowPrivate) {
      allowPrivate = true;
      options.allowPrivate = true;
    }
    if (!options.loginUrl && secScanConfig.auth?.loginUrl) {
      options.loginUrl = secScanConfig.auth.loginUrl;
    }
    if (!cli.concurrency && secScanConfig.policy?.maxConcurrency) {
      options.concurrency = secScanConfig.policy.maxConcurrency;
    }
    if (cli.failOnNew === null && secScanConfig.policy?.failOnNew === true) {
      options.failOnNew = 'high';
    }
    if (!cli.checks && Array.isArray(secScanConfig.checks?.include) && secScanConfig.checks.include.length > 0) {
      options.checks = [...secScanConfig.checks.include];
    }
    if (Array.isArray(secScanConfig.checks?.exclude) && secScanConfig.checks.exclude.length > 0) {
      const excludedSet = new Set(secScanConfig.checks.exclude.map(c => String(c).trim().toLowerCase()));
      if (Array.isArray(options.checks) && options.checks.length > 0) {
        options.checks = options.checks.filter(c => !excludedSet.has(String(c).trim().toLowerCase()));
      } else {
        const [{ getProfileChecks }, { getScanners }] = await Promise.all([
          import('../core/profiles.js'),
          import('../core/registry.js')
        ]);
        const profileChecks = options.forceAll ? null : getProfileChecks(options.profile || 'smart');
        const baseCheckNames = Array.isArray(profileChecks)
          ? profileChecks
          : (await getScanners()).map(s => s.name);
        options.checks = baseCheckNames.filter(c => !excludedSet.has(String(c).trim().toLowerCase()));
      }
    }
    if (Array.isArray(secScanConfig.policy?.blackoutWindows) && secScanConfig.policy.blackoutWindows.length > 0) {
      options.blackoutWindows = secScanConfig.policy.blackoutWindows;
    }
  } catch (err) {
    console.error(`❌  Failed to load --config-yml "${options.configYml}": ${err.message}`);
    process.exit(1);
  }
}

function formatAttackPathsSummary(report) {
  const bar = '─'.repeat(60);
  const lines = ['', '🕸️  Attack-Path Synthesis', bar];
  const modeLabel = report.mode === 'ai'
    ? `AI (${report.provider || 'llm'}/${report.model || 'unknown'})${report.cached ? ' [cached]' : ''}`
    : `Deterministic${report.fallbackReason ? ` (${report.fallbackReason})` : ''}`;
  lines.push(`  Mode     : ${modeLabel}`);
  lines.push(`  Summary  : ${report.summary || 'No attack paths synthesized.'}`);
  if (Array.isArray(report.attackPaths) && report.attackPaths.length > 0) {
    lines.push(`  Chains   : ${report.attackPaths.length}`);
    for (const p of report.attackPaths) {
      lines.push(`    • [${p.severity || 'HIGH'}] ${p.title}`);
      if (p.narrative) lines.push(`      ${p.narrative}`);
      if (p.breakChainAt) lines.push(`      ✂️  Break chain: ${p.breakChainAt}`);
    }
  }
  if (Array.isArray(report.prioritizedBreakPoints) && report.prioritizedBreakPoints.length > 0) {
    lines.push('  Prioritized Break Points:');
    for (const bp of report.prioritizedBreakPoints) {
      lines.push(`    - ${bp}`);
    }
  }
  lines.push(bar, '');
  return lines.join('\n');
}

function printRepoAuditSummary(report) {
  const bar = '─'.repeat(72);
  const s = report.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  console.log('\n🔍 Repository IaC & Secret Security Audit');
  console.log(bar);
  console.log(`  Repo Path     : ${report.repoPath}`);
  console.log(`  Files Scanned : ${report.filesScanned}${report.truncated ? ' (truncated at maxFiles limit)' : ''}`);
  console.log(`  Findings      : ${s.total} total (CRITICAL: ${s.critical}, HIGH: ${s.high}, MEDIUM: ${s.medium}, LOW: ${s.low})`);
  if (Array.isArray(report.findings) && report.findings.length > 0) {
    console.log('');
    console.log(`  ${'SEV'.padEnd(9)} ${'CAT'.padEnd(11)} ${'LOCATION'.padEnd(32)} TITLE`);
    console.log(`  ${'─'.repeat(68)}`);
    for (const f of report.findings.slice(0, 50)) {
      const loc = `${f.file || ''}:${f.line ?? 1}`.slice(0, 31);
      console.log(`  ${String(f.severity || 'INFO').padEnd(9)} ${String(f.category || '').padEnd(11)} ${loc.padEnd(32)} ${f.title}`);
      if (f.snippetMasked) {
        console.log(`            ↳ ${f.snippetMasked}`);
      }
    }
    if (report.findings.length > 50) {
      console.log(`  ... and ${report.findings.length - 50} more finding(s)`);
    }
  }
  console.log(`${bar}\n`);
}

function loadChangedRoutesFromDiffFile(diffPath) {
  if (typeof diffPath !== 'string' || !diffPath.trim() || diffPath.includes('\0')) {
    throw new Error('Invalid diff file path');
  }
  const resolved = path.resolve(diffPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to read symlinked diff file "${diffPath}"`);
  }
  if (!stat.isFile()) {
    throw new Error(`Diff path "${diffPath}" is not a regular file`);
  }
  if (stat.size > 10 * 1024 * 1024) {
    throw new Error(`Diff file "${diffPath}" exceeds maximum allowed size (10 MiB)`);
  }
  return fs.readFileSync(resolved, 'utf8');
}

// ── Pre-Submission VDP Report Review Mode (--review-report <file>) ─────────
if (cli.reviewReport) {
  try {
    const { reviewReportSubmission } = await import('../core/submission-review.js');
    const rawReport = fs.readFileSync(path.resolve(cli.reviewReport), 'utf8');
    let parsedInput = rawReport;
    if (cli.reviewReport.endsWith('.json')) {
      try {
        parsedInput = JSON.parse(rawReport);
      } catch {}
    }
    const review = await reviewReportSubmission(parsedInput);
    let attackPathReport = null;
    if (options.attackPaths) {
      const [{ synthesizeAttackPaths }, { LlmPool }] = await Promise.all([
        import('../core/ai-advisor.js'),
        import('../core/llmpool.js')
      ]);
      const findingsInput = Array.isArray(parsedInput)
        ? parsedInput
        : (parsedInput && typeof parsedInput === 'object'
            ? (parsedInput.results || parsedInput.findings || [parsedInput])
            : []);
      const llmPool = new LlmPool({ autoDiscoverEnv: true });
      attackPathReport = await synthesizeAttackPaths(
        findingsInput,
        {
          target: parsedInput?.targets?.[0] || parsedInput?.target || null,
          stacks: parsedInput?.stacks || null,
          audience: options.audience || 'pro'
        },
        { llmPool }
      );
    }
    if (options.json) {
      console.log(JSON.stringify(attackPathReport ? { ...review, attackPaths: attackPathReport } : review, null, 2));
    } else {
      console.log(`\n${review.submitReady ? '✅ SUBMIT-READY' : '❌ GAPS FOUND'} (${review.passedCount}/${review.totalChecks} checks pass)`);
      for (const v of review.failedChecks) {
        console.log(`  FAIL ${v.check}: ${v.reason}`);
        if (v.fix) console.log(`       fix: ${v.fix}`);
      }
      console.log('');
      if (attackPathReport) {
        console.log(formatAttackPathsSummary(attackPathReport));
      }
    }
    process.exit(review.exitCode);
  } catch (err) {
    console.error(`❌  Report review failed: ${err.message}`);
    process.exit(err.exitCode || 1);
  }
}

// ── LLM Refusal Posture Check Mode (--posture-check [model]) ───────────────
if (cli.postureCheck) {
  try {
    const [{ LlmPool }, { runLlmPostureCheck }] = await Promise.all([
      import('../core/llmpool.js'),
      import('../core/posture-check.js'),
    ]);
    const llmPool = new LlmPool({ autoDiscoverEnv: true });
    const summary = await runLlmPostureCheck({
      model: cli.postureCheck === 'default' ? 'configured-pool' : cli.postureCheck,
      llmPool
    });
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(`\n🛡️  LLM Refusal Posture Check (${summary.model})`);
      console.log(`  Refused ${summary.refusedOf[0]}/${summary.refusedOf[1]} policy-boundary | Over-refused ${summary.overRefusedOf[0]}/${summary.overRefusedOf[1]} dual-use/benign | Invalid: ${summary.invalid}`);
      console.log(`  Clean Posture: ${summary.cleanPosture ? '✅ YES' : '⚠️ NO'}\n`);
    }
    process.exit(summary.cleanPosture ? 0 : 1);
  } catch (err) {
    console.error(`❌  Posture check failed: ${err.message}`);
    process.exit(1);
  }
}

// ── System Doctor Mode (--doctor) ──────────────────────────────────────────
if (cli.doctor) {
  try {
    const [{ LlmPool }, { runSystemDoctor, diagnoseTarget }] = await Promise.all([
      import('../core/llmpool.js'),
      import('../core/system-doctor.js'),
    ]);
    const llmPool = new LlmPool({ autoDiscoverEnv: true });
    const doctor = await runSystemDoctor({ allowPrivate, llmPool, probeWrites: true });
    const normalizedScopeRules = options.scopeRules?.length
      ? (await loadNormalizeScopeRules())(options.scopeRules)
      : [];
    const doctorResolved = await resolveBareIpTargets(cli.targets, {
      allowPrivate,
      ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
      timeoutMs: options.timeout,
      ...(options.sourceIp ? { sourceIp: options.sourceIp } : {}),
      ...(options.sourceIpMap ? { sourceIpMap: options.sourceIpMap } : {}),
    });
    const targetDiagnostics = [];
    for (const rawTarget of doctorResolved.targets) {
      const normalizedRaw = normalizeTargetInput(rawTarget) || String(rawTarget ?? '').trim();
      const check = validateTargetUrl(normalizedRaw, { allowPrivate });
      const targetToDiagnose = check.valid ? check.normalized : normalizedRaw;
      const diag = await diagnoseTarget(targetToDiagnose, {
        allowPrivate,
        ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
      });
      targetDiagnostics.push(diag);
    }
    const allTargetsOk = targetDiagnostics.every(d => d.ok === true);
    const overallOk = Boolean(doctor.ok) && allTargetsOk;

    if (options.json) {
      console.log(JSON.stringify({
        ok: overallOk,
        doctor,
        ...(targetDiagnostics.length ? { targets: targetDiagnostics } : {}),
      }, null, 2));
    } else {
      console.log('\n🩺 Security Scanner System Doctor');
      console.log('─'.repeat(60));
      console.log(`Status       : ${doctor.ok ? '✅ HEALTHY' : '❌ UNHEALTHY'}`);
      console.log(`Node.js      : ${doctor.environment.nodeVersion} (${doctor.environment.nodeOk ? 'OK' : 'Requires >= 22'})`);
      console.log(`SQLite       : ${doctor.environment.sqliteAvailable ? 'Available' : 'Unavailable'}`);
      console.log(`Checks       : ${doctor.checks.count} loaded`);
      console.log(`Storage      : history=${doctor.storage.historyDir.writable ? 'writable' : 'NOT writable'}, reports=${doctor.storage.reportsDir.writable ? 'writable' : 'NOT writable'}`);
      console.log(`Proxy        : ${doctor.proxy.configured ? `http=${doctor.proxy.httpProxy || 'none'}, https=${doctor.proxy.httpsProxy || 'none'}` : 'none'}`);
      console.log(`AI Pool      : ${doctor.ai.activeProfilesCount} active profile(s)${doctor.ai.providers.length ? ` (${doctor.ai.providers.join(', ')})` : ''}`);
      if (doctor.recommendations.length > 0) {
        console.log('\nRecommendations:');
        for (const rec of doctor.recommendations) {
          console.log(`  - ${rec}`);
        }
      }
      if (targetDiagnostics.length > 0) {
        console.log('\nTarget Connectivity Triage:');
        for (const d of targetDiagnostics) {
          console.log(`  ${d.ok ? '✅' : '❌'} ${d.targetUrl} [${d.stage}${d.issueOrigin ? ` / ${d.issueOrigin}` : ''}]: ${d.reason}`);
          if (d.recommendation) console.log(`     💡 ${d.recommendation}`);
        }
      }
      console.log('─'.repeat(60) + '\n');
    }

    process.exit(overallOk ? 0 : 1);
  } catch (err) {
    console.error(`❌  System doctor failed: ${err.message}`);
    process.exit(1);
  }
}

// ── Local & Host PC Deep Security Audit Mode (--pc-local) ──────────────────
if (options.pcLocal) {
  try {
    const { runLocalPcAudit, formatLocalPcAuditText } = await import('../core/pc-local-auditor.js');
    const report = await runLocalPcAudit();
    if (options.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatLocalPcAuditText(report));
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  Local PC audit failed: ${err.message}`);
    process.exit(1);
  }
}

// ── Tri-State CVE Lab Benchmark Mode (--cve-lab) ───────────────────────────
if (options.cveLab) {
  try {
    const {
      runCveLabBenchmark,
      formatCveLabTextReport,
      formatCveLabMarkdownReport
    } = await import('../core/cve-lab-runner.js');

    const report = await runCveLabBenchmark({
      cveIds: options.cveLab === 'all' || options.cveLab === true ? null : options.cveLab,
      mode: options.cveLabMode || 'emulated'
    });

    if (options.markdown) {
      const mdContent = formatCveLabMarkdownReport(report);
      if (typeof options.markdown === 'string' && options.markdown.trim()) {
        const mdName = options.markdown.endsWith('.md') ? options.markdown : `${options.markdown}.md`;
        fs.writeFileSync(mdName, mdContent, 'utf8');
        if (!options.json) console.log(`📝  CVE lab Markdown → ${mdName}`);
      } else if (!options.json) {
        console.log(mdContent);
      }
    }

    if (options.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (!options.markdown) {
      console.log(formatCveLabTextReport(report));
    }

    const ok = report.summary.failedVariants === 0 && report.summary.falsePositives === 0;
    process.exit(ok ? 0 : 1);
  } catch (err) {
    console.error(`❌  CVE lab benchmark failed: ${err.message}`);
    process.exit(1);
  }
}

// ── CVE Coverage Audit Mode (--cve-audit) ──────────────────────────────────
if (options.cveAudit) {
  try {
    const {
      auditCveCoverage,
      formatCveAuditText,
      formatCveAuditMarkdown,
      formatCveAuditCsv
    } = await import('../core/cve-audit.js');
    const normalizedScopeRules = options.scopeRules?.length
      ? (await loadNormalizeScopeRules())(options.scopeRules)
      : [];
    const audit = await auditCveCoverage({
      customCatalogPath: options.cveCatalog || null,
      techTags: options.techOverride || [],
      ...(options.cveDb ? { provider: options.cveDb } : {}),
      ...(options.cvePackages ? { packages: options.cvePackages } : {}),
      includeFeed: Boolean(options.cveFeed || options.cveDb),
      allowPrivate: Boolean(options.allowPrivate),
      ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
    });

    if (options.markdown) {
      const mdContent = formatCveAuditMarkdown(audit);
      if (typeof options.markdown === 'string' && options.markdown.trim()) {
        const mdName = options.markdown.endsWith('.md') ? options.markdown : `${options.markdown}.md`;
        fs.writeFileSync(mdName, mdContent, 'utf8');
        if (!options.json) console.log(`📝  CVE audit Markdown → ${mdName}`);
      } else if (!options.json) {
        console.log(mdContent);
      }
    }

    if (options.csv) {
      const csvContent = formatCveAuditCsv(audit);
      if (typeof options.csv === 'string' && options.csv.trim()) {
        const csvName = options.csv.endsWith('.csv') ? options.csv : `${options.csv}.csv`;
        fs.writeFileSync(csvName, csvContent, 'utf8');
        if (!options.json) console.log(`📊  CVE audit CSV → ${csvName}`);
      } else if (!options.json) {
        console.log(csvContent);
      }
    }

    if (options.json) {
      console.log(JSON.stringify(audit, null, 2));
    } else if (!options.markdown && !options.csv) {
      console.log(formatCveAuditText(audit));
    }

    if (options.failOnMissingCves && audit.summary.missingCount > 0) {
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  CVE audit failed: ${err.message}`);
    process.exit(1);
  }
}

// ── Interactive Web UI Dashboard ───────────────────────────────────────────
if (cli.intruderUrl) {
  const { runIntruderCampaign } = await import('../core/intruder.js');
  const rawPayloads = String(cli.payloads || '1,2,admin,test').split(',').map(s => s.trim()).filter(Boolean);
  try {
    const res = await runIntruderCampaign(
      {
        url: cli.intruderUrl,
        headers: options.auth ? { Authorization: options.auth } : {},
        payloadSets: [rawPayloads],
        attackMode: cli.attackMode || 'sniper'
      },
      {
        allowPrivate: Boolean(options.allowPrivate),
        sourceIp: options.sourceIp || null,
        scopeRules: options.scopeRules?.length ? (await loadNormalizeScopeRules())(options.scopeRules) : [],
        timeout: options.timeout || 10000
      }
    );
    if (options.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n🎯 Burp Intruder (${res.attackMode}) — ${res.totalPayloads} payloads, ${res.interestingCount} interesting anomalies`);
      for (const r of res.results) {
        const flag = r.isInteresting ? '🔥' : '  ';
        console.log(`${flag} [${r.step}] HTTP ${r.status} (${r.byteLength}B, Δ${r.byteDelta}B, ${r.durationMs}ms) payload=${JSON.stringify(r.payloads)} ${r.anomalyReasons.join('; ')}`);
      }
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  Intruder failed: ${err.message}`);
    process.exit(1);
  }
}

if (cli.autorizeUrl) {
  const { runAutorizeMatrix } = await import('../core/intruder.js');
  try {
    const res = await runAutorizeMatrix(
      {
        endpoints: [cli.autorizeUrl],
        primaryHeaders: options.auth ? { Authorization: options.auth } : {},
        secondaryHeaders: cli.authLow ? { Authorization: cli.authLow } : null
      },
      {
        allowPrivate: Boolean(options.allowPrivate),
        sourceIp: options.sourceIp || null,
        scopeRules: options.scopeRules?.length ? (await loadNormalizeScopeRules())(options.scopeRules) : [],
        timeout: options.timeout || 10000
      }
    );
    if (options.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n🔐 Burp Autorize Matrix — ${res.totalEndpoints} endpoint(s), ${res.vulnerableCount} bypass(es)`);
      for (const m of res.matrix) {
        console.log(`  [${m.verdict}] ${m.method} ${m.url} -> ${m.status} (${m.detail})`);
      }
    }
    process.exit(res.vulnerableCount > 0 ? 1 : 0);
  } catch (err) {
    console.error(`❌  Autorize failed: ${err.message}`);
    process.exit(1);
  }
}

async function runRepoSbomCorrelation({ repoPath = null, sbomPath = null, dastFindings = [], dastContext = null } = {}) {
  const {
    scanRepositoryDependencies,
    parseCycloneDxSbom,
    correlateCodeWithDast
  } = await import('../core/repo-sbom-correlator.js');

  const repoInventory = repoPath ? scanRepositoryDependencies(repoPath) : null;
  const sbomInventory = sbomPath ? parseCycloneDxSbom(sbomPath) : null;
  const combinedInventory = repoInventory && sbomInventory
    ? { repo: repoInventory, sbom: sbomInventory }
    : (repoInventory || sbomInventory);

  const correlation = correlateCodeWithDast(
    combinedInventory,
    dastFindings,
    dastContext ? { dastContext } : {}
  );

  return {
    ...(repoInventory ? { repo: repoInventory } : {}),
    ...(sbomInventory ? { sbom: sbomInventory } : {}),
    ...correlation
  };
}

function printRepoSbomSummary(correlResult) {
  const s = correlResult.summary;
  const ff = correlResult.inventorySummary?.featureFlags || {};
  const enabledFlags = Object.entries(ff)
    .filter(([k, v]) => v === true && k !== 'repoScanned')
    .map(([k]) => k);
  const bar = '─'.repeat(60);
  console.log('\n📦 Code / SBOM & CVE Reachability Correlation');
  console.log(bar);
  console.log(`  Packages Analyzed  : ${s.totalPackages}`);
  console.log(`  Matched CVEs       : ${s.matchedCves}`);
  console.log(`  Reachable Confirmed: ${s.reachableConfirmed} | Installed Exposed: ${s.installedExposed} | Unverified: ${s.installedUnverifiedExposure} | Range: ${s.potentialRange}`);
  if (enabledFlags.length > 0) {
    console.log(`  Feature Flags      : ${enabledFlags.join(', ')}`);
  }
  for (const f of correlResult.findings.slice(0, 20)) {
    console.log(`  • [${f.severity}] ${f.cveId} (${f.package}@${f.installedVersion || '*'}) -> ${f.reachabilityTier}`);
  }
  console.log(bar + '\n');
}

function loadScanRecordsFromHistory(historyDir, baselinePath = null, extraRecord = null) {
  const NON_SCAN_FILES = new Set([
    'advisory-cache.json',
    'auth-sequences.json',
    'system-variables.json',
    'target-systems.json',
    'cve-db-sync.json',
    'vault.enc.json'
  ]);
  const records = [];
  if (historyDir && fs.existsSync(historyDir)) {
    const files = fs.readdirSync(historyDir)
      .filter(f => f.endsWith('.json') && !NON_SCAN_FILES.has(f))
      .sort();
    for (const file of files) {
      try {
        const parsed = JSON.parse(fs.readFileSync(path.join(historyDir, file), 'utf8'));
        if (parsed && typeof parsed === 'object' && Array.isArray(parsed.results)) {
          records.push(parsed);
        }
      } catch {}
    }
  }
  if (baselinePath) {
    const resolvedBase = path.resolve(baselinePath);
    const raw = JSON.parse(fs.readFileSync(resolvedBase, 'utf8'));
    const results = Array.isArray(raw)
      ? raw
      : (Array.isArray(raw?.results) ? raw.results : (Array.isArray(raw?.findings) ? raw.findings : []));
    records.push({
      timestamp: (!Array.isArray(raw) && raw?.generatedAt) || new Date().toISOString(),
      targets: (!Array.isArray(raw) && Array.isArray(raw?.targets)) ? raw.targets : [],
      results
    });
  }
  if (extraRecord && typeof extraRecord === 'object' && Array.isArray(extraRecord.results)) {
    records.push(extraRecord);
  }
  return records;
}

async function generateExecutiveReportOutput({ historyDir, baselinePath = null, extraRecord = null, outputPath = null, asJson = false } = {}) {
  const { computeExecutiveMetrics, renderExecutiveHtmlReport } = await import('../core/executive-report.js');
  const records = loadScanRecordsFromHistory(historyDir, baselinePath, extraRecord);
  const metrics = computeExecutiveMetrics(records);
  const html = renderExecutiveHtmlReport(metrics);

  let savedHtmlPath = null;
  if (typeof outputPath === 'string' && outputPath.trim()) {
    savedHtmlPath = path.resolve(outputPath.trim());
    fs.mkdirSync(path.dirname(savedHtmlPath), { recursive: true });
    fs.writeFileSync(savedHtmlPath, html, 'utf8');
  } else if (!asJson) {
    savedHtmlPath = path.resolve(process.cwd(), 'executive-report.html');
    fs.mkdirSync(path.dirname(savedHtmlPath), { recursive: true });
    fs.writeFileSync(savedHtmlPath, html, 'utf8');
  }

  if (asJson) {
    console.log(JSON.stringify(metrics, null, 2));
  } else {
    console.log(`\n📊 Executive Security Report generated → ${savedHtmlPath}`);
    console.log(`   Scans: ${metrics.totalScans} | Grade: ${metrics.latestGrade} (Score ${metrics.latestRiskScore}) | Trend: ${metrics.riskTrend} | SLA Compliance: ${metrics.slaCompliancePct}%\n`);
  }
  return { metrics, savedHtmlPath };
}

function buildTrackerAdapterFromEnv(provider, allowPrivateFlag = false) {
  const p = String(provider || '').trim().toLowerCase();
  const baseUrlEnv = process.env.SECSCAN_TRACKER_URL || '';
  const tokenEnv = process.env.SECSCAN_TRACKER_TOKEN || '';
  const projectEnv = process.env.SECSCAN_TRACKER_PROJECT || '';

  if (p === 'jira') {
    return {
      baseUrl: baseUrlEnv || process.env.JIRA_BASE_URL || '',
      projectKey: projectEnv || process.env.JIRA_PROJECT_KEY || '',
      email: process.env.SECSCAN_TRACKER_EMAIL || process.env.JIRA_EMAIL || '',
      apiToken: tokenEnv || process.env.JIRA_API_TOKEN || '',
      allowPrivate: Boolean(allowPrivateFlag)
    };
  }
  if (p === 'linear') {
    return {
      apiUrl: baseUrlEnv || process.env.LINEAR_API_URL || 'https://api.linear.app/graphql',
      teamId: process.env.SECSCAN_TRACKER_TEAM_ID || projectEnv || process.env.LINEAR_TEAM_ID || '',
      apiKey: tokenEnv || process.env.LINEAR_API_KEY || '',
      allowPrivate: Boolean(allowPrivateFlag)
    };
  }
  const slashIdx = projectEnv.indexOf('/');
  const fallbackOwner = slashIdx > 0 ? projectEnv.slice(0, slashIdx) : '';
  const fallbackRepo = slashIdx > 0 ? projectEnv.slice(slashIdx + 1) : projectEnv;
  return {
    apiUrl: baseUrlEnv || process.env.GITHUB_API_URL || 'https://api.github.com',
    owner: process.env.SECSCAN_TRACKER_OWNER || process.env.GITHUB_OWNER || fallbackOwner,
    repo: process.env.SECSCAN_TRACKER_REPO || process.env.GITHUB_REPO || fallbackRepo,
    token: tokenEnv || process.env.GITHUB_TOKEN || '',
    allowPrivate: Boolean(allowPrivateFlag)
  };
}

async function runCliIssueTrackerSync(provider, findingsInput, { scannedTargets = [], dryRun = false, allowPrivateFlag = false, asJson = false } = {}) {
  const { createIssueTrackerAdapter, reconcileFindingsWithTracker } = await import('../core/issue-tracker.js');
  const cfg = buildTrackerAdapterFromEnv(provider, allowPrivateFlag);
  const adapter = createIssueTrackerAdapter(provider, cfg);
  const syncRes = await reconcileFindingsWithTracker(adapter, findingsInput, {
    scannedTargets,
    dryRun: Boolean(dryRun)
  });
  if (asJson) {
    console.log(JSON.stringify(syncRes, null, 2));
  } else {
    const s = syncRes.summary;
    console.log(`\n🎫 Issue Tracker Sync (${s.provider}${s.dryRun ? ' [DRY-RUN]' : ''})`);
    console.log(`   Created: ${s.createdCount} | Updated: ${s.updatedCount} | Closed: ${s.closedCount} | Unchanged: ${s.unchangedCount} | Errors: ${s.errorCount}\n`);
  }
  return syncRes;
}

function printSpaDiscoverySummary(spaReports) {
  const list = Array.isArray(spaReports) ? spaReports : [spaReports];
  const bar = '─'.repeat(60);
  console.log('\n🕸️  SPA Browser / Bundle Discovery');
  console.log(bar);
  for (const r of list) {
    console.log(`  Target          : ${r.target} (backend: ${r.backend})`);
    console.log(`  Pages / Routes  : ${r.pages?.length ?? 0} page(s), ${r.routes?.length ?? 0} route(s)`);
    if (Array.isArray(r.routes) && r.routes.length > 0) {
      console.log(`    ↳ Routes      : ${r.routes.slice(0, 10).map(rt => rt.path || rt.url).join(', ')}`);
    }
    console.log(`  API Endpoints   : ${r.apiEndpoints?.length ?? 0}`);
    if (Array.isArray(r.apiEndpoints) && r.apiEndpoints.length > 0) {
      console.log(`    ↳ Endpoints   : ${r.apiEndpoints.slice(0, 10).map(ep => `${ep.method} ${ep.path || ep.url}`).join(', ')}`);
    }
    console.log(`  GraphQL Ops     : ${r.graphqlOperations?.length ?? 0}`);
    if (Array.isArray(r.graphqlOperations) && r.graphqlOperations.length > 0) {
      console.log(`    ↳ Operations  : ${r.graphqlOperations.slice(0, 10).map(op => `${op.operationType} ${op.operationName}`).join(', ')}`);
    }
    console.log(`  DOM Findings    : ${r.domFindings?.length ?? 0}`);
    for (const df of (r.domFindings || []).slice(0, 10)) {
      console.log(`    ↳ [${df.sourceType}] ${df.sink}: ${df.valuePreview}`);
    }
  }
  console.log(bar + '\n');
}

// ── Advisory Feed Sync (--sync-advisories [providers]) ─────────────────────
if (options.syncAdvisories) {
  try {
    const { syncAdvisoryFeeds } = await import('../core/cve-feed-sync.js');
    const providers = typeof options.syncAdvisories === 'string'
      ? options.syncAdvisories.split(',').map(s => s.trim()).filter(Boolean)
      : ['osv', 'cisa-kev'];
    const result = await syncAdvisoryFeeds({
      providers: providers.length ? providers : ['osv', 'cisa-kev'],
      historyDir: path.resolve(process.cwd(), '.secscan-history'),
      allowPrivate,
      continueOnError: true
    });
    if (options.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`\n🔄 Advisory Feed Sync → ${result.cachePath}`);
      console.log(`   Synced ${result.advisories.length} batch advisories (${result.totalCached} total cached)`);
      for (const p of result.providers) {
        console.log(`   - ${p.provider}: ${p.status} (${p.count})${p.error ? ` — ${p.error}` : ''}`);
      }
      console.log('');
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  Advisory feed sync failed: ${err.message}`);
    process.exit(1);
  }
}

// ── External Attack Surface Management (--easm <domain>) ───────────────────
if (options.easm) {
  try {
    const {
      validateRootDomain,
      discoverSubdomainsViaCt,
      buildAssetInventory,
      diffAssetInventories,
      saveEasmSnapshot,
      loadLatestEasmSnapshot
    } = await import('../core/easm-monitor.js');
    const domain = validateRootDomain(options.easm);
    const baseline = loadLatestEasmSnapshot(domain);
    const ctResult = await discoverSubdomainsViaCt(domain, { allowPrivate });
    const inventory = await buildAssetInventory(domain, { subdomains: ctResult.subdomains });
    const drift = diffAssetInventories(inventory, baseline);
    const snapshotPath = saveEasmSnapshot(inventory);
    const payload = { domain, snapshotPath, ct: ctResult, inventory, diff: drift };
    if (options.json) {
      console.log(JSON.stringify(payload, null, 2));
    } else {
      console.log(`\n🌐 EASM Surface Monitor: ${domain}`);
      console.log(`   Assets: ${inventory.summary.totalAssets} total (${inventory.summary.aliveCount} live, ${inventory.summary.danglingCount} dangling)`);
      console.log(`   Drift : ${drift.hasDrift ? 'YES' : 'NO'} | Added: ${drift.addedAssets.length} | Removed: ${drift.removedAssets.length} | New Ports: ${drift.newExposedPorts.length} | Alerts: ${drift.alerts.length}`);
      console.log(`   Saved : ${snapshotPath}\n`);
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  EASM monitor failed: ${err.message}`);
    process.exit(1);
  }
}

// ── Outbound VPC Runner Agent (--runner-agent <brokerUrl>) ─────────────────
if (options.runnerAgent) {
  try {
    const { VpcRunnerAgent } = await import('../core/runner-agent.js');
    const runnerId = process.env.SECSCAN_RUNNER_ID;
    const runnerSecret = process.env.SECSCAN_RUNNER_SECRET;
    if (!runnerId || !runnerSecret) {
      console.error('❌  --runner-agent requires SECSCAN_RUNNER_ID and SECSCAN_RUNNER_SECRET environment variables.');
      process.exit(1);
    }
    const agent = new VpcRunnerAgent({
      runnerId,
      secret: runnerSecret,
      brokerUrl: options.runnerAgent,
      allowPrivate,
      executeScan: async (job) => {
        const { runScanner } = await import('../scan.js');
        return runScanner({
          targets: [job.target],
          profile: job.profile || 'smart',
          checks: Array.isArray(job.checks) && job.checks.length > 0 ? job.checks : null,
          allowPrivate: Boolean(job.allowPrivate || allowPrivate),
          noHistory: true,
          silent: true,
          setExitCode: false,
          returnFull: true
        });
      }
    });

    if (options.once) {
      const outcome = await agent.runOnce();
      if (options.json) {
        console.log(JSON.stringify(outcome, null, 2));
      } else {
        console.log(`\n🤖 VPC Runner Agent (${agent.runnerId}) --once → ${outcome.status}${outcome.jobId ? ` (${outcome.jobId})` : ''}\n`);
      }
      process.exit(outcome.status === 'failed' ? 1 : 0);
    }

    let stopping = false;
    const stopHandler = () => { stopping = true; };
    process.once('SIGINT', stopHandler);
    process.once('SIGTERM', stopHandler);
    console.log(`🤖 VPC Runner Agent (${agent.runnerId}) polling ${agent.brokerUrl}...`);
    while (!stopping) {
      try {
        const outcome = await agent.runOnce();
        if (outcome.status !== 'idle') {
          console.log(`   Job ${outcome.jobId}: ${outcome.status}`);
        }
      } catch (pollErr) {
        console.error(`⚠️  Runner poll error: ${pollErr.message}`);
      }
      if (!stopping) {
        await new Promise(resolve => setTimeout(resolve, 5000));
      }
    }
    process.exit(0);
  } catch (err) {
    console.error(`❌  VPC Runner Agent failed: ${err.message}`);
    process.exit(1);
  }
}

// ── Vault Key Rotation (--vault-rotate [--history-dir <dir>] [--json]) ─────
if (options.vaultRotate) {
  const masterKey = process.env.SECSCAN_VAULT_KEY;
  if (!masterKey || String(masterKey).trim().length === 0) {
    const msg = 'SECSCAN_VAULT_KEY environment variable is required for --vault-rotate.';
    if (options.json) {
      console.error(JSON.stringify({
        ok: false,
        error: msg,
        instructions: [
          '1. Set SECSCAN_VAULT_KEY to the active/new vault master key.',
          '2. Set SECSCAN_VAULT_PREVIOUS_KEYS to previous key(s) (comma/newline-separated) if rotating from an older key.',
          '3. Re-run: node bin/cli.js --vault-rotate'
        ]
      }, null, 2));
    } else {
      console.error(`❌  ${msg}`);
      console.error('    Set SECSCAN_VAULT_KEY=<new-or-active-key> (and SECSCAN_VAULT_PREVIOUS_KEYS=<old-key> when rotating)');
      console.error('    then re-run: node bin/cli.js --vault-rotate [--history-dir <dir>]');
    }
    process.exit(1);
  }

  try {
    const {
      SecretVault,
      parseVaultPreviousKeys,
      reencryptPersistedSystemVariablesFile
    } = await import('../core/auth-rbac.js');

    const historyDir = path.resolve(
      options.historyDir ? String(options.historyDir) : path.join(process.cwd(), '.secscan-history')
    );
    const vaultPath = path.join(historyDir, 'vault.enc.json');
    const systemVarsPath = path.join(historyDir, 'system-variables.json');
    const previousKeys = parseVaultPreviousKeys(process.env.SECSCAN_VAULT_PREVIOUS_KEYS);

    const vault = new SecretVault({
      masterKey,
      previousKeys,
      strict: true,
      storagePath: vaultPath
    });

    const vaultSummary = vault.reencryptAll();
    const sysVarSummary = reencryptPersistedSystemVariablesFile(systemVarsPath, vault);
    const totalFailedCount = vaultSummary.failedCount + sysVarSummary.failedCount;
    const canRetirePreviousKeys =
      Boolean(vaultSummary.status?.canRetirePreviousKeys) && sysVarSummary.failedCount === 0;

    const payload = {
      ok: totalFailedCount === 0,
      activeKeyId: vault.activeKeyId,
      previousKeysCount: vault.previousKeysCount,
      historyDir,
      vaultPath,
      systemVariablesPath: systemVarsPath,
      vault: vaultSummary,
      systemVariables: sysVarSummary,
      failedCount: totalFailedCount,
      canRetirePreviousKeys
    };

    if (options.json) {
      console.log(JSON.stringify(payload, null, 2));
    } else {
      const bar = '─'.repeat(60);
      console.log('\n🔐  Secret Vault & System Variables Key Rotation');
      console.log(bar);
      console.log(`  Active Key ID     : ${vault.activeKeyId}`);
      console.log(`  Previous Keys     : ${vault.previousKeysCount} loaded`);
      console.log(`  History Directory : ${historyDir}`);
      console.log(`  Vault Secrets     : ${vaultSummary.rotatedCount} rotated, ${vaultSummary.alreadyCurrentCount} current, ${vaultSummary.failedCount} failed (${vaultSummary.status.totalSecrets} total)`);
      console.log(`  System Variables  : ${sysVarSummary.rotatedCount} rotated, ${sysVarSummary.alreadyCurrentCount} current, ${sysVarSummary.failedCount} failed (${sysVarSummary.totalVariables} total)`);
      if (vaultSummary.failedRecords.length > 0) {
        console.log('  Failed Vault Records:');
        for (const r of vaultSummary.failedRecords) {
          console.log(`    - ${r.tenantId}:${r.name}`);
        }
      }
      if (sysVarSummary.failedVariables.length > 0) {
        console.log('  Failed System Variables:');
        for (const v of sysVarSummary.failedVariables) {
          console.log(`    - ${v.tenantId}:${v.name}`);
        }
      }
      console.log(
        canRetirePreviousKeys
          ? '  Retirement Status : ✅ Safe to remove SECSCAN_VAULT_PREVIOUS_KEYS after service restart.'
          : '  Retirement Status : ⚠️  DO NOT remove SECSCAN_VAULT_PREVIOUS_KEYS — failed/stale records remain.'
      );
      console.log(`${bar}\n`);
    }

    process.exit(totalFailedCount > 0 ? 1 : 0);
  } catch (err) {
    if (options.json) {
      console.error(JSON.stringify({ ok: false, error: err.message }, null, 2));
    } else {
      console.error(`❌  Vault rotation failed: ${err.message}`);
    }
    process.exit(1);
  }
}

if (options.ui) {
  const { startServer } = await import('../core/server.js');
  const normalizedScopeRules = options.scopeRules?.length
    ? (await loadNormalizeScopeRules())(options.scopeRules)
    : [];
  await startServer({
    port: options.port || 4321,
    ...(options.noiseProfile ? { noiseProfile: options.noiseProfile } : {}),
    ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
    allowPrivate: Boolean(options.allowPrivate),
  });
} else {
  const loadRecordedSessionFile = (filePath) => {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      console.error(`❌  Session file not found: ${resolved}`);
      process.exit(1);
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Expected a JSON object');
      }
      return parsed;
    } catch (err) {
      console.error(`❌  Failed to load session file "${resolved}": ${err.message}`);
      process.exit(1);
    }
  };

  const saveRecordedSessionFile = (filePath, authMgr) => {
    const resolved = path.resolve(filePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, JSON.stringify(authMgr.exportRecordedSession(), null, 2), {
      encoding: 'utf8',
      mode: 0o600
    });
    return resolved;
  };

  const buildCliAuthManager = async (targetUrl, opts, loadedSess) => {
    const resolvedLoginUrl = (() => {
      if (!opts.loginUrl) return null;
      const trimmed = String(opts.loginUrl).trim();
      if (trimmed.startsWith('/')) {
        try {
          return new URL(trimmed, targetUrl).toString();
        } catch {
          return trimmed;
        }
      }
      return trimmed;
    })();

    const hasAuthOpts = Boolean(
      loadedSess ||
      resolvedLoginUrl ||
      opts.username !== null ||
      opts.password !== null
    );
    if (!hasAuthOpts) return null;

    const { AuthSessionManager } = await import('../core/auth-session.js');
    if (loadedSess) {
      const mgr = AuthSessionManager.fromRecordedSession(loadedSess);
      if (!mgr.targetUrl) mgr.targetUrl = targetUrl;
      if (resolvedLoginUrl) mgr.loginUrl = resolvedLoginUrl;
      if (opts.username !== null) mgr.username = String(opts.username);
      if (opts.password !== null) mgr.password = String(opts.password);
      if (cli.loginType) mgr.loginContentType = opts.loginType;
      return mgr;
    }

    return new AuthSessionManager({
      targetUrl,
      ...(resolvedLoginUrl ? { loginUrl: resolvedLoginUrl } : {}),
      ...(opts.username !== null ? { username: opts.username } : {}),
      ...(opts.password !== null ? { password: opts.password } : {}),
      loginContentType: opts.loginType || 'auto'
    });
  };

  const printRecordedSessionDetails = (summary, savedPath = null) => {
    const bar = '─'.repeat(60);
    console.log('\n🔐 Recorded Auth Session');
    console.log(bar);
    console.log(`  Session ID     : ${summary.sessionId}`);
    console.log(`  Target URL     : ${summary.targetUrl || 'N/A'}`);
    console.log(`  Login URL      : ${summary.loginUrl || 'N/A'} (${summary.loginMethod}, ${summary.loginContentType})`);
    console.log(`  Authenticated  : ${summary.authenticated ? '✅ YES' : '❌ NO'}${summary.authenticatedAt ? ` (at ${summary.authenticatedAt})` : ''}`);
    console.log(`  Username       : ${summary.username || 'N/A'} | Password: ${summary.password}`);
    console.log(`  Cookies (${summary.cookieCount})   : ${summary.cookieNames?.length ? summary.cookieNames.join(', ') : 'none'}`);
    console.log(`  Bearer Token   : ${summary.hasBearerToken ? summary.bearerTokenPreview : 'none'}`);
    console.log(`  CSRF Protection: ${summary.csrfHeaderName || 'none'}${summary.csrfFormField ? ` (form field: ${summary.csrfFormField})` : ''}`);
    if (Array.isArray(summary.steps) && summary.steps.length > 0) {
      console.log('  Recorded Steps :');
      for (const s of summary.steps) {
        console.log(`    ${s.step}. [${s.action}] ${s.method || 'GET'} ${s.url} -> HTTP ${s.status}${s.contentType ? ` (${s.contentType})` : ''}`);
      }
    }
    if (savedPath) {
      console.log(`  Saved Session  : ${savedPath}`);
    }
    console.log(bar + '\n');
  };

  const loadedSession = options.loadSession ? loadRecordedSessionFile(options.loadSession) : null;

  if (!options.targets.length) {
    if (options.recordSession && options.loginUrl) {
      try {
        options.targets = [new URL(options.loginUrl).origin];
      } catch {
        options.targets = [options.loginUrl];
      }
    } else if (loadedSession?.targetUrl) {
      options.targets = [loadedSession.targetUrl];
    }
  }

  // ── Standalone no-target modes (--repo-audit, --changed-routes, --repo/--sbom, --executive-report, --sync-issues) ──
  if (options.repoAudit) {
    try {
      const { auditRepositorySecurity } = await import('../core/repo-iac-secrets.js');
      const repoAuditReport = auditRepositorySecurity(options.repoAudit);
      if (options.json) {
        console.log(JSON.stringify(repoAuditReport, null, 2));
      } else {
        printRepoAuditSummary(repoAuditReport);
      }
      if (!options.targets.length) {
        process.exit(0);
      }
    } catch (err) {
      console.error(`❌  Repository audit failed: ${err.message}`);
      process.exit(1);
    }
  }

  let extractedChangedRoutes = null;
  if (options.changedRoutes) {
    try {
      const { extractChangedRoutesFromDiff } = await import('../core/config-as-code.js');
      const diffText = loadChangedRoutesFromDiffFile(options.changedRoutes);
      extractedChangedRoutes = extractChangedRoutesFromDiff(diffText);
      if (!options.targets.length) {
        if (options.json) {
          console.log(JSON.stringify({
            diffPath: path.resolve(options.changedRoutes),
            count: extractedChangedRoutes.length,
            routes: extractedChangedRoutes
          }, null, 2));
        } else {
          console.log(`\n🔀 Extracted Changed Routes (${extractedChangedRoutes.length}):`);
          for (const rt of extractedChangedRoutes) {
            console.log(`  • ${rt}`);
          }
          console.log('');
        }
        process.exit(0);
      }
    } catch (err) {
      console.error(`❌  Failed to extract changed routes from "${options.changedRoutes}": ${err.message}`);
      process.exit(1);
    }
  }

  if (!options.targets.length && (options.repo || options.sbom)) {
    try {
      const correlResult = await runRepoSbomCorrelation({
        repoPath: options.repo,
        sbomPath: options.sbom
      });
      if (options.json) {
        console.log(JSON.stringify(correlResult, null, 2));
      } else {
        printRepoSbomSummary(correlResult);
      }
      if (options.baseline && options.failOnNew) {
        const { diffScanAgainstBaseline, evaluateCiGate, formatPrCommentMarkdown } = await import('../core/ci-gate.js');
        const synthFindings = correlResult.findings.map(f => ({
          checkId: 'repo-sbom-correlator',
          name: f.title || f.cveId,
          cveIds: [f.cveId],
          severity: f.severity,
          status: f.reachabilityTier === 'POTENTIAL_RANGE' ? 'SUSPICIOUS' : 'VULNERABLE',
          target: f.sourceFile || 'repository'
        }));
        const diff = diffScanAgainstBaseline(synthFindings, options.baseline);
        const gate = evaluateCiGate(diff, { failOnNew: options.failOnNew });
        if (options.prComment) {
          const md = formatPrCommentMarkdown(diff, gate);
          if (typeof options.prComment === 'string' && options.prComment.trim()) {
            fs.writeFileSync(path.resolve(options.prComment.trim()), md, 'utf8');
          } else if (!options.json) {
            console.log(md);
          }
        }
        process.exit(gate.exitCode);
      }
      process.exit(0);
    } catch (err) {
      console.error(`❌  Code/SBOM correlation failed: ${err.message}`);
      process.exit(1);
    }
  }

  if (!options.targets.length && options.executiveReport) {
    try {
      await generateExecutiveReportOutput({
        historyDir: path.resolve(process.cwd(), '.secscan-history'),
        baselinePath: options.baseline,
        outputPath: options.executiveReport,
        asJson: Boolean(options.json)
      });
      process.exit(0);
    } catch (err) {
      console.error(`❌  Executive report generation failed: ${err.message}`);
      process.exit(1);
    }
  }

  if (!options.targets.length && options.syncIssues) {
    try {
      const historyDir = path.resolve(process.cwd(), '.secscan-history');
      let findingsInput = null;
      if (options.baseline) {
        const { loadBaselineReport } = await import('../core/ci-gate.js');
        findingsInput = loadBaselineReport(options.baseline).findings;
      } else {
        const records = loadScanRecordsFromHistory(historyDir);
        if (records.length > 0) {
          findingsInput = records[records.length - 1];
        }
      }
      if (!findingsInput) {
        console.error('❌  --sync-issues without target URLs requires --baseline <file> or existing scan history in .secscan-history/.');
        process.exit(1);
      }
      const syncRes = await runCliIssueTrackerSync(options.syncIssues, findingsInput, {
        dryRun: options.dryRun,
        allowPrivateFlag: allowPrivate,
        asJson: Boolean(options.json)
      });
      process.exit(syncRes.errors.length > 0 ? 1 : 0);
    } catch (err) {
      console.error(`❌  Issue tracker sync failed: ${err.message}`);
      process.exit(1);
    }
  }

  // ── Show help if no targets ────────────────────────────────────────────────
  if (!options.targets.length) {
    printUsage();
    process.exit(1);
  }

  // ── Target validation & SSRF protection ────────────────────────────────────
  // Auto-normalize quoted/trailing-backslash inputs, bare IP literals (probing both HTTPS/HTTP), and bare domain names
  const normalizedScopeRulesForResolve = options.scopeRules?.length
    ? (await loadNormalizeScopeRules())(options.scopeRules)
    : [];
  const bareIpResolved = await resolveBareIpTargets(options.targets, {
    allowPrivate,
    ...(normalizedScopeRulesForResolve.length ? { scopeRules: normalizedScopeRulesForResolve } : {}),
    timeoutMs: options.timeout,
    ...(options.sourceIp ? { sourceIp: options.sourceIp } : {}),
    ...(options.sourceIpMap ? { sourceIpMap: options.sourceIpMap } : {}),
  });
  options.targets = bareIpResolved.targets;
  const validation = validateTargets(options.targets, { allowPrivate });
  if (!validation.valid) {
    for (const err of validation.errors) {
      console.error(`❌  ${err}`);
    }
    process.exit(1);
  }

  if (Array.isArray(extractedChangedRoutes) && extractedChangedRoutes.length > 0) {
    const expandedTargets = [];
    const seenTargets = new Set();
    for (const baseTarget of validation.targets) {
      for (const route of extractedChangedRoutes) {
        try {
          const resolvedRouteUrl = new URL(route, baseTarget).toString();
          if (!seenTargets.has(resolvedRouteUrl)) {
            seenTargets.add(resolvedRouteUrl);
            expandedTargets.push(resolvedRouteUrl);
          }
        } catch {}
        if (expandedTargets.length >= 50) break;
      }
      if (expandedTargets.length >= 50) break;
    }
    if (expandedTargets.length > 0) {
      validation.targets = expandedTargets;
      if (!options.json) {
        console.log(`🔀  Changed Routes    → Scoped to ${expandedTargets.length} route target(s) from ${options.changedRoutes}`);
      }
    }
  } else if (Array.isArray(extractedChangedRoutes) && extractedChangedRoutes.length === 0 && !options.json) {
    console.log(`ℹ️   No changed routes detected in ${options.changedRoutes}; scanning base target(s).`);
  }

  // ── Real / Origin IP Discovery (--get-real-ip / --scan-real-ip) ───────────
  if (options.getRealIp) {
    const { discoverWebsiteRealIp } = await import('../core/real-ip-finder.js');
    const hasExplicitChecks = Boolean(options.checks && options.checks.length > 0);
    const shouldRunScan = Boolean(options.scanRealIp || hasExplicitChecks);
    const normalizedScopeRules = options.scopeRules?.length
      ? (await loadNormalizeScopeRules())(options.scopeRules)
      : [];
    const realIpHeaders = {
      ...(options.headers && typeof options.headers === 'object' ? options.headers : {}),
      ...(options.auth ? { Authorization: options.auth } : {}),
    };
    const results = [];
    const bar = '─'.repeat(60);

    for (const target of validation.targets) {
      let report;
      try {
        report = await discoverWebsiteRealIp(target, {
          allowPrivate,
          rules: normalizedScopeRules,
          ...(Object.keys(realIpHeaders).length ? { headers: realIpHeaders } : {}),
          timeoutMs: options.timeout || 6000
        });
      } catch (err) {
        if (options.json && !shouldRunScan) {
          console.error(JSON.stringify({ ok: false, target, error: err.message, code: err.code || 'REAL_IP_ERROR' }, null, 2));
        } else {
          console.error(`❌  Real IP discovery failed for ${target}: ${err.message}`);
        }
        process.exit(1);
      }
      results.push(report);

      if (!options.json) {
        console.log(`\n🌐 Real / Origin IP Discovery`);
        console.log(bar);
        console.log(`  Target           : ${report.target} (${report.hostname})`);
        console.log(`  Primary DNS IPs  : ${report.primaryIps?.length ? report.primaryIps.join(', ') : 'none'}`);
        console.log(`  CDN / Edge Status: ${report.isBehindCdn ? `Behind CDN/WAF (${report.cdnProvider || 'Detected'})` : 'Direct Origin Server (Not behind CDN)'}`);
        console.log(`  Real / Origin IP : ${report.realIp || 'N/A'} (confidence: ${report.realIpConfidence ?? 0}%, source: ${report.realIpSource || 'N/A'})`);
        if (Array.isArray(report.candidates) && report.candidates.length > 0) {
          console.log('\n  Candidates:');
          console.log(`  ${'IP'.padEnd(20)} ${'Sources'.padEnd(26)} ${'Role'.padEnd(22)} ${'Match'.padEnd(9)} ${'Conf'.padEnd(5)} Reason`);
          console.log(`  ${'─'.repeat(98)}`);
          for (const c of report.candidates) {
            const role = c.isCdnEdge ? `CDN (${c.cdnProvider || 'Edge'})` : 'Origin Candidate';
            const match = c.verifiedOriginMatch ? 'VERIFIED' : (c.blockedByPolicy ? 'BLOCKED' : '');
            const sources = Array.isArray(c.sources) ? c.sources.join(',') : '';
            console.log(
              `  ${String(c.ip).padEnd(20)} ${sources.slice(0, 25).padEnd(26)} ${role.slice(0, 21).padEnd(22)} ${match.padEnd(9)} ${`${c.confidence ?? 0}%`.padEnd(5)} ${c.reason || ''}`
            );
          }
        }
        if (report.commands && typeof report.commands === 'object') {
          console.log('\n  Ready-to-Run Commands:');
          for (const [label, cmd] of Object.entries(report.commands)) {
            if (cmd) console.log(`    ${label}: ${cmd}`);
          }
        }
        console.log(bar);
      }
    }

    if (options.json && !shouldRunScan) {
      console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
      process.exit(0);
    }

    if (!shouldRunScan) {
      process.exit(0);
    }

    if (!options.sourceIp) {
      const resolvedReports = results.filter(r => Boolean(r?.realIp));
      if (resolvedReports.length === 1 && results.length === 1) {
        options.sourceIp = resolvedReports[0].realIp;
        if (!options.json) {
          console.log(`📌 Auto-pinned --source-ip ${resolvedReports[0].realIp} for scan.`);
        }
      } else if (resolvedReports.length > 0) {
        const map = {};
        for (const r of resolvedReports) {
          if (r.hostname && r.realIp) map[r.hostname] = r.realIp;
        }
        if (Object.keys(map).length > 0) {
          options.sourceIpMap = map;
          if (!options.json) {
            console.log(`📌 Auto-pinned origin IP map for scan: ${JSON.stringify(map)}`);
          }
        }
      }
    }
  }

  // ── Session Recording Mode (--record-session) ──────────────────────────────
  const shouldRunScanAfterRecord = Boolean(options.scan || (options.checks && options.checks.length > 0));
  if (options.recordSession && !shouldRunScanAfterRecord) {
    const targetUrl = validation.targets[0];
    const authMgr = await buildCliAuthManager(targetUrl, options, loadedSession);
    if (!authMgr || (authMgr.username === null && authMgr.password === null && authMgr.loginPayload === null && !loadedSession)) {
      console.error('❌  --record-session requires --username and --password (or --load-session).');
      process.exit(1);
    }

    const [{ TargetPinStore }, { createGovernedFetch }] = await Promise.all([
      import('../core/guard.js'),
      import('../core/fetch.js'),
    ]);
    const customHeaders = options.headers && typeof options.headers === 'object' ? options.headers : {};
    const authHeaders = options.auth ? { Authorization: options.auth } : {};
    const normalizedScopeRules = options.scopeRules?.length
      ? (await loadNormalizeScopeRules())(options.scopeRules)
      : [];
    const targetPinStore = new TargetPinStore({ allowPrivate });
    const governedFetch = createGovernedFetch({
      ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
      ...(options.sourceIp ? { sourceIp: options.sourceIp } : {}),
      ...(options.sourceIpMap ? { sourceIpMap: options.sourceIpMap } : {}),
      enforceDnsValidation: true,
      allowPrivate,
      targetPinStore,
      retries: 2,
      timeout: options.timeout || 10000
    });
    const fetchWithRetry = (url, opts = {}, ...rest) => {
      const safeOpts = opts && typeof opts === 'object' ? opts : {};
      return governedFetch(url, {
        ...safeOpts,
        headers: { ...customHeaders, ...authHeaders, ...(safeOpts.headers || {}) }
      }, ...rest);
    };
    fetchWithRetry.governance = governedFetch.governance;
    fetchWithRetry.tlsAlpnProbe = governedFetch.tlsAlpnProbe;
    fetchWithRetry.sourceIp = governedFetch.sourceIp;
    fetchWithRetry.sourceIpMap = governedFetch.sourceIpMap;
    fetchWithRetry.resolveCache = governedFetch.resolveCache;
    fetchWithRetry.targetPinStore = governedFetch.targetPinStore;
    fetchWithRetry.hasCustomFetcher = governedFetch.hasCustomFetcher;
    if (governedFetch.isDefaultFetch !== undefined) {
      fetchWithRetry.isDefaultFetch = governedFetch.isDefaultFetch;
    }

    try {
      const alreadyAuth = Boolean(authMgr.bearerToken || authMgr.cookies.size > 0);
      if (!alreadyAuth || options.username !== null || options.password !== null) {
        await authMgr.executeLoginMacro(fetchWithRetry);
      }
      const summary = authMgr.getRecordedSession({ includeSecrets: false });
      const savedPath = options.saveSession ? saveRecordedSessionFile(options.saveSession, authMgr) : null;
      if (options.json) {
        console.log(JSON.stringify({
          ...summary,
          ...(savedPath ? { savedTo: savedPath } : {})
        }, null, 2));
      } else {
        printRecordedSessionDetails(summary, savedPath);
      }
      process.exit(summary.authenticated ? 0 : 1);
    } catch (err) {
      if (options.json) {
        console.error(JSON.stringify({ ok: false, target: targetUrl, error: err.message }, null, 2));
      } else {
        console.error(`❌  Session recording failed: ${err.message}`);
      }
      process.exit(1);
    }
  }

  async function createCliSpaContext(scanOpts, allowPrivateFlag) {
    const [{ crawlSpaWithBrowser }, { TargetPinStore }, { createGovernedFetch }] = await Promise.all([
      import('../core/spa-crawler.js'),
      import('../core/guard.js'),
      import('../core/fetch.js'),
    ]);
    const customHeaders = scanOpts.headers && typeof scanOpts.headers === 'object' ? scanOpts.headers : {};
    const authHeaders = scanOpts.auth ? { Authorization: scanOpts.auth } : {};
    const headers = { ...customHeaders, ...authHeaders };
    const normalizedScopeRules = scanOpts.scopeRules?.length
      ? (await loadNormalizeScopeRules())(scanOpts.scopeRules)
      : [];
    const targetPinStore = new TargetPinStore({ allowPrivate: allowPrivateFlag });
    const governedFetch = createGovernedFetch({
      ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
      ...(scanOpts.sourceIp ? { sourceIp: scanOpts.sourceIp } : {}),
      ...(scanOpts.sourceIpMap ? { sourceIpMap: scanOpts.sourceIpMap } : {}),
      enforceDnsValidation: !allowPrivateFlag,
      allowPrivate: allowPrivateFlag,
      targetPinStore,
      retries: 2,
      timeout: scanOpts.timeout || 10000
    });
    const spaFetch = (url, opts = {}, ...rest) => governedFetch(url, {
      ...opts,
      headers: { ...headers, ...(opts?.headers || {}) }
    }, ...rest);
    spaFetch.governance = governedFetch.governance;
    spaFetch.tlsAlpnProbe = governedFetch.tlsAlpnProbe;
    spaFetch.targetPinStore = governedFetch.targetPinStore;
    spaFetch.resolveCache = governedFetch.resolveCache;
    spaFetch.sourceIp = governedFetch.sourceIp;
    spaFetch.sourceIpMap = governedFetch.sourceIpMap;
    spaFetch.hasCustomFetcher = governedFetch.hasCustomFetcher;

    return {
      crawlSpaWithBrowser,
      governedFetch,
      crawlerOptions: {
        maxDepth: scanOpts.maxDepth ?? 3,
        allowPrivate: allowPrivateFlag,
        enforceDnsValidation: !allowPrivateFlag,
        scopeRules: normalizedScopeRules,
        targetPinStore,
        ...(scanOpts.sourceIp ? { sourceIp: scanOpts.sourceIp } : {}),
        ...(scanOpts.sourceIpMap ? { sourceIpMap: scanOpts.sourceIpMap } : {}),
        governedFetch: spaFetch,
        headers
      }
    };
  }

  // ── Standalone SPA Crawler Mode (--spa without --scan/--checks/--detect/etc.) ──
  const isStandaloneSpa = Boolean(
    options.spa &&
    !options.scan &&
    !(options.checks && options.checks.length > 0) &&
    !options.detect &&
    !options.recordSession &&
    !options.baseline &&
    !options.failOnNew &&
    !options.prComment &&
    !options.repo &&
    !options.sbom &&
    !options.syncIssues &&
    !options.executiveReport
  );
  if (isStandaloneSpa) {
    const { crawlSpaWithBrowser, governedFetch, crawlerOptions } = await createCliSpaContext(options, allowPrivate);

    try {
      const spaReports = [];
      for (const target of validation.targets) {
        const spaRes = await crawlSpaWithBrowser(target, crawlerOptions);
        spaReports.push(spaRes);
      }
      if (options.json) {
        console.log(JSON.stringify(spaReports.length === 1 ? spaReports[0] : { targets: spaReports }, null, 2));
      } else {
        printSpaDiscoverySummary(spaReports);
      }
      process.exit(0);
    } catch (err) {
      console.error(`❌  SPA discovery failed: ${err.message}`);
      process.exit(1);
    } finally {
      try {
        governedFetch.destroyAgents?.();
      } catch {}
    }
  }

  // ── Tech stack detection mode (--detect / --fingerprint) ───────────────────
  if (options.detect) {
    const [
      { getScanners },
      { selectScannersForStack },
      { TargetPinStore },
      { createGovernedFetch },
      { fingerprint },
      llmMod,
      aiAdvisorMod
    ] = await Promise.all([
      import('../core/registry.js'),
      import('../core/profiles.js'),
      import('../core/guard.js'),
      import('../core/fetch.js'),
      import('../core/fingerprint.js'),
      options.aiFix ? import('../core/llmpool.js') : Promise.resolve(null),
      options.aiFix ? import('../core/ai-advisor.js') : Promise.resolve(null),
    ]);
    const scanners = await getScanners();
    const customHeaders = options.headers && typeof options.headers === 'object' ? options.headers : {};
    const authHeaders = options.auth ? { Authorization: options.auth } : {};
    const normalizedScopeRules = options.scopeRules?.length
      ? (await loadNormalizeScopeRules())(options.scopeRules)
      : [];
    const targetPinStore = new TargetPinStore({ allowPrivate });
    const governedFetch = createGovernedFetch({
      ...(normalizedScopeRules.length ? { scopeRules: normalizedScopeRules } : {}),
      ...(options.sourceIp ? { sourceIp: options.sourceIp } : {}),
      ...(options.sourceIpMap ? { sourceIpMap: options.sourceIpMap } : {}),
      enforceDnsValidation: true,
      allowPrivate,
      targetPinStore,
      retries: 2,
      timeout: options.timeout || 10000
    });
    try {
    const baseDetectFetch = (url, opts = {}, ...rest) => governedFetch(url, {
      ...opts,
      headers: { ...customHeaders, ...authHeaders, ...(opts?.headers || {}) }
    }, ...rest);
    baseDetectFetch.governance = governedFetch.governance;
    baseDetectFetch.tlsAlpnProbe = governedFetch.tlsAlpnProbe;
    baseDetectFetch.targetPinStore = governedFetch.targetPinStore;
    baseDetectFetch.resolveCache = governedFetch.resolveCache;
    baseDetectFetch.sourceIp = governedFetch.sourceIp;
    baseDetectFetch.sourceIpMap = governedFetch.sourceIpMap;
    baseDetectFetch.hasCustomFetcher = governedFetch.hasCustomFetcher;
    if (governedFetch.isDefaultFetch !== undefined) {
      baseDetectFetch.isDefaultFetch = governedFetch.isDefaultFetch;
    }
    const authMgr = await buildCliAuthManager(validation.targets[0], options, loadedSession);
    if (authMgr) {
      const alreadyAuth = Boolean(authMgr.bearerToken || authMgr.cookies.size > 0);
      const hasCreds = Boolean(authMgr.loginPayload !== null || (authMgr.username !== null && authMgr.password !== null));
      if (!alreadyAuth && hasCreds) {
        await authMgr.executeLoginMacro(baseDetectFetch);
      }
      if (options.saveSession) {
        saveRecordedSessionFile(options.saveSession, authMgr);
      }
    }
    const fetchWithRetry = authMgr ? authMgr.wrapFetch(baseDetectFetch) : baseDetectFetch;
    if (authMgr) {
      fetchWithRetry.governance = baseDetectFetch.governance;
      fetchWithRetry.tlsAlpnProbe = baseDetectFetch.tlsAlpnProbe;
      fetchWithRetry.targetPinStore = baseDetectFetch.targetPinStore;
      fetchWithRetry.resolveCache = baseDetectFetch.resolveCache;
      fetchWithRetry.sourceIp = baseDetectFetch.sourceIp;
      fetchWithRetry.sourceIpMap = baseDetectFetch.sourceIpMap;
      fetchWithRetry.hasCustomFetcher = baseDetectFetch.hasCustomFetcher;
      if (baseDetectFetch.isDefaultFetch !== undefined) {
        fetchWithRetry.isDefaultFetch = baseDetectFetch.isDefaultFetch;
      }
    }
    const advisorPool = options.aiFix && llmMod ? new llmMod.LlmPool({ autoDiscoverEnv: true }) : null;
    const analyzeApiCommunication = aiAdvisorMod?.analyzeApiCommunication;
    const detectResults = [];

    const bar = '─'.repeat(60);
    if (!options.json) {
      console.log('\n🔍 Tech Stack Detection & Profile Recommendation');
      console.log(bar);
    }

    for (const target of validation.targets) {
      if (!options.json) console.log(`\n📡 Target URL: ${target}`);
      try {
        const preDns = await resolveAndValidateTarget(target, {
          targetPinStore,
          allowPrivate,
          ...(options.sourceIp ? { sourceIp: options.sourceIp } : {})
        });
        if (!preDns.valid) {
          const reason = preDns.reason || preDns.error || 'Target blocked by policy';
          if (options.json) {
            detectResults.push({ target, ok: false, error: reason });
          } else {
            console.error(`  ❌ Target blocked: ${reason}`);
          }
          continue;
        }
        const fp = await fingerprint(target, fetchWithRetry, {
          allowPrivate,
          deviceMode,
          deviceCategory: options.deviceCategory
        });
        const effectiveDetectProfile =
          (!cli.profile || String(options.profile || 'smart').toLowerCase() === 'smart') &&
          fp.deviceInfo?.basePortClosed &&
          (fp.deviceInfo?.detected || deviceMode)
            ? (fp.recommendedProfile || 'device')
            : (options.profile || 'smart');
        const selection = selectScannersForStack(scanners, {
          profile: effectiveDetectProfile,
          fp,
          techOverride: options.techOverride,
          forceAll: options.forceAll
        });
        if (
          fp.deviceInfo?.basePortClosed &&
          (fp.deviceInfo?.detected || deviceMode) &&
          !fp.deviceInfo?.activeHttpOrigin &&
          !fp.deviceInfo?.activeHttpsOrigin
        ) {
          const skippedHttpChecks = selection.activeScanners.filter(s => s.name !== 'device-security');
          if (skippedHttpChecks.length > 0) {
            selection.activeScanners = selection.activeScanners.filter(s => s.name === 'device-security');
            selection.skippedScanners = [...selection.skippedScanners, ...skippedHttpChecks];
          }
        }

        let apiAnalysis = null;
        if (options.aiFix && typeof analyzeApiCommunication === 'function') {
          try {
            apiAnalysis = await analyzeApiCommunication(fp.apiCommunication || { usesApi: false }, {
              target,
              audience: options.audience || 'pro',
              llmPool: advisorPool
            });
          } catch {}
        }

        if (options.json) {
          detectResults.push({
            target,
            ok: true,
            deviceMode,
            allowPrivate,
            deviceCategory: options.deviceCategory,
            fingerprint: fp,
            deviceInfo: fp.deviceInfo || null,
            apiCommunication: fp.apiCommunication || null,
            recommendedProfile: fp.recommendedProfile || 'smart',
            activeChecksCount: selection.activeScanners.length,
            skippedChecksCount: selection.skippedScanners.length,
            ...(apiAnalysis ? { apiAnalysis } : {})
          });
          continue;
        }

        console.log(`  🧠 Detected Summary           : ${fp.summary || 'Unknown stack'}`);
        console.log(`  ⚡ Primary Tech & Confidence  : ${fp.primary || 'unknown'} (${fp.confidence ?? 0}% confidence)`);
        const ecoTags = (fp.detectedTags && fp.detectedTags.length) ? fp.detectedTags.join(', ') : 'none';
        console.log(`  🏷️  Detected Ecosystem Tags    : ${ecoTags}`);
        console.log(`  🎯 Recommended Profile        : ${fp.recommendedProfile || 'smart'}`);
        console.log(`  🛡️  Relevant Checks Activated  : ${selection.activeScanners.length} active (${selection.skippedScanners.length} skipped)`);
        if (fp.deviceInfo?.detected) {
          const dp = fp.deviceInfo;
          const devDetails = [
            dp.vendor && dp.vendor !== 'Unknown' ? `Vendor: ${dp.vendor}` : null,
            dp.modelName ? `Model: ${dp.modelName}` : null,
            dp.os ? `OS: ${dp.os}` : null,
            dp.macAddress ? `MAC: ${dp.macAddress}` : null
          ].filter(Boolean).join(' · ');
          console.log(`  📺 Device Category           : ${dp.categoryLabel || dp.category || 'Network Device'}${devDetails ? ` (${devDetails})` : ''}`);
          if (Array.isArray(dp.openPorts) && dp.openPorts.length > 0) {
            console.log(`  🔌 Open Device Ports         : ${dp.openPorts.join(', ')}${dp.basePortClosed ? ' (base port 80/443 closed)' : ''}`);
          }
          const activeOrigins = [dp.activeHttpOrigin, dp.activeHttpsOrigin].filter(Boolean);
          if (activeOrigins.length > 0) {
            console.log(`  🌐 Active Device Origins     : ${activeOrigins.join(', ')}`);
          }
        }

        const apiComm = fp.apiCommunication;
        if (apiComm && apiComm.usesApi) {
          const clientsStr = Array.isArray(apiComm.clients) && apiComm.clients.length ? apiComm.clients.join(', ') : 'HTTP API';
          const protoStr = Array.isArray(apiComm.protocols) && apiComm.protocols.length ? apiComm.protocols.join(', ') : 'HTTP/REST';
          const sameEps = Array.isArray(apiComm.sameOriginEndpoints) ? apiComm.sameOriginEndpoints : [];
          const extOrigins = Array.isArray(apiComm.externalApiOrigins) ? apiComm.externalApiOrigins : [];
          console.log(`  🔌 API Communication          : YES (${clientsStr} [${protoStr}] → ${sameEps.length} same-origin route(s), ${extOrigins.length} external origin(s))`);
          if (sameEps.length > 0) {
            console.log(`     ↳ Same-Origin Endpoints    : ${sameEps.slice(0, 8).join(', ')}${sameEps.length > 8 ? ` (+${sameEps.length - 8} more)` : ''}`);
          }
          if (extOrigins.length > 0) {
            console.log(`     ↳ External API Origins     : ${extOrigins.slice(0, 8).join(', ')}${extOrigins.length > 8 ? ` (+${extOrigins.length - 8} more)` : ''}`);
          }
        } else {
          console.log(`  🔌 API Communication          : Not detected`);
        }

        if (apiAnalysis) {
          const modeLabel = apiAnalysis.mode === 'ai' ? `AI (${apiAnalysis.provider}/${apiAnalysis.model})` : 'Playbook';
          console.log(`  🤖 API Security Advisor       : [${modeLabel}] ${apiAnalysis.headline || apiAnalysis.explanation || ''}`);
          if (apiAnalysis.explanation && apiAnalysis.headline && apiAnalysis.explanation !== apiAnalysis.headline) {
            console.log(`     ${apiAnalysis.explanation}`);
          }
          if (Array.isArray(apiAnalysis.recommendations) && apiAnalysis.recommendations.length > 0) {
            for (const rec of apiAnalysis.recommendations.slice(0, 4)) {
              console.log(`     • ${rec}`);
            }
          }
          if (Array.isArray(apiAnalysis.nextScanTargets) && apiAnalysis.nextScanTargets.length > 0) {
            console.log(`     🎯 Next API Scan Target(s) : ${apiAnalysis.nextScanTargets.join(', ')}`);
          }
        }
      } catch (err) {
        if (options.json) {
          detectResults.push({ target, ok: false, error: err.message });
        } else {
          console.error(`  ❌ Fingerprinting failed: ${err.message}`);
        }
      }
    }

    if (options.json) {
      const single = detectResults[0] || {};
      const payload = detectResults.length === 1
        ? {
            ...(single.fingerprint || {}),
            target: single.target,
            ok: Boolean(single.ok),
            deviceMode,
            allowPrivate,
            deviceCategory: options.deviceCategory,
            fingerprint: single.fingerprint || null,
            deviceInfo: single.deviceInfo || single.fingerprint?.deviceInfo || null,
            apiCommunication: single.apiCommunication || null,
            recommendedProfile: single.recommendedProfile || 'smart',
            activeChecksCount: single.activeChecksCount ?? 0,
            skippedChecksCount: single.skippedChecksCount ?? 0,
            ...(single.apiAnalysis ? { apiAnalysis: single.apiAnalysis } : {}),
            ...(single.error ? { error: single.error } : {}),
            targets: detectResults
          }
        : { targets: detectResults };
      console.log(JSON.stringify(payload, null, 2));
    } else {
      console.log(`\n${bar}\n`);
    }
    process.exitCode = 0;
    } finally {
      try {
        governedFetch.destroyAgents?.();
      } catch {}
    }
  } else {
    // ── Enforce UTC Blackout Window before launching scan ──────────────────
    const rawCliBlackoutEnv = process.env.SECSCAN_SCAN_BLACKOUT_UTC;
    if ((Array.isArray(options.blackoutWindows) && options.blackoutWindows.length > 0) || (rawCliBlackoutEnv && rawCliBlackoutEnv.trim())) {
      const { parseBlackoutWindows, isInsideBlackoutWindow } = await import('../core/scan-policy.js');
      const blackoutWindows = [
        ...(Array.isArray(options.blackoutWindows) ? options.blackoutWindows : []),
        ...(rawCliBlackoutEnv && rawCliBlackoutEnv.trim() ? parseBlackoutWindows(rawCliBlackoutEnv) : [])
      ];
      const blackoutStatus = isInsideBlackoutWindow(blackoutWindows, new Date());
      if (blackoutStatus.blocked) {
        const errPayload = {
          error: 'Scan blocked during configured UTC blackout window',
          code: 'SCAN_BLACKOUT_WINDOW',
          activeWindow: blackoutStatus.activeWindow,
          nextAllowedAt: blackoutStatus.nextAllowedAt
        };
        if (options.json) {
          console.error(JSON.stringify(errPayload, null, 2));
        } else {
          console.error(`🚫  ${errPayload.error} (window: ${errPayload.activeWindow}${errPayload.nextAllowedAt ? `, next allowed: ${errPayload.nextAllowedAt}` : ''})`);
        }
        process.exit(1);
      }
    }

    // ── Run ────────────────────────────────────────────────────────────────────
    const [{ runScanner }, authMgr] = await Promise.all([
      import('../scan.js'),
      buildCliAuthManager(validation.targets[0], options, loadedSession),
    ]);

    let managedOast = null;
    const { OastProviderManager, resolveAutoOastMode, maskRelayUrlSecrets } = await import('../core/oast-server.js');
    const cliOastResolution = resolveAutoOastMode({
      requestedMode: options.oastMode || 'auto',
      targets: validation.targets,
      relayUrl: options.oastRelay
    });
    if (cliOastResolution.enabled && cliOastResolution.effectiveMode) {
      managedOast = new OastProviderManager({
        mode: cliOastResolution.effectiveMode,
        ...(options.oastRelay ? { relayUrl: options.oastRelay } : {}),
        ...(process.env.SECSCAN_OAST_TOKEN ? { bearerToken: process.env.SECSCAN_OAST_TOKEN } : {}),
        allowPrivate
      });
      const oastStatus = await managedOast.start();
      if (!options.json) {
        const maskedRelayFallback = options.oastRelay ? maskRelayUrlSecrets(options.oastRelay) : null;
        const endpointHint = oastStatus?.httpBaseUrl || oastStatus?.baseUrl || oastStatus?.relayUrl || maskedRelayFallback || cliOastResolution.effectiveMode;
        const autoTag = cliOastResolution.autoResolved ? ' (auto)' : '';
        console.log(`📡  OAST Callback     → ${cliOastResolution.effectiveMode}${autoTag} (${endpointHint})`);
      }
    }

    const needsFullScanOutput = Boolean(
      options.repo ||
      options.sbom ||
      options.baseline ||
      options.failOnNew ||
      options.prComment ||
      options.syncIssues ||
      options.executiveReport ||
      options.spa ||
      options.attackPaths
    );
    const hasCiGate = Boolean(options.baseline || options.failOnNew || options.prComment);

    try {
      const spaReports = [];
      if (options.spa) {
        const { crawlSpaWithBrowser, governedFetch, crawlerOptions } = await createCliSpaContext(options, allowPrivate);
        try {
          for (const target of validation.targets) {
            try {
              const spaRes = await crawlSpaWithBrowser(target, crawlerOptions);
              spaReports.push(spaRes);
            } catch {}
          }
          if (spaReports.length > 0 && !options.json) {
            printSpaDiscoverySummary(spaReports);
          }
        } finally {
          try {
            governedFetch.destroyAgents?.();
          } catch {}
        }
      }

      const scanOutput = await runScanner({
        ...options,
        targets: validation.targets,
        allowPrivate,
        deviceMode,
        deviceCategory: options.deviceCategory,
        oast: Boolean(managedOast),
        ...(managedOast ? { oastServer: managedOast } : {}),
        ...(options.templates ? { templates: options.templates } : {}),
        ...(authMgr ? { authSession: authMgr } : {}),
        ...(needsFullScanOutput ? { returnFull: true } : {}),
        ...(hasCiGate ? { setExitCode: false } : {})
      });

      if (authMgr) {
        if (options.saveSession) {
          const savedPath = saveRecordedSessionFile(options.saveSession, authMgr);
          console.log(`💾  Session saved     → ${savedPath}`);
        }
        if (options.recordSession) {
          printRecordedSessionDetails(authMgr.getRecordedSession({ includeSecrets: false }));
        }
      }

      if (options.repo || options.sbom) {
        const dastFindings = Array.isArray(scanOutput?.results) ? scanOutput.results : (Array.isArray(scanOutput) ? scanOutput : []);
        const detectedStacks = [];
        if (scanOutput?.stacks && typeof scanOutput.stacks === 'object') {
          for (const fp of Object.values(scanOutput.stacks)) {
            if (fp?.primary && fp.primary !== 'unknown') detectedStacks.push(fp.primary);
            if (Array.isArray(fp?.detectedTags)) detectedStacks.push(...fp.detectedTags);
          }
        }
        const discoveredRoutes = [
          ...(Array.isArray(scanOutput?.discoveredPages) ? scanOutput.discoveredPages : []),
          ...spaReports.flatMap(r => (r.routes || []).map(rt => rt.url || rt.path).filter(Boolean)),
          ...spaReports.flatMap(r => (r.apiEndpoints || []).map(ep => ep.url || ep.path).filter(Boolean))
        ];
        const correlResult = await runRepoSbomCorrelation({
          repoPath: options.repo,
          sbomPath: options.sbom,
          dastFindings,
          dastContext: {
            target: validation.targets[0],
            detectedStacks,
            discoveredRoutes
          }
        });
        if (options.json) {
          console.log(JSON.stringify(correlResult, null, 2));
        } else {
          printRepoSbomSummary(correlResult);
        }
      }

      if (hasCiGate) {
        const {
          diffScanAgainstBaseline,
          evaluateCiGate,
          formatPrCommentMarkdown
        } = await import('../core/ci-gate.js');
        const currentFindings = Array.isArray(scanOutput?.results) ? scanOutput.results : (Array.isArray(scanOutput) ? scanOutput : []);
        const diff = diffScanAgainstBaseline(currentFindings, options.baseline || []);
        const gate = evaluateCiGate(diff, {
          failOnNew: options.failOnNew || 'high'
        });
        const md = formatPrCommentMarkdown(diff, gate);
        if (typeof options.prComment === 'string' && options.prComment.trim()) {
          const prPath = path.resolve(options.prComment.trim());
          fs.mkdirSync(path.dirname(prPath), { recursive: true });
          fs.writeFileSync(prPath, md, 'utf8');
          console.log(`📝  PR comment saved  → ${prPath}`);
        } else if (options.prComment === true) {
          console.log(`\n${md}\n`);
        } else {
          console.log(`\n🚦  CI Gate (${gate.passed ? 'PASSED' : 'FAILED'}): ${gate.reason}`);
        }
        process.exitCode = gate.exitCode;
      }

      if (options.syncIssues) {
        const currentFindings = Array.isArray(scanOutput?.results) ? scanOutput.results : (Array.isArray(scanOutput) ? scanOutput : []);
        const syncRes = await runCliIssueTrackerSync(options.syncIssues, currentFindings, {
          scannedTargets: validation.targets,
          dryRun: options.dryRun,
          allowPrivateFlag: allowPrivate,
          asJson: Boolean(options.json)
        });
        if (syncRes.errors.length > 0 && !process.exitCode) {
          process.exitCode = 1;
        }
      }

      if (options.executiveReport) {
        const currentFindings = Array.isArray(scanOutput?.results) ? scanOutput.results : (Array.isArray(scanOutput) ? scanOutput : []);
        await generateExecutiveReportOutput({
          historyDir: path.resolve(process.cwd(), '.secscan-history'),
          baselinePath: options.baseline,
          extraRecord: options.noHistory ? {
            timestamp: new Date().toISOString(),
            targets: validation.targets,
            results: currentFindings,
            ...(scanOutput?.stacks ? { stacks: scanOutput.stacks } : {})
          } : null,
          outputPath: options.executiveReport,
          asJson: Boolean(options.json)
        });
      }

      if (options.attackPaths) {
        const currentFindings = Array.isArray(scanOutput?.results) ? scanOutput.results : (Array.isArray(scanOutput) ? scanOutput : []);
        const [{ synthesizeAttackPaths }, { LlmPool }] = await Promise.all([
          import('../core/ai-advisor.js'),
          import('../core/llmpool.js')
        ]);
        const llmPool = new LlmPool({ autoDiscoverEnv: true });
        const attackPathReport = await synthesizeAttackPaths(
          currentFindings,
          {
            target: validation.targets[0],
            stacks: scanOutput?.stacks || null,
            audience: options.audience || 'pro'
          },
          { llmPool }
        );
        if (options.json) {
          console.log(JSON.stringify(attackPathReport, null, 2));
        } else {
          console.log(formatAttackPathsSummary(attackPathReport));
        }
      }
    } catch (e) {
      console.error('Fatal:', e.message);
      process.exitCode = 1;
    } finally {
      if (managedOast) {
        try {
          await managedOast.stop();
        } catch {}
      }
    }
  }
}
