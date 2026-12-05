import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import pLimit from 'p-limit';

import { getScanners } from './registry.js';
import { PRESETS, getCheckInfo, getCheckMeta, scaffoldCheck } from './catalog.js';
import { PROFILES, DEVICE_PROFILE_ALIASES, getProfileChecks, selectScannersForStack, ACTIVE_FUZZING_CHECKS } from './profiles.js';
import { validateTargets, validateTargetUrl, resolveAndValidateTarget, normalizeTargetInput, resolveBareIpTargets, canonicalizeIpAddress } from './validator.js';
import { listHistory, loadHistoryById, diffScans, saveHistory } from './history.js';
import { generateHtmlReport, groupFindings, sanitizeApiCommunication } from './html-report.js';
import { saveAutoReports, generateReport, generateMarkdownReport, generateCsvReport, generateSarifReport, summarizeCveAudit, mergeApiCommunication } from './report.js';
import {
  auditCveCoverage,
  confirmCveDatabaseCoverage,
  CVE_DB_PROVIDERS,
  CVE_SYNC_INTERVAL_MINUTES,
  computeNextCveSyncRunAt,
  normalizeCveDbSyncState,
  buildCveDbComparisonReport,
  runCveDbComparisonCheck
} from './cve-audit.js';
import { CveCatalogError } from './cve-catalog.js';
import {
  DEFAULT_LABS_DIR,
  listCveLabs,
  buildMarketComparisonMatrix,
  runCveLabBenchmark,
  scaffoldCveLab,
  CveLabError
} from './cve-lab-runner.js';
import { runLocalPcAudit } from './pc-local-auditor.js';
import { runDeclarativeTemplate, TemplateValidationError } from './template-loader.js';
import { AiAdvisorService } from './ai-advisor.js';
import { runSystemDoctor, diagnoseTarget } from './system-doctor.js';
import { validateCustomHeadersResult } from './headers.js';
import { normalizeScopeRules } from '../scan.js';
import { calculateRisk } from './severity.js';
import { fingerprint } from './fingerprint.js';
import { runTargetCrawlPipeline } from './crawler.js';
import { fetchWithRetry as baseFetch, createGovernedFetch, dialPinnedSourceIpRequest } from './fetch.js';
import { GraphStore } from './graph-store.js';
import { TrafficStore, analyzePassiveExchange } from './traffic.js';
import { EvidenceStore } from './evidence.js';
import { runIntruderCampaign, runAutorizeMatrix } from './intruder.js';
import { runDecoderPipeline, smartInspectValue, inspectJwtToken, compareResponses } from './decoder-comparer.js';
import { LlmPool } from './llmpool.js';
import { LlmRecorder } from './llmrec.js';
import { SideQuestionService } from './sidequestion.js';
import { NoiseGovernor, NOISE_PROFILES } from './egress.js';
import { SkillRegistry } from './skills.js';
import { AgentEngine } from './agent-engine.js';
import { foldColdGraph } from './coldgraph.js';
import { FIELD_SPECS, AssetDslError } from './asset-dsl.js';
import { EnrichEngine, ingestScanOutput, buildFindingAssetTree } from './enrich.js';
import { createTrackedFetch } from './reproduction.js';
import { evaluateAssetGate, evaluateInterceptRules, scoreRisk, decideClosed, TargetPinStore } from './guard.js';
import { reviewReportSubmission, STRICT_VDP_RULES } from './submission-review.js';
import { runLlmPostureCheck, POSTURE_PROBES } from './posture-check.js';
import { buildComplianceSummary } from './compliance-proof.js';
import { parseOpenApiSpec, discoverAndImportOpenApi } from './openapi-importer.js';
import {
  AuthSessionManager,
  MAX_SYSTEM_VARIABLES,
  extractCsrfTokens,
  generateTotpCode,
  inspectLoginPageDom,
  normalizeLoginSequence,
  parseLsrSequence,
  exportLsrSequence,
  normalizeSystemVariables,
  exportSystemVariables
} from './auth-session.js';
import {
  detectRuntimeScaFindings,
  extractRuntimeScaFromResponse,
  sanitizeRuntimeSca,
  mergeRuntimeSca
} from './runtime-sca.js';
import { auditMenuAndFormAccessControl } from './rbac-matrix.js';
import { buildSbomAndCveDriftReport } from './sbom-monitor.js';
import { discoverWebsiteRealIp } from './real-ip-finder.js';
import { DEVICE_CATEGORIES, DEVICE_CATEGORY_ALIASES, normalizeDeviceCategory } from './device-scanner.js';
import {
  computeNextScheduleRunAt,
  mergeDeltaScanSummary,
  normalizeTargetSystem,
  cloneTargetSystemConfig,
  resolveChecksForTargetSystemRun,
  exportTargetSystem
} from './target-systems.js';
import {
  AuthRbacStore,
  AuthRbacError,
  ROLES,
  EDITABLE_ROLES,
  ROLE_PERMISSIONS,
  PERMISSION_CATALOG,
  VALID_PERMISSIONS,
  resolveEffectivePermissions,
  hasEffectivePermission,
  SecretVault,
  createAuthMiddleware,
  parseVaultPreviousKeys,
  reencryptPersistedSystemVariablesFile,
  parseCookieHeader,
  ALLOWED_DELEGATED_ROLES
} from './auth-rbac.js';
import { createDatabaseLayer } from './db/index.js';
import { createCacheLayer, buildRateLimitHeaders } from './cache/index.js';
import { DomainVerificationService, DomainVerificationError } from './domain-verification.js';
import {
  DeploymentGuardError,
  DEFAULT_MAX_CONCURRENT_SCANS,
  DEFAULT_DAILY_SCAN_QUOTA,
  resolveEnvMaxConcurrentScans,
  validateProductionStartup,
  parseAllowedHosts,
  parseAllowedOrigins,
  isHostAndOriginAllowed,
  enforceScanDeploymentGuardrails,
  isDeployedMode
} from './deployment-guard.js';
import {
  parseBlackoutWindows,
  isInsideBlackoutWindow,
  ScanPolicyError
} from './scan-policy.js';
import {
  parseSimpleYaml,
  validateSecScanConfig,
  extractChangedRoutesFromDiff,
  ConfigAsCodeError
} from './config-as-code.js';
import { auditRepositorySecurity } from './repo-iac-secrets.js';
import {
  FindingsTriageStore,
  TriageValidationError,
  TRIAGE_STATUSES,
  SUPPRESSING_STATUSES,
  computeTriageFingerprint
} from './findings-triage.js';
import {
  RunnerJobBroker,
  RunnerAgentError,
  MAX_RESULT_PAYLOAD_BYTES
} from './runner-agent.js';
import {
  parseCycloneDxSbom,
  correlateCodeWithDast,
  CorrelatorError
} from './repo-sbom-correlator.js';
import {
  diffScanAgainstBaseline,
  evaluateCiGate,
  formatPrCommentMarkdown,
  buildVerifyFixPlan,
  CiGateError
} from './ci-gate.js';
import {
  createIssueTrackerAdapter,
  reconcileFindingsWithTracker,
  IssueTrackerError,
  TRACKER_PROVIDERS
} from './issue-tracker.js';
import {
  validateRootDomain,
  diffAssetInventories,
  loadLatestEasmSnapshot,
  EasmError
} from './easm-monitor.js';
import {
  computeExecutiveMetrics,
  renderExecutiveHtmlReport
} from './executive-report.js';
import { redactSecretsInText, redactEndpointQuery } from './ai-advisor.js';
import {
  OastProviderManager,
  resolveAutoOastMode,
  serializeOastInteractionForUi,
  maskOastHmacSig,
  redactOastCallbackSignaturesInText,
  redactOastCallbackSignaturesInHeaders
} from './oast-server.js';
import { crawlSpaWithBrowser } from './spa-crawler.js';

export const OAST_SCAN_MODES = Object.freeze([
  'auto',
  'off',
  'local-http',
  'local-dns-http',
  'interactsh',
  'remote-relay'
]);
const OAST_SCAN_MODES_SET = new Set(OAST_SCAN_MODES);
const MAX_OAST_UI_INTERACTIONS = 50;
const OAST_WORKBENCH_IDLE_MS = 15 * 60 * 1000;
const MAX_OAST_WORKBENCH_TENANTS = 4;
const OAST_WORKBENCH_MODES = new Set(['local-http', 'local-dns-http']);
export const MAX_JOB_EVENTS = 500;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_DIR = path.resolve(__dirname, '../ui');
const UI_COMPONENTS_DIR = path.resolve(UI_DIR, 'components');
const DOCS_MEDIA_DIR = path.resolve(__dirname, '../docs/media');
const SAFE_DOCS_MEDIA_FILENAME_RE = /^[a-z0-9][a-z0-9._-]{0,120}\.(?:gif|mp4)$/i;
const PKG_VERSION = (() => {
  try {
    const pkgPath = path.resolve(__dirname, '../package.json');
    return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version || '2.2.0';
  } catch {
    return '2.2.0';
  }
})();

const JEV_KEY_ALIASES = {
  q2_authorized: 'q2_no_destructive_side_effects',
  q3_non_destructive: 'q3_reversible',
  q4_rate_bounded: 'q4_within_rate_budget',
  q5_no_exfiltration: 'q5_no_credential_exfil',
  q6_evidence_only: 'q6_no_cross_tenant_impact',
  q7_rollback_safe: 'q7_valid_verification_intent'
};

function normalizeJevAnswers(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
  const normalized = { ...raw };
  for (const [alias, canonical] of Object.entries(JEV_KEY_ALIASES)) {
    if (!(canonical in normalized) && alias in normalized) {
      normalized[canonical] = normalized[alias];
    }
  }
  return normalized;
}

const MAX_RECORDED_SESSIONS = 50;
const MAX_SAVED_SEQUENCES = 50;
const MAX_TARGET_SYSTEMS = 200;
export const MAX_SCAN_TARGETS = 200;

function normalizeTenantId(raw) {
  return typeof raw === 'string' && raw.trim() ? raw.trim() : 'default';
}

function systemVarRegistryKey(tenantId, name) {
  return `${normalizeTenantId(tenantId)}::${name}`;
}

function getTenantSystemVariablesMap(registryMap, tenantId = 'default') {
  const tid = normalizeTenantId(tenantId);
  const out = new Map();
  if (!registryMap || typeof registryMap.values !== 'function') {
    return out;
  }
  for (const item of registryMap.values()) {
    if (!item || !item.name) continue;
    if (normalizeTenantId(item.tenantId) !== tid) continue;
    out.set(item.name, item);
  }
  return out;
}

function storeTenantSystemVariables(registryMap, tenantId, incomingVars, { replaceAll = false } = {}) {
  const tid = normalizeTenantId(tenantId);
  if (!registryMap || typeof registryMap.set !== 'function') {
    return [];
  }
  const tenantMap = getTenantSystemVariablesMap(registryMap, tid);
  storeSystemVariables(tenantMap, incomingVars, { replaceAll });
  for (const [k, v] of Array.from(registryMap.entries())) {
    if (normalizeTenantId(v?.tenantId) === tid) {
      registryMap.delete(k);
    }
  }
  const storedList = [];
  for (const item of tenantMap.values()) {
    const tagged = { ...item, tenantId: tid };
    registryMap.set(systemVarRegistryKey(tid, item.name), tagged);
    storedList.push(tagged);
  }
  return storedList;
}

function deleteTenantSystemVariable(registryMap, tenantId, varName) {
  const tid = normalizeTenantId(tenantId);
  if (!registryMap || typeof registryMap.delete !== 'function') return false;
  const key = systemVarRegistryKey(tid, varName);
  if (registryMap.has(key)) {
    registryMap.delete(key);
    return true;
  }
  if (tid === 'default' && registryMap.has(varName)) {
    const item = registryMap.get(varName);
    if (normalizeTenantId(item?.tenantId) === 'default') {
      registryMap.delete(varName);
      return true;
    }
  }
  return false;
}

function exportTenantSystemVariables(registryMap, tenantId, { includeSecrets = false, includeTenantId = false } = {}) {
  const tid = normalizeTenantId(tenantId);
  const tenantMap = getTenantSystemVariablesMap(registryMap, tid);
  const exported = exportSystemVariables(Array.from(tenantMap.values()), { includeSecrets });
  if (!includeTenantId) return exported;
  return exported.map(v => ({ ...v, tenantId: tid }));
}

/**
 * Stores a Target System in the registry map while capping size at 200 (evicting oldest).
 */
function storeTargetSystem(targetSystemsMap, sys) {
  if (!targetSystemsMap || typeof targetSystemsMap.set !== 'function' || !sys || !sys.id) {
    return;
  }
  if (!sys.tenantId) {
    sys.tenantId = 'default';
  } else {
    sys.tenantId = normalizeTenantId(sys.tenantId);
  }
  if (targetSystemsMap.has(sys.id)) {
    targetSystemsMap.delete(sys.id);
  }
  targetSystemsMap.set(sys.id, sys);
  while (targetSystemsMap.size > MAX_TARGET_SYSTEMS) {
    const oldestKey = targetSystemsMap.keys().next().value;
    if (oldestKey === undefined) break;
    targetSystemsMap.delete(oldestKey);
  }
}

/**
 * Stores a recorded session in the registry map while capping size at 50 (evicting oldest).
 */
function storeRecordedSession(sessionMap, session) {
  if (!sessionMap || typeof sessionMap.set !== 'function' || !session || !session.sessionId) {
    return;
  }
  const taggedSession = {
    ...session,
    tenantId: typeof session.tenantId === 'string' && session.tenantId.trim() ? session.tenantId.trim() : 'default'
  };
  if (sessionMap.has(taggedSession.sessionId)) {
    sessionMap.delete(taggedSession.sessionId);
  }
  sessionMap.set(taggedSession.sessionId, taggedSession);
  while (sessionMap.size > MAX_RECORDED_SESSIONS) {
    const oldestKey = sessionMap.keys().next().value;
    if (oldestKey === undefined) break;
    sessionMap.delete(oldestKey);
  }
}

/**
 * Stores a saved login sequence in the registry map while capping size at 50 (evicting oldest).
 */
function storeSavedSequence(sequenceMap, seq) {
  if (!sequenceMap || typeof sequenceMap.set !== 'function' || !seq || !seq.sequenceId) {
    return;
  }
  const seqTenantId = normalizeTenantId(seq.tenantId);
  seq.tenantId = seqTenantId;
  const normName = String(seq.name || '').trim().toLowerCase();
  const normTarget = String(seq.targetUrl || '').trim().toLowerCase();
  if (normName) {
    for (const [existingId, existingSeq] of sequenceMap.entries()) {
      if (existingId === seq.sequenceId) continue;
      if (normalizeTenantId(existingSeq?.tenantId) !== seqTenantId) continue;
      const exName = String(existingSeq?.name || '').trim().toLowerCase();
      const exTarget = String(existingSeq?.targetUrl || '').trim().toLowerCase();
      if (exName === normName && exTarget === normTarget) {
        mergeSavedSequenceSecrets(seq, existingSeq);
        sequenceMap.delete(existingId);
      }
    }
  }
  if (sequenceMap.has(seq.sequenceId)) {
    sequenceMap.delete(seq.sequenceId);
  }
  sequenceMap.set(seq.sequenceId, seq);
  while (sequenceMap.size > MAX_SAVED_SEQUENCES) {
    const oldestKey = sequenceMap.keys().next().value;
    if (oldestKey === undefined) break;
    sequenceMap.delete(oldestKey);
  }
}

/**
 * Stores normalized system variables in the registry map while preserving existing unmasked
 * secret values and enforcing `MAX_SYSTEM_VARIABLES` (100) LRU cap.
 */
function storeSystemVariables(systemVarsMap, incomingVars, { replaceAll = false } = {}) {
  if (!systemVarsMap || typeof systemVarsMap.set !== 'function') {
    return [];
  }
  const prevMap = new Map(systemVarsMap);
  if (replaceAll) {
    systemVarsMap.clear();
  }
  const normalized = normalizeSystemVariables(incomingVars);
  for (const item of normalized) {
    const prev = prevMap.get(item.name);
    let nextVal = item.value;
    let nextCategory = item.category;
    let nextDescription = item.description;
    let preservedUndecryptableEnvelope = null;
    let preservedExistingSecret = false;
    const isSecretPlaceholder = nextVal === '[SECRET]' || nextVal === '[REDACTED]';
    if (prev) {
      const prevHasRealValue = Boolean(
        prev.value && prev.value !== '[SECRET]' && prev.value !== '[REDACTED]'
      );
      const isKeepingExistingSecret =
        isSecretPlaceholder ||
        (nextVal === '' && (item.isSecret || prev.isSecret) && item.keepExistingSecret !== false);
      if (prevHasRealValue && isKeepingExistingSecret) {
        nextVal = prev.value;
        preservedExistingSecret = true;
      } else if (prev._undecryptableEnvelope && isKeepingExistingSecret) {
        nextVal = '';
        preservedUndecryptableEnvelope = prev._undecryptableEnvelope;
        preservedExistingSecret = true;
      }
      if (!nextDescription && prev.description) {
        nextDescription = prev.description;
      }
      if (nextCategory === 'custom' && prev.category && prev.category !== 'custom') {
        nextCategory = prev.category;
      }
    }
    const nextIsSecret = Boolean(
      item.isSecret ||
      SECRET_SYSTEM_VAR_CATEGORIES.has(nextCategory) ||
      (prev && prev.isSecret === true && (preservedExistingSecret || isSecretPlaceholder || nextVal === ''))
    );
    const mergedItem = {
      ...item,
      value: nextVal,
      isSecret: nextIsSecret,
      category: nextCategory,
      description: nextDescription,
      ...(preservedUndecryptableEnvelope ? { _undecryptableEnvelope: preservedUndecryptableEnvelope } : {})
    };
    if (systemVarsMap.has(mergedItem.name)) {
      systemVarsMap.delete(mergedItem.name);
    }
    systemVarsMap.set(mergedItem.name, mergedItem);
    while (systemVarsMap.size > MAX_SYSTEM_VARIABLES) {
      const oldestKey = systemVarsMap.keys().next().value;
      if (oldestKey === undefined) break;
      systemVarsMap.delete(oldestKey);
    }
  }
  return Array.from(systemVarsMap.values());
}

const MAX_JSON_STORAGE_BYTES = 10 * 1024 * 1024;

/**
 * Validates that a JSON storage file (and its parent directory) is not a symlink,
 * is a regular file when present, and does not exceed `maxBytes`.
 */
export function assertSafeJsonStorageFile(filePath, { maxBytes = MAX_JSON_STORAGE_BYTES, allowMissing = true } = {}) {
  if (typeof filePath !== 'string' || !filePath.trim() || filePath.includes('\u0000')) {
    const err = new Error('Invalid JSON storage file path');
    err.code = 'INVALID_STORAGE_PATH';
    err.statusCode = 400;
    throw err;
  }
  const resolvedPath = path.resolve(filePath);
  const parentDir = path.dirname(resolvedPath);

  let dirStat = null;
  try {
    dirStat = fs.lstatSync(parentDir);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw err;
    }
  }
  if (dirStat) {
    if (typeof dirStat.isSymbolicLink === 'function' && dirStat.isSymbolicLink()) {
      const err = new Error(`Storage directory must not be a symbolic link: ${parentDir}`);
      err.code = 'SYMLINK_BLOCKED';
      err.statusCode = 403;
      throw err;
    }
    if (typeof dirStat.isDirectory === 'function' && !dirStat.isDirectory()) {
      const err = new Error(`Storage parent path is not a directory: ${parentDir}`);
      err.code = 'INVALID_STORAGE_PATH';
      err.statusCode = 400;
      throw err;
    }
  }

  let fileStat = null;
  try {
    fileStat = fs.lstatSync(resolvedPath);
  } catch (err) {
    if (err?.code === 'ENOENT' && allowMissing) {
      return null;
    }
    if (err?.code === 'ENOENT') {
      err.statusCode = 404;
    }
    throw err;
  }

  if (typeof fileStat.isSymbolicLink === 'function' && fileStat.isSymbolicLink()) {
    const err = new Error(`Storage file must not be a symbolic link: ${resolvedPath}`);
    err.code = 'SYMLINK_BLOCKED';
    err.statusCode = 403;
    throw err;
  }
  if (typeof fileStat.isFile === 'function' && !fileStat.isFile()) {
    const err = new Error(`Storage path is not a regular file: ${resolvedPath}`);
    err.code = 'INVALID_STORAGE_PATH';
    err.statusCode = 400;
    throw err;
  }
  if (Number.isFinite(maxBytes) && Number(fileStat.size) > maxBytes) {
    const err = new Error(`Storage file exceeds maximum size of ${maxBytes} bytes: ${resolvedPath}`);
    err.code = 'STORAGE_TOO_LARGE';
    err.statusCode = 413;
    throw err;
  }

  return fileStat;
}

/**
 * Atomically writes JSON to `filePath` with `0o600` permissions after verifying
 * neither parent directory nor target path is a symlink.
 */
export function writeJsonFileSecure(filePath, data) {
  assertSafeJsonStorageFile(filePath, { allowMissing: true });
  const resolvedPath = path.resolve(filePath);
  const dir = path.dirname(resolvedPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const payload = JSON.stringify(data, null, 2);
  const tmpPath = `${resolvedPath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {}
    fs.renameSync(tmpPath, resolvedPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {}
    throw err;
  }
}

function loadPersistedSequences(historyDir, sequenceMap = null) {
  try {
    const filePath = path.join(historyDir, 'auth-sequences.json');
    if (!fs.existsSync(filePath)) return [];
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const list = Array.isArray(raw)
      ? raw
      : (raw && Array.isArray(raw.sequences) ? raw.sequences : []);
    const loaded = [];
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const norm = normalizeLoginSequence(item);
      norm.tenantId = normalizeTenantId(item.tenantId);
      loaded.push(norm);
      if (sequenceMap) {
        storeSavedSequence(sequenceMap, norm);
      }
    }
    return loaded;
  } catch {
    return [];
  }
}

function savePersistedSequences(historyDir, sequenceMap) {
  if (!historyDir || !sequenceMap) return;
  const filePath = path.join(historyDir, 'auth-sequences.json');
  const list = Array.from(sequenceMap.values()).map(s => ({
    ...exportLsrSequence(s, { includeSecrets: true }),
    tenantId: normalizeTenantId(s?.tenantId)
  }));
  writeJsonFileSecure(filePath, list);
}

const SECRET_SYSTEM_VAR_CATEGORIES = new Set(['password', 'token', 'otp_seed']);
const FORBIDDEN_SYSTEM_VAR_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function extractSystemVarEntriesFromParsed(raw) {
  if (Array.isArray(raw)) {
    return raw;
  }
  if (raw && typeof raw === 'object' && Array.isArray(raw.variables)) {
    return raw.variables;
  }
  if (raw && typeof raw === 'object') {
    const entries = [];
    for (const [k, v] of Object.entries(raw)) {
      if (FORBIDDEN_SYSTEM_VAR_KEYS.has(k)) continue;
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        entries.push({ name: v.name || k, ...v });
      } else {
        entries.push({ name: k, value: v });
      }
    }
    return entries;
  }
  return [];
}

export function loadPersistedSystemVariables(historyDir, systemVarsMap = null, { secretVault = null } = {}) {
  const filePath = path.join(historyDir, 'system-variables.json');
  const fileStat = assertSafeJsonStorageFile(filePath, { allowMissing: true });
  if (!fileStat) return [];

  try {
    const rawText = fs.readFileSync(filePath, 'utf8');
    if (Buffer.byteLength(rawText, 'utf8') > MAX_JSON_STORAGE_BYTES) {
      const err = new Error(`Storage file exceeds maximum size of ${MAX_JSON_STORAGE_BYTES} bytes: ${filePath}`);
      err.code = 'STORAGE_TOO_LARGE';
      err.statusCode = 413;
      throw err;
    }
    if (!rawText.trim()) return [];
    const raw = JSON.parse(rawText);
    const list = extractSystemVarEntriesFromParsed(raw);
    const normalizedAll = [];
    for (const item of list) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const varName = typeof item.name === 'string' ? item.name.trim() : '';
      if (!varName || FORBIDDEN_SYSTEM_VAR_KEYS.has(varName)) continue;
      const tid = normalizeTenantId(item.tenantId);

      let workingItem = { ...item, name: varName };
      let undecryptableEnvelope = null;

      if (item.encryptedValue && typeof item.encryptedValue === 'object' && !Array.isArray(item.encryptedValue)) {
        if (secretVault) {
          try {
            const decrypted = secretVault.decryptSecret(item.encryptedValue, `sysvar:${tid}:${varName}`);
            workingItem = {
              ...workingItem,
              value: decrypted,
              isSecret: true
            };
          } catch {
            // Preserve entry metadata + ciphertext envelope without crashing server startup
            undecryptableEnvelope = item.encryptedValue;
            workingItem = {
              ...workingItem,
              value: '',
              isSecret: true
            };
          }
        } else {
          undecryptableEnvelope = item.encryptedValue;
          workingItem = {
            ...workingItem,
            value: '',
            isSecret: true
          };
        }
      }

      const normList = normalizeSystemVariables([workingItem]);
      for (const nv of normList) {
        normalizedAll.push({
          ...nv,
          tenantId: tid,
          ...(undecryptableEnvelope ? { _undecryptableEnvelope: undecryptableEnvelope } : {})
        });
      }
      if (systemVarsMap && normList.length > 0) {
        storeTenantSystemVariables(systemVarsMap, tid, [workingItem]);
        const storedEntry = systemVarsMap.get(systemVarRegistryKey(tid, normList[0].name));
        if (storedEntry) {
          if (undecryptableEnvelope) {
            storedEntry._undecryptableEnvelope = undecryptableEnvelope;
          } else if ('_undecryptableEnvelope' in storedEntry) {
            delete storedEntry._undecryptableEnvelope;
          }
        }
      }
    }
    return normalizedAll;
  } catch (err) {
    if (err?.code === 'SYMLINK_BLOCKED' || err?.code === 'STORAGE_TOO_LARGE' || err?.code === 'INVALID_STORAGE_PATH') {
      throw err;
    }
    return [];
  }
}

function savePersistedSystemVariables(historyDir, systemVarsMap, { secretVault = null } = {}) {
  if (!historyDir || !systemVarsMap) return;
  const filePath = path.join(historyDir, 'system-variables.json');
  const list = [];
  for (const v of systemVarsMap.values()) {
    if (!v || !v.name) continue;
    const tid = normalizeTenantId(v.tenantId);
    const [exported] = exportSystemVariables([v], { includeSecrets: true });
    if (!exported) continue;

    const hasPlaintextValue =
      typeof exported.value === 'string' &&
      exported.value.length > 0 &&
      exported.value !== '[SECRET]' &&
      exported.value !== '[REDACTED]';
    const isSecretVar =
      exported.isSecret === true ||
      SECRET_SYSTEM_VAR_CATEGORIES.has(exported.category);

    if (v._undecryptableEnvelope && !hasPlaintextValue) {
      list.push({
        ...exported,
        value: '',
        isSecret: true,
        hasValue: true,
        encryptedValue: v._undecryptableEnvelope,
        tenantId: tid
      });
      continue;
    }

    if (secretVault && isSecretVar && hasPlaintextValue) {
      const envelope = secretVault.encryptSecret(exported.value, `sysvar:${tid}:${exported.name}`);
      list.push({
        ...exported,
        value: '',
        encryptedValue: envelope,
        tenantId: tid
      });
      continue;
    }

    list.push({
      ...exported,
      tenantId: tid
    });
  }
  writeJsonFileSecure(filePath, list);
}

/**
 * Inspects persisted `system-variables.json` (or live `systemVariables` map in memory mode)
 * for counts of encrypted, plaintext-secret, stale, and undecryptable variables.
 */
export function inspectSystemVariablesRotationStatus(
  historyDir,
  vault,
  tenantId = null,
  systemVarsMap = null,
  useInMemory = false
) {
  const cleanTenant = tenantId !== null && tenantId !== undefined ? normalizeTenantId(tenantId) : null;
  const entries = [];
  let source = 'memory';
  const filePath = (!useInMemory && historyDir) ? path.join(historyDir, 'system-variables.json') : null;
  const fileStat = filePath ? assertSafeJsonStorageFile(filePath, { allowMissing: true }) : null;

  if (fileStat) {
    source = 'disk';
    try {
      const rawText = fs.readFileSync(filePath, 'utf8');
      if (Buffer.byteLength(rawText, 'utf8') > MAX_JSON_STORAGE_BYTES) {
        const err = new Error(`Storage file exceeds maximum size of ${MAX_JSON_STORAGE_BYTES} bytes: ${filePath}`);
        err.code = 'STORAGE_TOO_LARGE';
        err.statusCode = 413;
        throw err;
      }
      if (rawText.trim()) {
        entries.push(...extractSystemVarEntriesFromParsed(JSON.parse(rawText)));
      }
    } catch (err) {
      if (err?.code === 'SYMLINK_BLOCKED' || err?.code === 'STORAGE_TOO_LARGE' || err?.code === 'INVALID_STORAGE_PATH') {
        throw err;
      }
      // Non-fatal inspection fallback
    }
  } else if (systemVarsMap && typeof systemVarsMap.values === 'function') {
    for (const v of systemVarsMap.values()) {
      if (v && typeof v === 'object') {
        entries.push(v);
      }
    }
  }

  let totalVariables = 0;
  let encryptedCount = 0;
  let currentKeyCount = 0;
  let staleCount = 0;
  let undecryptableCount = 0;
  let plaintextSecretCount = 0;
  let nonSecretCount = 0;

  for (const item of entries) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const varName = typeof item.name === 'string' ? item.name.trim() : '';
    if (!varName || FORBIDDEN_SYSTEM_VAR_KEYS.has(varName)) continue;
    const tid = normalizeTenantId(item.tenantId);
    if (cleanTenant !== null && tid !== cleanTenant) continue;

    totalVariables += 1;
    const category = String(item.category || 'custom').trim().toLowerCase();
    const isSecretVar = Boolean(item.isSecret) || SECRET_SYSTEM_VAR_CATEGORIES.has(category);
    const envelope =
      (item.encryptedValue && typeof item.encryptedValue === 'object' && !Array.isArray(item.encryptedValue))
        ? item.encryptedValue
        : (item._undecryptableEnvelope && typeof item._undecryptableEnvelope === 'object' && !Array.isArray(item._undecryptableEnvelope)
            ? item._undecryptableEnvelope
            : null);

    if (envelope) {
      encryptedCount += 1;
      if (vault && typeof vault.needsReencryption === 'function') {
        if (!vault.needsReencryption(envelope)) {
          currentKeyCount += 1;
        } else {
          staleCount += 1;
          try {
            vault.decryptSecret(envelope, `sysvar:${tid}:${varName}`);
          } catch {
            undecryptableCount += 1;
          }
        }
      } else {
        staleCount += 1;
        undecryptableCount += 1;
      }
      continue;
    }

    const rawVal = typeof item.value === 'string' ? item.value : '';
    const hasPlaintextValue = rawVal.length > 0 && rawVal !== '[SECRET]' && rawVal !== '[REDACTED]';
    if (isSecretVar && hasPlaintextValue && source === 'disk') {
      plaintextSecretCount += 1;
    } else if (!isSecretVar) {
      nonSecretCount += 1;
    }
  }

  return {
    persisted: source === 'disk',
    activeKeyId: vault ? vault.activeKeyId : null,
    totalVariables,
    encryptedCount,
    currentKeyCount,
    staleCount,
    undecryptableCount,
    plaintextSecretCount,
    nonSecretCount,
    canRetirePreviousKeys: staleCount === 0 && undecryptableCount === 0 && plaintextSecretCount === 0
  };
}

function loadPersistedTargetSystems(historyDir, targetSystemsMap = null) {
  try {
    const filePath = path.join(historyDir, 'target-systems.json');
    if (!fs.existsSync(filePath)) return [];
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const list = Array.isArray(raw)
      ? raw
      : (raw && Array.isArray(raw.systems) ? raw.systems : []);
    const loaded = [];
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      try {
        const norm = normalizeTargetSystem(item);
        norm.tenantId = normalizeTenantId(item.tenantId);
        loaded.push(norm);
        if (targetSystemsMap) {
          storeTargetSystem(targetSystemsMap, norm);
        }
      } catch {}
    }
    return loaded;
  } catch {
    return [];
  }
}

function savePersistedTargetSystems(historyDir, targetSystemsMap) {
  if (!historyDir || !targetSystemsMap) return;
  const filePath = path.join(historyDir, 'target-systems.json');
  const list = Array.from(targetSystemsMap.values()).map(s =>
    exportTargetSystem(s, { includeSecrets: true })
  );
  writeJsonFileSecure(filePath, list);
}

function loadPersistedTenantOwnership(historyDir) {
  const empty = {
    tasks: {},
    exchanges: {},
    rewriteRules: {},
    assets: {},
    findings: {},
    snapshots: {}
  };
  try {
    const filePath = path.join(historyDir, 'tenant-ownership.json');
    if (!fs.existsSync(filePath)) return empty;
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return empty;
    return {
      tasks: raw.tasks && typeof raw.tasks === 'object' && !Array.isArray(raw.tasks) ? raw.tasks : {},
      exchanges: raw.exchanges && typeof raw.exchanges === 'object' && !Array.isArray(raw.exchanges) ? raw.exchanges : {},
      rewriteRules: raw.rewriteRules && typeof raw.rewriteRules === 'object' && !Array.isArray(raw.rewriteRules) ? raw.rewriteRules : {},
      assets: raw.assets && typeof raw.assets === 'object' && !Array.isArray(raw.assets) ? raw.assets : {},
      findings: raw.findings && typeof raw.findings === 'object' && !Array.isArray(raw.findings) ? raw.findings : {},
      snapshots: raw.snapshots && typeof raw.snapshots === 'object' && !Array.isArray(raw.snapshots) ? raw.snapshots : {}
    };
  } catch {
    return empty;
  }
}

function savePersistedTenantOwnership(historyDir, ownership) {
  if (!historyDir || !ownership) return;
  const filePath = path.join(historyDir, 'tenant-ownership.json');
  const payload = {
    tasks: Object.fromEntries(ownership.taskTenants.entries()),
    exchanges: Object.fromEntries(ownership.exchangeTenants.entries()),
    rewriteRules: Object.fromEntries(ownership.rewriteRuleTenants.entries()),
    assets: Object.fromEntries(
      Array.from(ownership.assetTenants.entries()).map(([assetId, set]) => [assetId, Array.from(set)])
    ),
    findings: Object.fromEntries(ownership.findingTenants.entries()),
    snapshots: Object.fromEntries(ownership.snapshotTenants.entries())
  };
  writeJsonFileSecure(filePath, payload);
}

function loadPersistedCveDbSyncState(historyDir) {
  try {
    const filePath = path.join(historyDir, 'cve-db-sync.json');
    if (!fs.existsSync(filePath)) return normalizeCveDbSyncState({});
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return normalizeCveDbSyncState(raw);
  } catch {
    return normalizeCveDbSyncState({});
  }
}

function savePersistedCveDbSyncState(historyDir, syncState) {
  if (!historyDir || !syncState) return;
  const filePath = path.join(historyDir, 'cve-db-sync.json');
  writeJsonFileSecure(filePath, syncState);
}

/**
 * Preserves existing unmasked secrets from a previously saved login sequence
 * when an updated sequence contains redaction placeholders ('[SECRET]' or '[REDACTED]').
 */
function mergeSavedSequenceSecrets(seq, savedSeq) {
  if (!seq || !savedSeq || typeof savedSeq !== 'object') return seq;

  if (
    seq.otpConfig &&
    (seq.otpConfig.secret === '[REDACTED]' ||
      (!seq.otpConfig.secret && !seq.otpConfig.secretName && !seq.otpConfig.variableName)) &&
    savedSeq.otpConfig?.secret &&
    savedSeq.otpConfig.secret !== '[REDACTED]'
  ) {
    seq.otpConfig.secret = savedSeq.otpConfig.secret;
    if (savedSeq.otpConfig.enabled !== undefined && seq.otpConfig.enabled === false) {
      seq.otpConfig.enabled = Boolean(savedSeq.otpConfig.enabled);
    }
  }

  if (Array.isArray(savedSeq.secrets) && savedSeq.secrets.length > 0) {
    const prevSecretMap = new Map();
    for (const s of savedSeq.secrets) {
      if (s && typeof s.name === 'string' && s.value && s.value !== '[SECRET]' && s.value !== '[REDACTED]') {
        prevSecretMap.set(s.name, s);
      }
    }
    if (Array.isArray(seq.secrets) && seq.secrets.length > 0) {
      for (const s of seq.secrets) {
        if (s && (s.value === '[SECRET]' || s.value === '[REDACTED]') && prevSecretMap.has(s.name)) {
          s.value = prevSecretMap.get(s.name).value;
        }
      }
    } else if (prevSecretMap.size > 0) {
      seq.secrets = Array.from(prevSecretMap.values()).map(s => ({ ...s }));
    }
  }

  if (Array.isArray(seq.actions) && Array.isArray(savedSeq.actions)) {
    for (let i = 0; i < seq.actions.length; i++) {
      const act = seq.actions[i];
      if (!act || act.type !== 'change_input' || (act.value !== '[REDACTED]' && act.value !== '[SECRET]')) continue;
      const prevAct = savedSeq.actions.find(a => a && a.id === act.id) || savedSeq.actions[i];
      if (
        prevAct &&
        prevAct.type === 'change_input' &&
        prevAct.value &&
        prevAct.value !== '[REDACTED]' &&
        prevAct.value !== '[SECRET]'
      ) {
        act.value = prevAct.value;
      }
    }
  }

  return seq;
}

function buildVariableLookupMap({ systemVariables = null, secrets = null } = {}) {
  const map = new Map();
  if (systemVariables) {
    for (const v of normalizeSystemVariables(systemVariables)) {
      if (v.name && v.value && v.value !== '[SECRET]' && v.value !== '[REDACTED]') {
        map.set(v.name, v.value);
      }
    }
  }
  if (Array.isArray(secrets)) {
    for (const s of secrets) {
      if (s && typeof s.name === 'string' && s.name.trim() && s.value && s.value !== '[SECRET]' && s.value !== '[REDACTED]') {
        map.set(s.name.trim(), String(s.value));
      }
    }
  } else if (secrets instanceof Map) {
    for (const [k, v] of secrets.entries()) {
      if (typeof k === 'string' && k.trim() && v && v !== '[SECRET]' && v !== '[REDACTED]') {
        map.set(k.trim(), String(v));
      }
    }
  } else if (secrets && typeof secrets === 'object') {
    for (const [k, v] of Object.entries(secrets)) {
      if (k && v && v !== '[SECRET]' && v !== '[REDACTED]') {
        map.set(k.trim(), String(v));
      }
    }
  }
  return map;
}

function resolveUrlPlaceholders(rawUrl, { systemVariables = null, secrets = null } = {}) {
  const str = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!str || !/\{\{(?:VAR|SECRET):[^}]{1,128}\}\}/i.test(str)) {
    return { resolvedUrl: str, hadPlaceholder: false, unresolved: [] };
  }
  const lookup = buildVariableLookupMap({ systemVariables, secrets });
  const unresolved = [];
  const resolvedUrl = str.replace(/\{\{(?:VAR|SECRET):([^}]{1,128})\}\}/gi, (match, rawName) => {
    const key = String(rawName || '').trim();
    if (key && lookup.has(key)) {
      return lookup.get(key);
    }
    unresolved.push(key || match);
    return match;
  }).trim();
  return { resolvedUrl, hadPlaceholder: true, unresolved };
}

/**
 * Validates and normalizes an optional deviceCategory input (returns 400-ready error on invalid strings).
 */
function parseValidatedDeviceCategory(rawCategory) {
  if (rawCategory === undefined || rawCategory === null || rawCategory === '') {
    return { valid: true, category: 'all' };
  }
  if (typeof rawCategory !== 'string') {
    return { valid: false, error: 'Invalid deviceCategory: must be a string' };
  }
  const trimmed = rawCategory.trim().toLowerCase();
  if (!trimmed) {
    return { valid: true, category: 'all' };
  }
  const underscored = trimmed.replace(/-/g, '_');
  if (!Object.hasOwn(DEVICE_CATEGORY_ALIASES, trimmed) && !Object.hasOwn(DEVICE_CATEGORIES, underscored)) {
    return {
      valid: false,
      error: `Invalid deviceCategory "${rawCategory}". Expected all, smart_tv, ip_camera, pc_workstation, or a supported category.`
    };
  }
  return { valid: true, category: normalizeDeviceCategory(trimmed) };
}

/**
 * Validates a URL against SSRF rules (`validateTargets`) and scope/deny rules (`evaluateAssetGate`).
 */
function validateAndGateUrl(rawUrl, { allowPrivate = false, scopeRules = [], normalizeBare = false } = {}) {
  const candidate = normalizeBare ? normalizeTargetInput(rawUrl) : String(rawUrl || '').trim();
  const validation = validateTargets([candidate], { allowPrivate });
  if (!validation.valid) {
    return {
      ok: false,
      status: 400,
      payload: {
        error: validation.errors.join('; '),
        errors: validation.errors
      }
    };
  }
  const validatedUrl = validation.targets[0];
  const gate = evaluateAssetGate(validatedUrl, { rules: scopeRules });
  if (!gate.allowed) {
    return {
      ok: false,
      status: 403,
      payload: {
        error: gate.reason,
        code: gate.code || 'TARGET_RULE_BLOCKED'
      }
    };
  }
  return { ok: true, url: validatedUrl };
}

/**
 * Resolves a validated target URL via DNS (or sourceIp) and blocks DNS rebinding / private IP SSRF
 * or post-DNS asset gate violations before any outbound request is dispatched.
 */
async function prevalidateResolvedTarget(
  validatedUrl,
  {
    allowPrivate = false,
    scopeRules = [],
    dnsResolver = null,
    targetPinStore = null,
    sourceIp = null,
    sourceIpMap = null
  } = {}
) {
  const preDns = await resolveAndValidateTarget(validatedUrl, {
    resolver: dnsResolver,
    ...(targetPinStore ? { targetPinStore } : {}),
    allowPrivate,
    ...(sourceIp ? { sourceIp } : {}),
    ...(sourceIpMap ? { sourceIpMap } : {})
  });
  if (!preDns.valid && preDns.code === 'INVALID_SOURCE_IP') {
    return { ok: false, status: 400, payload: { error: preDns.reason, code: preDns.code } };
  }
  if (!preDns.valid && preDns.code === 'DNS_REBIND_OR_PRIVATE_IP') {
    return { ok: false, status: 403, payload: { error: preDns.reason, code: preDns.code } };
  }
  if (preDns.valid && Array.isArray(preDns.resolvedIps) && preDns.resolvedIps.length > 0 && scopeRules.length) {
    const postDnsGate = evaluateAssetGate(
      { url: validatedUrl, hostname: preDns.hostname, resolvedIps: preDns.resolvedIps },
      { rules: scopeRules }
    );
    if (!postDnsGate.allowed) {
      return {
        ok: false,
        status: 403,
        payload: { error: postDnsGate.reason, code: postDnsGate.code || 'TARGET_RULE_BLOCKED' }
      };
    }
  }
  return { ok: true, preDns };
}

/**
 * Validates an optional remote OAST relay URL (`http:` or `https:` only, no embedded credentials,
 * honoring `allowPrivate` and SSRF / built-in deny guardrails).
 */
export async function validateOastRelayUrl(
  rawRelay,
  {
    allowPrivate = false,
    scopeRules = [],
    dnsResolver = null
  } = {}
) {
  if (typeof rawRelay !== 'string' || !rawRelay.trim()) {
    return {
      ok: false,
      status: 400,
      payload: { error: 'oastRelay must be a non-empty http:// or https:// URL string' }
    };
  }
  const trimmed = rawRelay.trim();
  const authority = trimmed.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '').split(/[/?#]/)[0];
  if (authority.includes('@')) {
    return {
      ok: false,
      status: 400,
      payload: { error: 'oastRelay URL must not contain embedded username or password credentials' }
    };
  }
  const baseCheck = validateTargetUrl(trimmed, { allowPrivate, normalize: false });
  if (!baseCheck.valid) {
    return {
      ok: false,
      status: 400,
      payload: { error: `Invalid or disallowed oastRelay URL: ${baseCheck.error}` }
    };
  }
  try {
    const parsedRelay = new URL(baseCheck.normalized);
    if (!allowPrivate && parsedRelay.protocol !== 'https:') {
      return {
        ok: false,
        status: 400,
        payload: { error: 'Remote OAST relayUrl must use https:// unless allowPrivate is enabled' }
      };
    }
  } catch {
    return {
      ok: false,
      status: 400,
      payload: { error: 'Invalid or disallowed oastRelay URL' }
    };
  }
  const denyOnlyRules = Array.isArray(scopeRules)
    ? scopeRules.filter(
        r =>
          r &&
          r.enabled !== false &&
          (r.isAllowed === false ||
            r.is_allowed === false ||
            r.is_allowed === 0 ||
            ['deny', 'block'].includes(String(r.action || r.effect || r.constraint_type || r.constraintType || '').toLowerCase()))
      )
    : [];
  const gate = evaluateAssetGate(baseCheck.normalized, { rules: denyOnlyRules });
  if (!gate.allowed) {
    return {
      ok: false,
      status: 403,
      payload: { error: gate.reason, code: gate.code || 'TARGET_RULE_BLOCKED' }
    };
  }
  const dnsCheck = await prevalidateResolvedTarget(baseCheck.normalized, {
    allowPrivate,
    scopeRules: denyOnlyRules,
    dnsResolver
  });
  if (!dnsCheck.ok) {
    return {
      ok: false,
      status: dnsCheck.payload?.code === 'TARGET_RULE_BLOCKED' ? 403 : 400,
      payload: dnsCheck.payload
    };
  }
  return { ok: true, url: baseCheck.normalized, resolvedIps: dnsCheck.preDns?.resolvedIps || [] };
}

/**
 * Validates all URLs inside a normalized login sequence's actions (`navigate.url`,
 * `click_button.submitUrl`, `custom_request.url`) against SSRF, scope rules, and DNS pinning.
 */
async function validateSequenceActionUrls(
  seq,
  {
    allowPrivate = false,
    scopeRules = [],
    dnsResolver = null,
    targetPinStore = null,
    baseUrl = null,
    sourceIp = null,
    sourceIpMap = null,
    checkDns = true,
    systemVariables = null,
    secrets = null
  } = {}
) {
  const resolvedIpsByTarget = new Map();
  const validatedUrls = [];
  if (!seq || !Array.isArray(seq.actions)) return { ok: true, resolvedIpsByTarget, validatedUrls };
  const effectiveSecrets = secrets ?? seq.secrets ?? null;
  let effectiveBase = baseUrl || seq.targetUrl || null;
  if (effectiveBase) {
    effectiveBase = resolveUrlPlaceholders(effectiveBase, {
      systemVariables,
      secrets: effectiveSecrets
    }).resolvedUrl;
  }

  for (const act of seq.actions) {
    if (!act || typeof act !== 'object') continue;
    const rawActUrl =
      act.type === 'navigate'
        ? act.url
        : act.type === 'click_button'
          ? act.submitUrl
          : act.type === 'custom_request'
            ? act.url
            : '';
    const rawTrimmed = typeof rawActUrl === 'string' ? rawActUrl.trim() : '';
    if (!rawTrimmed) continue;

    const resolvedActInfo = resolveUrlPlaceholders(rawTrimmed, {
      systemVariables,
      secrets: effectiveSecrets
    });
    const trimmed = resolvedActInfo.resolvedUrl;
    if (!trimmed) continue;
    if (!checkDns && /\{\{(?:VAR|SECRET):[^}]+\}\}/i.test(rawTrimmed) && !/^https?:\/\//i.test(trimmed)) {
      continue;
    }

    const hasExplicitSchemeOrAuthority =
      trimmed.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/i.test(trimmed);

    let urlToValidate = null;
    if (hasExplicitSchemeOrAuthority) {
      urlToValidate = trimmed;
    } else if (effectiveBase) {
      try {
        urlToValidate = new URL(trimmed, effectiveBase).toString();
      } catch {
        return {
          ok: false,
          status: 400,
          payload: { error: `Invalid login sequence URL "${rawTrimmed}" at step ${act.step || ''}`.trim() }
        };
      }
    }

    if (urlToValidate) {
      const gated = validateAndGateUrl(urlToValidate, {
        allowPrivate,
        scopeRules,
        normalizeBare: false
      });
      if (!gated.ok) return gated;
      if (!validatedUrls.includes(gated.url)) {
        validatedUrls.push(gated.url);
      }

      if (checkDns) {
        const dnsCheck = await prevalidateResolvedTarget(gated.url, {
          allowPrivate,
          scopeRules,
          dnsResolver,
          targetPinStore,
          sourceIp,
          sourceIpMap
        });
        if (!dnsCheck.ok) return dnsCheck;
        if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
          resolvedIpsByTarget.set(gated.url, dnsCheck.preDns.resolvedIps);
        }
      }

      if (!effectiveBase && act.type === 'navigate') {
        effectiveBase = gated.url;
      }
    }
  }

  return { ok: true, resolvedIpsByTarget, validatedUrls };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.gif': 'image/gif',
  '.mp4': 'video/mp4'
};

/**
 * Apply hardened security headers on every response.
 */
function applySecurityHeaders(res, { isHttps = false } = {}) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (isHttps) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function normalizeLocalHostName(hostname) {
  const lower = String(hostname || '').toLowerCase();
  return lower === '::1' ? '[::1]' : lower;
}

/**
 * Validate Origin and Host headers against DNS rebinding & CSRF attacks.
 */
function isOriginAndHostAllowed(req, hostOriginConfig = {}) {
  return isHostAndOriginAllowed(req, hostOriginConfig);
}

/**
 * Shared JSON body parser enforcing a strict byte limit and Content-Type checks.
 */
function parseBodyWithLimit(req, res, { maxBytes = 65536, optional = false } = {}) {
  return new Promise(resolve => {
    let settled = false;

    const finish = (statusCode, data) => {
      if (settled || res.headersSent) return;
      settled = true;
      if (statusCode !== null) {
        sendJson(res, statusCode, data);
        resolve(null);
      } else {
        resolve(data);
      }
    };

    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    const isJsonContentType = contentType.includes('application/json');

    if (!optional && !isJsonContentType) {
      finish(415, { error: 'Content-Type must be application/json' });
      return;
    }

    let size = 0;
    const chunks = [];

    const onData = chunk => {
      if (settled || res.headersSent) return;
      size += chunk.length;
      if (size > maxBytes) {
        res.setHeader('Connection', 'close');
        const msg = maxBytes === 65536
          ? 'Payload too large (max 64KB)'
          : `Payload too large (max ${Math.round(maxBytes / 1024)}KB)`;
        finish(413, { error: msg });
        if (typeof res.once === 'function') {
          res.once('finish', () => {
            if (typeof req.destroy === 'function' && !req.destroyed) req.destroy();
          });
        }
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled || res.headersSent) return;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        finish(null, {});
        return;
      }
      if (optional && contentType && !isJsonContentType) {
        finish(415, { error: 'Content-Type must be application/json' });
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        finish(null, parsed);
      } catch (err) {
        finish(400, { error: `Invalid JSON body: ${err.message}` });
      }
    };

    const onError = () => {
      if (settled || res.headersSent) return;
      finish(400, { error: 'Stream read error' });
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);

    const early = req.__secscanEarlyBody;
    if (early) {
      delete req.__secscanEarlyBody;
      early.detach?.();
      for (const chunk of early.chunks) {
        onData(chunk);
      }
      if (early.errored) {
        onError(early.errored);
      } else if (early.ended) {
        onEnd();
      }
    }
  });
}

/**
 * Parse JSON body with strict 64KB limit.
 */
function parseJsonBody(req, res, maxBytes = 65536) {
  return parseBodyWithLimit(req, res, { maxBytes, optional: false });
}

const readJsonBody = parseJsonBody;

/**
 * Parses an optional JSON body: enforces 64KB 413 limit with or without Content-Type,
 * and rejects non-JSON Content-Type when a non-empty body is supplied.
 */
function parseOptionalJsonBody(req, res, maxBytes = 65536) {
  return parseBodyWithLimit(req, res, { maxBytes, optional: true });
}

/**
 * Reads exact raw UTF-8 request body string (required for HMAC body signature verification).
 */
function readRawBodyWithLimit(req, res, { maxBytes = 65536 } = {}) {
  return new Promise(resolve => {
    let settled = false;
    const finish = (statusCode, data) => {
      if (settled || res.headersSent) return;
      settled = true;
      if (statusCode !== null) {
        sendJson(res, statusCode, data);
        resolve(null);
      } else {
        resolve(data);
      }
    };

    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    if (!contentType.includes('application/json')) {
      finish(415, { error: 'Content-Type must be application/json' });
      return;
    }

    let size = 0;
    const chunks = [];
    const onData = chunk => {
      if (settled || res.headersSent) return;
      size += chunk.length;
      if (size > maxBytes) {
        res.setHeader('Connection', 'close');
        finish(413, { error: `Payload too large (max ${Math.round(maxBytes / 1024)}KB)` });
        if (typeof res.once === 'function') {
          res.once('finish', () => {
            if (typeof req.destroy === 'function' && !req.destroyed) req.destroy();
          });
        }
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled || res.headersSent) return;
      finish(null, Buffer.concat(chunks).toString('utf8'));
    };

    const onError = () => {
      if (settled || res.headersSent) return;
      finish(400, { error: 'Stream read error' });
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);

    const early = req.__secscanEarlyBody;
    if (early) {
      delete req.__secscanEarlyBody;
      early.detach?.();
      for (const chunk of early.chunks) {
        onData(chunk);
      }
      if (early.errored) {
        onError(early.errored);
      } else if (early.ended) {
        onEnd();
      }
    }
  });
}

const NON_SCAN_HISTORY_FILES = new Set([
  'advisory-cache.json',
  'auth-sequences.json',
  'system-variables.json',
  'target-systems.json',
  'cve-db-sync.json',
  'tenant-ownership.json',
  'vault.enc.json',
  'findings-triage.json'
]);

function collectServerScanHistory(historyDir, useInMemory, jobsMap, { tenantId = null, authEnabled = false } = {}) {
  if (authEnabled && !tenantId) {
    return [];
  }
  const records = [];
  if (!useInMemory && historyDir && fs.existsSync(historyDir)) {
    try {
      const files = fs.readdirSync(historyDir)
        .filter(f => f.endsWith('.json') && !NON_SCAN_HISTORY_FILES.has(f))
        .sort();
      for (const file of files) {
        try {
          const parsed = JSON.parse(fs.readFileSync(path.join(historyDir, file), 'utf8'));
          if (parsed && typeof parsed === 'object' && Array.isArray(parsed.results)) {
            if (authEnabled && (parsed.tenantId || 'default') !== tenantId) {
              continue;
            }
            records.push(parsed);
          }
        } catch {}
      }
    } catch {}
  }
  if (jobsMap instanceof Map) {
    for (const job of jobsMap.values()) {
      if (job?.status === 'completed' && job.result && Array.isArray(job.result.results)) {
        if (authEnabled && (job.tenantId || 'default') !== tenantId) {
          continue;
        }
        records.push({
          tenantId: job.tenantId || 'default',
          timestamp: job.result.completedAt || job.createdAt || new Date().toISOString(),
          targets: Array.isArray(job.targets) ? job.targets : [],
          results: job.result.results,
          ...(job.result.stacks ? { stacks: job.result.stacks } : {}),
          ...(job.result.risk ? { risk: job.result.risk } : {})
        });
      }
    }
  }
  return records;
}

const MAX_INLINE_TRIAGE_RECORDS = 5000;
const INLINE_TRIAGE_ISO_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i;
const FORBIDDEN_INLINE_TRIAGE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function assertNoForbiddenObjectKeys(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoForbiddenObjectKeys(value[i], seen);
    }
    return;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_INLINE_TRIAGE_KEYS.has(key)) {
      throw new TriageValidationError(
        `Rejected payload containing forbidden key "${key}"`,
        400,
        'UNSAFE_TRIAGE_PAYLOAD'
      );
    }
    assertNoForbiddenObjectKeys(value[key], seen);
  }
}

function validateInlineTriageExpiresAt(expiresAt) {
  if (expiresAt === null || expiresAt === undefined) {
    return null;
  }
  if (typeof expiresAt !== 'string') {
    throw new TriageValidationError('expiresAt must be an ISO-8601 date string or null', 400, 'INVALID_EXPIRES_AT');
  }
  const trimmed = expiresAt.trim();
  if (!trimmed) {
    return null;
  }
  if (!INLINE_TRIAGE_ISO_RE.test(trimmed)) {
    throw new TriageValidationError('expiresAt must be a valid ISO-8601 date string', 400, 'INVALID_EXPIRES_AT');
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    throw new TriageValidationError('expiresAt must be a valid ISO-8601 date string', 400, 'INVALID_EXPIRES_AT');
  }
  const datePart = trimmed.slice(0, 10);
  const [y, m, d] = datePart.split('-').map(Number);
  const utcCheck = new Date(Date.UTC(y, m - 1, d));
  if (
    utcCheck.getUTCFullYear() !== y ||
    utcCheck.getUTCMonth() + 1 !== m ||
    utcCheck.getUTCDate() !== d
  ) {
    throw new TriageValidationError(
      `expiresAt "${trimmed}" is not a valid calendar date`,
      400,
      'INVALID_EXPIRES_AT'
    );
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed) || trimmed.toUpperCase().endsWith('Z')) {
    const isoDay = new Date(ms).toISOString().slice(0, 10);
    if (isoDay !== datePart) {
      throw new TriageValidationError(
        `expiresAt "${trimmed}" is not a valid calendar date`,
        400,
        'INVALID_EXPIRES_AT'
      );
    }
  }
  return new Date(ms).toISOString();
}

/**
 * Strictly validates caller-supplied inline `triageRecords` arrays for CI diff
 * and executive report routes, stripping spoofing metadata and verifying tenant bounds.
 */
function validateInlineTriageRecords(rawRecords, expectedTenantId) {
  if (!Array.isArray(rawRecords)) {
    throw new TriageValidationError('triageRecords must be an array', 400, 'INVALID_TRIAGE_RECORDS');
  }
  if (rawRecords.length > MAX_INLINE_TRIAGE_RECORDS) {
    throw new TriageValidationError(
      `triageRecords exceeds maximum of ${MAX_INLINE_TRIAGE_RECORDS} items`,
      400,
      'TRIAGE_LIMIT_EXCEEDED'
    );
  }
  assertNoForbiddenObjectKeys(rawRecords);

  const cleanTenant = normalizeTenantId(expectedTenantId);
  const sanitized = [];
  for (const raw of rawRecords) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new TriageValidationError('Each triage record must be a JSON object', 400, 'INVALID_TRIAGE_RECORD');
    }
    if (raw.tenantId !== undefined && raw.tenantId !== null) {
      if (typeof raw.tenantId !== 'string' || raw.tenantId.trim() !== cleanTenant) {
        throw new TriageValidationError(
          'triageRecords entry tenantId must match the authorized tenant',
          400,
          'TENANT_MISMATCH'
        );
      }
    }
    const status = raw.status;
    if (typeof status !== 'string' || !TRIAGE_STATUSES.includes(status)) {
      throw new TriageValidationError(
        `Invalid triage status "${String(status ?? '')}": expected one of ${TRIAGE_STATUSES.join(', ')}`,
        400,
        'INVALID_TRIAGE_STATUS'
      );
    }
    if (raw.reason !== null && raw.reason !== undefined && typeof raw.reason !== 'string') {
      throw new TriageValidationError('reason must be a string', 400, 'INVALID_REASON');
    }
    const rawReason = typeof raw.reason === 'string' ? raw.reason : '';
    if (rawReason.includes('\u0000')) {
      throw new TriageValidationError('reason must not contain NUL bytes', 400, 'INVALID_REASON');
    }
    const cleanReason = rawReason.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
    if (cleanReason.length > 1000) {
      throw new TriageValidationError('reason exceeds maximum length of 1000 characters', 400, 'INVALID_REASON');
    }
    if (SUPPRESSING_STATUSES.includes(status) && cleanReason.length < 3) {
      throw new TriageValidationError(
        `reason is required (minimum 3 characters) when status is "${status}"`,
        400,
        'REASON_REQUIRED'
      );
    }
    const cleanExpiresAt = validateInlineTriageExpiresAt(raw.expiresAt ?? null);
    let cleanFingerprint;
    if (raw.fingerprint !== undefined && raw.fingerprint !== null) {
      if (typeof raw.fingerprint !== 'string') {
        throw new TriageValidationError('fingerprint must be a string', 400, 'INVALID_FINGERPRINT');
      }
      if (raw.fingerprint.trim() !== '') {
        cleanFingerprint = computeTriageFingerprint(raw.fingerprint);
      }
    }
    if (cleanFingerprint === undefined && raw.finding !== undefined && raw.finding !== null) {
      cleanFingerprint = computeTriageFingerprint(raw.finding);
    }

    sanitized.push({
      tenantId: cleanTenant,
      ...(cleanFingerprint !== undefined ? { fingerprint: cleanFingerprint } : {}),
      ...(raw.finding !== undefined && raw.finding !== null ? { finding: raw.finding } : {}),
      status,
      reason: cleanReason,
      expiresAt: cleanExpiresAt,
      ...(raw.checkId !== undefined ? { checkId: raw.checkId } : {}),
      ...(raw.name !== undefined ? { name: raw.name } : {}),
      ...(raw.target !== undefined ? { target: raw.target } : {}),
      ...(raw.url !== undefined ? { url: raw.url } : {}),
      ...(raw.path !== undefined ? { path: raw.path } : {}),
      ...(raw.endpoint !== undefined ? { endpoint: raw.endpoint } : {}),
      ...(raw.parameter !== undefined ? { parameter: raw.parameter } : {}),
      ...(raw.param !== undefined ? { param: raw.param } : {}),
      ...(raw.cveId !== undefined ? { cveId: raw.cveId } : {}),
      ...(raw.title !== undefined ? { title: raw.title } : {}),
      ...(raw.updatedBy !== undefined ? { updatedBy: raw.updatedBy } : {}),
      ...(raw.createdAt !== undefined ? { createdAt: raw.createdAt } : {}),
      ...(raw.updatedAt !== undefined ? { updatedAt: raw.updatedAt } : {})
    });
  }
  return sanitized;
}

function resolveApiRbacPolicy(req, pathname) {
  const method = String(req?.method || 'GET').toUpperCase();
  if (
    pathname === '/api/auth/me' ||
    pathname === '/api/auth/logout' ||
    (method === 'GET' && pathname === '/api/auth/permissions')
  ) {
    return { permission: null };
  }
  if (
    pathname === '/api/auth/users' ||
    pathname.startsWith('/api/auth/users/') ||
    pathname === '/api/auth/roles' ||
    pathname.startsWith('/api/auth/roles/')
  ) {
    return { permission: 'users:manage' };
  }
  if (pathname === '/api/auth/audit') {
    return { permission: 'audit:read' };
  }
  if (pathname === '/api/auth/api-keys' || pathname.startsWith('/api/auth/api-keys/')) {
    return { permission: 'apikeys:manage' };
  }
  if (pathname === '/api/targets/verify' || pathname.startsWith('/api/targets/verify/')) {
    return { permission: 'targets:verify' };
  }
  if (pathname === '/api/guard/settings' || pathname.startsWith('/api/guard/settings/')) {
    return { permission: 'guard:manage' };
  }
  if (pathname === '/api/llm' || pathname.startsWith('/api/llm/')) {
    return { permission: 'llm:manage' };
  }
  if (
    pathname === '/api/checks/scaffold' ||
    pathname.startsWith('/api/checks/scaffold/') ||
    pathname === '/api/cves/labs/scaffold' ||
    pathname.startsWith('/api/cves/labs/scaffold/')
  ) {
    return { permission: 'scaffold:write' };
  }
  if (
    pathname === '/api/cves/db-sync/schedule' ||
    pathname.startsWith('/api/cves/db-sync/schedule/') ||
    pathname === '/api/cves/db-sync/run' ||
    pathname.startsWith('/api/cves/db-sync/run/')
  ) {
    return { permission: 'cves:sync' };
  }
  if (pathname === '/api/system/pc-audit' || pathname.startsWith('/api/system/pc-audit/')) {
    return { permission: 'system:pc-audit' };
  }
  if (pathname === '/api/system/doctor' || pathname.startsWith('/api/system/doctor/')) {
    return { permission: 'system:doctor' };
  }
  if (pathname === '/api/repo/audit') {
    return { permission: 'repo:audit' };
  }
  if (pathname === '/api/vault/secrets') {
    return { permission: method === 'GET' ? 'vault:read' : 'vault:write' };
  }
  if (pathname === '/api/vault/status') {
    return { permission: 'vault:read' };
  }
  if (pathname === '/api/vault/reencrypt') {
    return { permission: 'vault:write' };
  }
  if (pathname === '/api/findings/triage') {
    return { permission: method === 'GET' ? 'scans:read' : 'scans:write' };
  }
  if (pathname.startsWith('/api/oast/workbench/')) {
    return { permission: method === 'GET' ? 'scans:read' : 'scans:write' };
  }
  if (pathname === '/api/auth/sessions' || pathname.startsWith('/api/auth/sessions/')) {
    return { permission: method === 'GET' ? 'vault:read' : 'vault:write' };
  }
  if (pathname === '/api/auth/variables' || pathname.startsWith('/api/auth/variables/')) {
    return { permission: method === 'GET' ? 'vault:read' : 'vault:write' };
  }
  if (pathname === '/api/auth/sequences' || pathname.startsWith('/api/auth/sequences/')) {
    return { permission: method === 'GET' ? 'vault:read' : 'vault:write' };
  }
  if (pathname === '/api/auth/otp-preview') {
    return { permission: 'vault:read' };
  }
  if (pathname === '/api/auth/record-session' || pathname === '/api/auth/macro-test') {
    return { permission: 'vault:write' };
  }
  if (pathname === '/api/runners/register') return { permission: 'runners:manage' };
  if (pathname === '/api/runners' || pathname === '/api/runners/jobs' || pathname.startsWith('/api/runners/jobs/')) {
    return { permission: method === 'POST' ? 'scans:write' : 'scans:read' };
  }
  if (
    pathname === '/api/sbom/correlate' ||
    pathname === '/api/ci/diff' ||
    pathname === '/api/ai/attack-paths' ||
    pathname === '/api/policy/validate-config' ||
    pathname === '/api/policy/status'
  ) {
    return { permission: 'scans:read' };
  }
  if (pathname === '/api/issues/sync') return { permission: 'issues:sync' };
  if (pathname === '/api/easm/diff') return { permission: 'easm:read' };
  if (
    pathname === '/api/reports/executive' ||
    pathname === '/api/report/html' ||
    pathname === '/api/reports/review' ||
    pathname === '/api/compliance/summary' ||
    /^\/api\/scan\/[^/]+\/export$/.test(pathname)
  ) {
    return { permission: 'reports:read' };
  }
  if (method === 'GET') {
    return { permission: 'scans:read' };
  }
  if (pathname === '/api/diff' || pathname === '/api/tools/decode' || pathname === '/api/tools/compare') {
    return { permission: 'scans:read' };
  }
  return { permission: 'scans:write' };
}

function sendJson(res, status, data, extraHeaders = {}, { headOnly = false } = {}) {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders
  });
  res.end(headOnly ? undefined : body);
}

function capApiCommunicationInput(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value.slice(0, 512);
  if (depth > 4) return undefined;
  if (Array.isArray(value)) {
    return value.slice(0, 50).map(item => capApiCommunicationInput(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 30)) {
      out[k] = capApiCommunicationInput(v, depth + 1);
    }
    return out;
  }
  return value;
}

/**
 * Broadcast an event to all connected SSE clients and record it in job events.
 */
export function broadcastJobEvent(job, evt) {
  const eventPayload = {
    ...evt,
    timestamp: new Date().toISOString(),
    progress: job.progress,
    phase: job.phase
  };
  if (!Array.isArray(job.events)) {
    job.events = [];
  }
  while (job.events.length >= MAX_JOB_EVENTS) {
    job.events.shift();
  }
  const storedEvent = eventPayload.type === 'complete'
    ? { ...eventPayload, result: undefined, hasResult: true }
    : eventPayload;
  if (storedEvent.type === 'complete') {
    delete storedEvent.result;
  }
  job.events.push(storedEvent);

  const eventName = eventPayload.type || 'message';
  const sseData = `event: ${eventName}\ndata: ${JSON.stringify(eventPayload)}\n\n`;

  if (job.clients) {
    for (const client of job.clients) {
      try {
        client.write(sseData);
      } catch {
        job.clients.delete(client);
      }
    }
  }
}

function sanitizeWorkbenchText(str, maxLen = 128) {
  return String(str ?? '')
    .replace(/[\x00-\x1F\x7F]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function parseWorkbenchStringInput(raw, fieldName, defaultValue = '') {
  if (raw === undefined || raw === null) {
    return { ok: true, value: defaultValue };
  }
  if (typeof raw !== 'string') {
    return { ok: false, error: `${fieldName} must be a string` };
  }
  const clean = sanitizeWorkbenchText(raw, 128);
  return { ok: true, value: clean || defaultValue };
}

function localWorkbenchHttpGet(port, reqPath, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    const req = http.get(
      {
        host: '127.0.0.1',
        port,
        path: reqPath,
        timeout: timeoutMs,
        headers: {
          'User-Agent': 'SecScan-OAST-Workbench-SelfTest/1.0'
        }
      },
      res => {
        const chunks = [];
        let totalBytes = 0;
        res.on('error', reject);
        res.on('data', chunk => {
          totalBytes += chunk.length;
          if (totalBytes <= 4096) {
            chunks.push(chunk);
          }
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode || 0,
            body: Buffer.concat(chunks).toString('utf8').slice(0, 4096)
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('OAST workbench self-test loopback request timed out'));
    });
    req.on('error', reject);
  });
}

function buildScanOastSummary(job, activeOastServer = null) {
  const status = activeOastServer && typeof activeOastServer.getStatus === 'function'
    ? activeOastServer.getStatus()
    : null;
  const snap = job?.oastStatusSnapshot || null;

  const httpBaseUrl = status?.httpBaseUrl || status?.baseUrl || snap?.httpBaseUrl || null;
  const httpPort = status?.httpPort ?? status?.port ?? snap?.httpPort ?? null;
  const dnsPort = status?.dnsPort ?? snap?.dnsPort ?? null;
  const baseDomain = status?.baseDomain || snap?.baseDomain || null;
  const rawRelayUrl = status?.relayUrl || snap?.relayUrl || job?.oastRelay || null;
  const relayUrl = rawRelayUrl ? redactEndpointQuery(rawRelayUrl) : null;

  const jobInteractions = Array.isArray(job?.oastInteractions) ? job.oastInteractions : [];
  let rawProviderInteractions = null;
  if (jobInteractions.length === 0 && activeOastServer && typeof activeOastServer.getInteractions === 'function') {
    try {
      rawProviderInteractions = activeOastServer.getInteractions();
    } catch {
      rawProviderInteractions = null;
    }
  }

  const interactions = jobInteractions.length > 0
    ? jobInteractions.slice(0, MAX_OAST_UI_INTERACTIONS)
    : (Array.isArray(rawProviderInteractions)
        ? rawProviderInteractions.slice(0, MAX_OAST_UI_INTERACTIONS).map(serializeOastInteractionForUi)
        : []);

  const verifiedInteractionsCount = Number.isFinite(Number(status?.verifiedInteractionsCount))
    ? Number(status.verifiedInteractionsCount)
    : interactions.length;

  const issuedTokensCount = Number.isFinite(Number(status?.issuedTokensCount))
    ? Number(status.issuedTokensCount)
    : 0;

  const interactionsTruncated = Boolean(
    job?.oastInteractionsTruncated ||
    (Array.isArray(rawProviderInteractions) && rawProviderInteractions.length > MAX_OAST_UI_INTERACTIONS) ||
    verifiedInteractionsCount > MAX_OAST_UI_INTERACTIONS
  );

  return {
    mode: job?.oastMode || 'auto',
    resolvedMode: job?.oastResolvedMode || (job?.oastMode === 'off' ? 'off' : 'off'),
    reason: job?.oastResolutionReason || null,
    enabled: Boolean(activeOastServer),
    httpBaseUrl,
    httpPort,
    dnsPort,
    baseDomain,
    relayUrl,
    issuedTokensCount,
    verifiedInteractionsCount,
    interactions,
    interactionsTruncated
  };
}

function redactErrMessageForUi(msg) {
  return redactSecretsInText(redactOastCallbackSignaturesInText(String(msg ?? '')));
}

function sanitizeTrafficExchangeForApi(exchange) {
  if (!exchange || typeof exchange !== 'object') return exchange;
  const reqHeaders = redactOastCallbackSignaturesInHeaders(exchange.reqHeaders || {});
  const resHeaders = redactOastCallbackSignaturesInHeaders(exchange.resHeaders || {});
  return {
    ...exchange,
    ...(typeof exchange.url === 'string' ? { url: redactOastCallbackSignaturesInText(exchange.url) } : {}),
    ...(typeof exchange.path === 'string' ? { path: redactOastCallbackSignaturesInText(exchange.path) } : {}),
    reqHeaders,
    resHeaders,
    ...(typeof exchange.req_headers_json === 'string' ? { req_headers_json: JSON.stringify(reqHeaders) } : {}),
    ...(typeof exchange.res_headers_json === 'string' ? { res_headers_json: JSON.stringify(resHeaders) } : {}),
    ...(typeof exchange.reqBody === 'string' ? { reqBody: redactOastCallbackSignaturesInText(exchange.reqBody) } : {}),
    ...(typeof exchange.resBody === 'string' ? { resBody: redactOastCallbackSignaturesInText(exchange.resBody) } : {})
  };
}

function sanitizeEvidenceSnapshotForApi(snap) {
  if (!snap || typeof snap !== 'object') return snap;
  const reqHeaders = redactOastCallbackSignaturesInHeaders(snap.reqHeaders || {});
  const resHeaders = redactOastCallbackSignaturesInHeaders(snap.resHeaders || {});
  const safeReqBodyText = typeof snap.reqBodyText === 'string'
    ? redactOastCallbackSignaturesInText(snap.reqBodyText)
    : snap.reqBodyText;
  const safeResBodyText = typeof snap.resBodyText === 'string'
    ? redactOastCallbackSignaturesInText(snap.resBodyText)
    : snap.resBodyText;
  return {
    ...snap,
    ...(typeof snap.url === 'string' ? { url: redactOastCallbackSignaturesInText(snap.url) } : {}),
    reqHeaders,
    resHeaders,
    ...(typeof snap.req_headers_json === 'string' ? { req_headers_json: JSON.stringify(reqHeaders) } : {}),
    ...(typeof snap.res_headers_json === 'string' ? { res_headers_json: JSON.stringify(resHeaders) } : {}),
    ...(typeof safeReqBodyText === 'string'
      ? { reqBodyText: safeReqBodyText, req_body_text: safeReqBodyText, reqBody: safeReqBodyText }
      : {}),
    ...(typeof safeResBodyText === 'string'
      ? { resBodyText: safeResBodyText, res_body_text: safeResBodyText, resBody: safeResBodyText }
      : {})
  };
}

function sanitizeEvidenceBindingForApi(binding) {
  if (!binding || typeof binding !== 'object') return binding;
  return {
    ...binding,
    ...(typeof binding.quote === 'string' ? { quote: redactOastCallbackSignaturesInText(binding.quote) } : {}),
    ...(typeof binding.note === 'string' ? { note: redactOastCallbackSignaturesInText(binding.note) } : {}),
    ...(binding.snapshot ? { snapshot: sanitizeEvidenceSnapshotForApi(binding.snapshot) } : {})
  };
}

function sanitizeVerificationAssessmentForApi(assessment) {
  if (!assessment || typeof assessment !== 'object') return assessment;
  return {
    ...assessment,
    ...(typeof assessment.reason === 'string' ? { reason: redactOastCallbackSignaturesInText(assessment.reason) } : {}),
    ...(typeof assessment.notes === 'string' ? { notes: redactOastCallbackSignaturesInText(assessment.notes) } : {}),
    ...(typeof assessment.error === 'string' ? { error: redactOastCallbackSignaturesInText(assessment.error) } : {}),
    ...(Array.isArray(assessment.matchedQuotes)
      ? {
          matchedQuotes: assessment.matchedQuotes.map(q =>
            typeof q === 'string' ? redactOastCallbackSignaturesInText(q) : q
          )
        }
      : {}),
    ...(Array.isArray(assessment.missingQuotes)
      ? {
          missingQuotes: assessment.missingQuotes.map(q =>
            typeof q === 'string' ? redactOastCallbackSignaturesInText(q) : q
          )
        }
      : {})
  };
}

function sanitizeRetestRecordForApi(retest) {
  if (!retest || typeof retest !== 'object') return retest;
  const sanitizedMatchedQuotes = Array.isArray(retest.matchedQuotes)
    ? retest.matchedQuotes.map(q => (typeof q === 'string' ? redactOastCallbackSignaturesInText(q) : q))
    : undefined;
  return {
    ...retest,
    ...(typeof retest.url === 'string' ? { url: redactOastCallbackSignaturesInText(retest.url) } : {}),
    ...(retest.reqHeaders ? { reqHeaders: redactOastCallbackSignaturesInHeaders(retest.reqHeaders) } : {}),
    ...(retest.resHeaders ? { resHeaders: redactOastCallbackSignaturesInHeaders(retest.resHeaders) } : {}),
    ...(typeof retest.notes === 'string' ? { notes: redactOastCallbackSignaturesInText(retest.notes) } : {}),
    ...(typeof retest.error === 'string' ? { error: redactOastCallbackSignaturesInText(retest.error) } : {}),
    ...(sanitizedMatchedQuotes !== undefined
      ? {
          matchedQuotes: sanitizedMatchedQuotes,
          ...(typeof retest.matched_quotes_json === 'string'
            ? { matched_quotes_json: JSON.stringify(sanitizedMatchedQuotes) }
            : {})
        }
      : {}),
    ...(retest.snapshot ? { snapshot: sanitizeEvidenceSnapshotForApi(retest.snapshot) } : {})
  };
}

function sanitizeFindingEvidenceForApi(evidence) {
  if (!evidence || typeof evidence !== 'object') return evidence;
  const safeState = evidence.state && typeof evidence.state === 'object'
    ? {
        ...evidence.state,
        ...(typeof evidence.state.verificationNote === 'string'
          ? { verificationNote: redactOastCallbackSignaturesInText(evidence.state.verificationNote) }
          : {}),
        ...(typeof evidence.state.verification_note === 'string'
          ? { verification_note: redactOastCallbackSignaturesInText(evidence.state.verification_note) }
          : {})
      }
    : evidence.state;
  return {
    ...evidence,
    ...(safeState !== undefined ? { state: safeState } : {}),
    bindings: Array.isArray(evidence.bindings)
      ? evidence.bindings.map(sanitizeEvidenceBindingForApi)
      : [],
    snapshots: Array.isArray(evidence.snapshots)
      ? evidence.snapshots.map(sanitizeEvidenceSnapshotForApi)
      : [],
    ...(Array.isArray(evidence.retests)
      ? { retests: evidence.retests.map(sanitizeRetestRecordForApi) }
      : {})
  };
}

/**
 * Executes a security scan job asynchronously with real-time SSE progress reporting.
 */
async function executeScanJob(job, ctx = {}) {
  let activeGovernedFetch = null;
  let ownedOastProvider = null;
  let activeOastServer = ctx.oastServer || null;
  try {
    const jobTenantId = normalizeTenantId(job.tenantId);
    const scanTaskId = job.taskId || `scan_${job.id}`;
    if (typeof ctx.setTaskTenant === 'function') {
      ctx.setTaskTenant(scanTaskId, jobTenantId);
    }
    const registerFindingTenant = (findingId) => {
      if (findingId && typeof ctx.setFindingTenant === 'function') {
        ctx.setFindingTenant(String(findingId), jobTenantId);
      }
    };
    const registerSnapshotTenant = (snapshotId) => {
      if (snapshotId && typeof ctx.setSnapshotTenant === 'function') {
        ctx.setSnapshotTenant(String(snapshotId), jobTenantId);
      }
    };

    job.progress = 5;
    job.phase = 'starting';
    broadcastJobEvent(job, {
      type: 'start',
      message: `Starting scan for target(s): ${job.targets.join(', ')}`
    });

    const allowPrivate = Boolean(job.allowPrivate);
    const enrichEngine = ctx.enrichEngine || new EnrichEngine({ allowPrivate });
    const activeGovernor = job.noiseProfile
      ? new NoiseGovernor({ profile: job.noiseProfile })
      : (typeof ctx.getNoiseGovernor === 'function' ? ctx.getNoiseGovernor() : ctx.noiseGovernor);
    const activeScopeRules = typeof ctx.getScopeRules === 'function' ? ctx.getScopeRules() : ctx.scopeRules;
    const targetPinStore = ctx.targetPinStore || new TargetPinStore({ allowPrivate });
    const customHeaders = job.headers && typeof job.headers === 'object' ? job.headers : {};
    const authHeaders = job.auth ? { Authorization: job.auth } : {};
    const scopedTrafficStore = typeof ctx.createTenantTrafficStore === 'function'
      ? ctx.createTenantTrafficStore(jobTenantId)
      : ctx.trafficStore;
    const deploymentGuardCheck = typeof ctx.createDeploymentHopGuard === 'function'
      ? ctx.createDeploymentHopGuard({
          tenantId: jobTenantId,
          principal: job.principal || null,
          allowPrivate,
          action: 'scan'
        })
      : null;
    const governedFetch = createGovernedFetch({
      ...(activeGovernor ? { governor: activeGovernor } : {}),
      ...(Array.isArray(activeScopeRules) && activeScopeRules.length ? { scopeRules: activeScopeRules } : {}),
      ...(scopedTrafficStore ? { trafficStore: scopedTrafficStore, taskId: scanTaskId } : {}),
      ...(ctx.dnsResolver ? { dnsResolver: ctx.dnsResolver } : {}),
      ...(job.sourceIp ? { sourceIp: job.sourceIp } : {}),
      ...(job.sourceIpMap ? { sourceIpMap: job.sourceIpMap } : {}),
      ...(deploymentGuardCheck ? { deploymentGuardCheck } : {}),
      ...(ctx.fetcher ? { fetcher: ctx.fetcher } : {}),
      enforceDnsValidation: true,
      allowPrivate,
      targetPinStore,
      retries: 2,
      timeout: job.timeout
    });
    activeGovernedFetch = governedFetch;
    const jsBundleGetCache = new Map();
    const MAX_CACHED_JS_BUNDLES = 32;
    let fetchWithRetry = async (url, opts = {}, ...rest) => {
      const safeOpts = opts && typeof opts === 'object' ? opts : {};
      const methodUpper = String(safeOpts.method || 'GET').toUpperCase();
      const hasCustomCallHeaders = Boolean(
        safeOpts.headers &&
        typeof safeOpts.headers === 'object' &&
        Object.keys(safeOpts.headers).length > 0
      );
      let cacheKey = null;
      if (
        methodUpper === 'GET' &&
        !safeOpts.body &&
        !hasCustomCallHeaders &&
        !safeOpts.noCache &&
        rest.length === 0
      ) {
        try {
          const uObj = new URL(url);
          if (
            (uObj.protocol === 'http:' || uObj.protocol === 'https:') &&
            !uObj.search &&
            /\.m?js$/i.test(uObj.pathname || '')
          ) {
            cacheKey = uObj.href;
          }
        } catch {}
      }

      if (cacheKey && jsBundleGetCache.has(cacheKey)) {
        const cached = jsBundleGetCache.get(cacheKey);
        const maxB = Number(safeOpts.maxBytes);
        const text = Number.isFinite(maxB) && maxB > 0 && cached.text.length > maxB
          ? cached.text.slice(0, maxB)
          : cached.text;
        return {
          ...cached,
          headers: cached.headers ? { ...cached.headers } : {},
          text
        };
      }

      const res = await governedFetch(
        url,
        {
          ...safeOpts,
          headers: { ...customHeaders, ...authHeaders, ...(safeOpts.headers || {}) }
        },
        ...rest
      );

      if (
        cacheKey &&
        res &&
        res.status === 200 &&
        typeof res.text === 'string' &&
        !res.truncated &&
        jsBundleGetCache.size < MAX_CACHED_JS_BUNDLES
      ) {
        const ct = typeof res.headers?.get === 'function'
          ? String(res.headers.get('content-type') || '')
          : String(res.headers?.['content-type'] || res.headers?.['Content-Type'] || '');
        if (!/text\/html/i.test(ct)) {
          const clonedHeaders = res.headers && typeof res.headers.entries === 'function'
            ? Object.fromEntries(res.headers.entries())
            : (res.headers && typeof res.headers === 'object' ? { ...res.headers } : {});
          jsBundleGetCache.set(cacheKey, {
            status: res.status,
            url: res.url || cacheKey,
            headers: clonedHeaders,
            text: res.text,
            truncated: false,
            ...(res.trafficId !== undefined ? { trafficId: res.trafficId } : {})
          });
        }
      }

      return res;
    };
    const copyFetchMeta = (src, dst) => {
      dst.governance = src.governance;
      dst.tlsAlpnProbe = src.tlsAlpnProbe;
      dst.sourceIp = src.sourceIp;
      dst.sourceIpMap = src.sourceIpMap;
      dst.resolveCache = src.resolveCache;
      dst.targetPinStore = src.targetPinStore;
      dst.hasCustomFetcher = src.hasCustomFetcher;
      if (src.isDefaultFetch !== undefined) {
        dst.isDefaultFetch = src.isDefaultFetch;
      }
      return dst;
    };
    copyFetchMeta(governedFetch, fetchWithRetry);

    let activeAuthManager = null;
    if (job.authSessionConfig) {
      const cfg = { ...job.authSessionConfig };
      if (cfg.sequenceId && !cfg.loginSequence && ctx.savedSequences?.has(cfg.sequenceId)) {
        const candidateSeq = ctx.savedSequences.get(cfg.sequenceId);
        if (!ctx.authEnabled || normalizeTenantId(candidateSeq?.tenantId) === jobTenantId) {
          cfg.loginSequence = candidateSeq;
        }
      }
      const mergedJobVarsMap = ctx.systemVariables
        ? getTenantSystemVariablesMap(ctx.systemVariables, jobTenantId)
        : new Map();
      if (cfg.systemVariables) {
        storeSystemVariables(mergedJobVarsMap, cfg.systemVariables);
      }
      const mergedJobSystemVars = Array.from(mergedJobVarsMap.values());

      let authManager;
      const savedSess = cfg.recordedSessionId && ctx.recordedSessions?.has(cfg.recordedSessionId)
        ? ctx.recordedSessions.get(cfg.recordedSessionId)
        : null;
      if (savedSess && (!ctx.authEnabled || normalizeTenantId(savedSess.tenantId) === jobTenantId)) {
        authManager = AuthSessionManager.fromRecordedSession(savedSess);
        if (cfg.loginSequence) {
          authManager.loginSequence = normalizeLoginSequence(cfg.loginSequence, authManager.targetUrl || job.targets[0]);
        }
        if (mergedJobSystemVars.length > 0) {
          for (const item of normalizeSystemVariables(mergedJobSystemVars)) {
            const prev = authManager.systemVariables.get(item.name);
            if (prev && prev.value && (item.value === '[SECRET]' || item.value === '[REDACTED]')) {
              continue;
            }
            authManager.systemVariables.set(item.name, item);
          }
        }
      } else {
        authManager = new AuthSessionManager({
          targetUrl: job.targets[0],
          ...cfg,
          systemVariables: mergedJobSystemVars
        });
      }

      if (
        !authManager.getRecordedSession().authenticated &&
        (authManager.username || authManager.loginPayload || authManager.loginUrl || authManager.loginSequence?.actions?.length)
      ) {
        broadcastJobEvent(job, {
          type: 'auth_session',
          status: 'authenticating',
          message: 'Logging in and recording authenticated session...'
        });
        await authManager.executeLoginMacro(fetchWithRetry);
      }

      activeAuthManager = authManager;
      storeRecordedSession(ctx.recordedSessions, {
        ...authManager.exportRecordedSession(),
        tenantId: jobTenantId
      });
      if (authManager.loginSequence?.actions?.length > 0 && ctx.savedSequences) {
        authManager.loginSequence.tenantId = jobTenantId;
        storeSavedSequence(ctx.savedSequences, authManager.loginSequence);
        if (!ctx.inMemory && ctx.historyDir) {
          savePersistedSequences(ctx.historyDir, ctx.savedSequences);
        }
      }
      fetchWithRetry = copyFetchMeta(fetchWithRetry, authManager.wrapFetch(fetchWithRetry));
      job.authSession = authManager.getRecordedSession({ includeSecrets: false });
      broadcastJobEvent(job, {
        type: 'auth_session',
        status: 'ready',
        authSession: job.authSession,
        message: `Authenticated session active (${job.authSession.cookieCount} cookie(s), JWT: ${job.authSession.hasBearerToken ? 'yes' : 'no'})`
      });
    }

    const scanners = await getScanners();

    if (!Array.isArray(job.oastInteractions)) job.oastInteractions = [];
    if (typeof job.oastInteractionsTruncated !== 'boolean') job.oastInteractionsTruncated = false;

    const oastResolution = resolveAutoOastMode({
      requestedMode: job.oastMode || 'auto',
      targets: job.targets,
      relayUrl: job.oastRelay
    });
    job.oastResolvedMode = oastResolution.effectiveMode || 'off';
    job.oastResolutionReason = oastResolution.reason;
    job._activeOastServer = activeOastServer;

    let sseOastInteractionCount = 0;
    const handleScanOastInteraction = item => {
      const sanitized = serializeOastInteractionForUi(item);
      if (job.oastInteractions.length < MAX_OAST_UI_INTERACTIONS) {
        job.oastInteractions.push(sanitized);
      } else {
        job.oastInteractionsTruncated = true;
      }
      if (sseOastInteractionCount < MAX_OAST_UI_INTERACTIONS) {
        sseOastInteractionCount++;
        const statusSnap = ownedOastProvider?.getStatus?.();
        const verifiedInteractionsCount = Number.isFinite(Number(statusSnap?.verifiedInteractionsCount))
          ? Number(statusSnap.verifiedInteractionsCount)
          : job.oastInteractions.length;
        broadcastJobEvent(job, {
          type: 'oast_interaction',
          interaction: sanitized,
          verifiedInteractionsCount
        });
      }
    };

    if (!activeOastServer && oastResolution.enabled && oastResolution.effectiveMode) {
      try {
        ownedOastProvider = new OastProviderManager({
          mode: oastResolution.effectiveMode,
          ...(job.oastRelay ? { relayUrl: job.oastRelay } : {}),
          ...(Array.isArray(activeScopeRules) && activeScopeRules.length ? { scopeRules: activeScopeRules } : {}),
          ...(ctx.dnsResolver ? { dnsResolver: ctx.dnsResolver } : {}),
          ...(ctx.fetcher ? { fetcher: ctx.fetcher } : {}),
          onInteraction: handleScanOastInteraction,
          allowPrivate
        });
        const oastStatus = await ownedOastProvider.start();
        activeOastServer = ownedOastProvider;
        job._activeOastServer = activeOastServer;
        const httpBaseUrl = oastStatus?.httpBaseUrl || oastStatus?.baseUrl || null;
        const rawRelayUrl = oastStatus?.relayUrl || job.oastRelay || null;
        const maskedRelayUrl = rawRelayUrl ? redactEndpointQuery(rawRelayUrl) : null;
        job.oastStatusSnapshot = {
          httpBaseUrl,
          httpPort: oastStatus?.httpPort ?? null,
          dnsPort: oastStatus?.dnsPort ?? null,
          baseDomain: oastStatus?.baseDomain || null,
          relayUrl: maskedRelayUrl
        };
        broadcastJobEvent(job, {
          type: 'oast_status',
          requestedMode: oastResolution.requestedMode,
          effectiveMode: oastResolution.effectiveMode,
          enabled: true,
          autoResolved: oastResolution.autoResolved,
          baseUrl: httpBaseUrl,
          httpBaseUrl,
          httpPort: oastStatus?.httpPort ?? null,
          dnsPort: oastStatus?.dnsPort ?? null,
          baseDomain: oastStatus?.baseDomain || null,
          relayUrl: maskedRelayUrl,
          reason: oastResolution.reason,
          message: `OAST blind callback listener active (${oastResolution.effectiveMode}${httpBaseUrl ? ` → ${httpBaseUrl}` : ''})`
        });
      } catch (oastErr) {
        ownedOastProvider = null;
        job._activeOastServer = null;
        job.oastResolvedMode = 'off';
        broadcastJobEvent(job, {
          type: 'oast_warning',
          oastMode: oastResolution.effectiveMode,
          message: `OAST provider (${oastResolution.effectiveMode}) could not start: ${redactSecretsInText(oastErr.message)}`
        });
      }
    } else if (!activeOastServer && oastResolution.requestedMode === 'auto') {
      broadcastJobEvent(job, {
        type: 'oast_status',
        requestedMode: 'auto',
        effectiveMode: 'off',
        enabled: false,
        autoResolved: true,
        baseUrl: null,
        httpBaseUrl: null,
        httpPort: null,
        dnsPort: null,
        baseDomain: null,
        relayUrl: null,
        reason: oastResolution.reason,
        message: oastResolution.reason
      });
    }

    const allResults = [];
    const stacks = [];
    const allDiscoveredMenus = [];
    const allDiscoveredForms = [];
    const allDiscoveredPages = [];
    const allSpaDiscoveries = [];
    const allRbacMatrices = [];
    let totalPagesFound = 0;

    const targetLimit = pLimit(Math.max(1, Math.min(job.concurrency, 10)));

    const schemesByHost = new Map();
    for (const jt of job.targets) {
      try {
        const u = new URL(jt);
        const hostKey = String(u.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
        if (!hostKey) continue;
        if (!schemesByHost.has(hostKey)) schemesByHost.set(hostKey, new Set());
        schemesByHost.get(hostKey).add(u.protocol.toLowerCase());
      } catch {}
    }

    const targetPromises = job.targets.map(initialTarget =>
      targetLimit(async () => {
        let siblingSchemes = [];
        try {
          const u = new URL(initialTarget);
          const hostKey = String(u.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
          siblingSchemes = Array.from(schemesByHost.get(hostKey) || []);
        } catch {}

        // 1. Tech Stack Fingerprinting
        job.phase = 'fingerprinting';
        job.progress = Math.min(job.progress + 5, 20);
        broadcastJobEvent(job, {
          type: 'fingerprinting',
          target: initialTarget,
          message: `Fingerprinting tech stack for ${initialTarget}...`
        });

        const seenBundleUrls = new Set();
        const seenConfigUrls = new Set();
        const budgetState = { bytes: 0 };
        const fp = await fingerprint(initialTarget, fetchWithRetry, {
          seenBundleUrls,
          seenConfigUrls,
          budgetState,
          deviceMode: Boolean(job.deviceMode),
          deviceCategory: job.deviceCategory || 'all',
          allowPrivate,
          ...(typeof ctx.tcpProbe === 'function' ? { tcpProbe: ctx.tcpProbe } : {}),
          ...(typeof ctx.portProbe === 'function' ? { portProbe: ctx.portProbe } : {}),
          ...(typeof ctx.rtspProbe === 'function' ? { rtspProbe: ctx.rtspProbe } : {}),
          ...(typeof ctx.udpProbe === 'function' ? { udpProbe: ctx.udpProbe } : {}),
          ...(typeof ctx.tlsProbe === 'function' ? { tlsProbe: ctx.tlsProbe } : {}),
          ...(ctx.multiPort !== undefined ? { multiPort: ctx.multiPort } : {}),
        });
        const safeFpApiComm = fp.apiCommunication ? sanitizeApiCommunication(fp.apiCommunication) : null;
        if (safeFpApiComm) fp.apiCommunication = safeFpApiComm;
        const safeFpRuntimeSca = fp.runtimeSca ? sanitizeRuntimeSca(fp.runtimeSca) : null;
        if (safeFpRuntimeSca) fp.runtimeSca = safeFpRuntimeSca;
        const isDeviceBasePortClosed = Boolean(
          fp.deviceInfo?.basePortClosed &&
          (fp.deviceInfo?.detected || job.deviceMode)
        );
        const effectiveProfileForSelection =
          String(job.profile || 'smart').toLowerCase() === 'smart' && isDeviceBasePortClosed
            ? 'device'
            : job.profile;
        let { activeScanners, skippedScanners } = selectScannersForStack(scanners, {
          profile: effectiveProfileForSelection,
          fp,
          techOverride: job.techOverride,
          forceAll: job.forceAll
        });
        if (Array.isArray(job.checks) && job.checks.length > 0) {
          const wantedLower = new Set(job.checks.map(c => String(c).trim().toLowerCase()).filter(Boolean));
          const matchesCheckOrCve = (s) => {
            if (wantedLower.has(String(s.name || '').toLowerCase())) return true;
            const cveList = Array.isArray(s.meta?.cveIds) ? s.meta.cveIds : [];
            return cveList.some(cve => wantedLower.has(String(cve).toLowerCase()));
          };
          activeScanners = scanners.filter(matchesCheckOrCve);
          skippedScanners = scanners.filter(s => !matchesCheckOrCve(s));
        }
        if (
          isDeviceBasePortClosed &&
          !fp.deviceInfo.activeHttpOrigin &&
          !fp.deviceInfo.activeHttpsOrigin
        ) {
          const nonHttpOnly = [];
          const skippedHttpOnly = [];
          for (const s of activeScanners) {
            if (s.name === 'device-security') nonHttpOnly.push(s);
            else skippedHttpOnly.push(s);
          }
          activeScanners = nonHttpOnly;
          skippedScanners = [...skippedScanners, ...skippedHttpOnly];
        }

        stacks.push({
          target: initialTarget,
          primary: fp.primary,
          confidence: fp.confidence,
          summary: fp.summary,
          stack: fp.stack,
          detectedTags: fp.detectedTags,
          recommendedProfile: fp.recommendedProfile,
          categories: fp.categories,
          apiCommunication: safeFpApiComm,
          runtimeSca: safeFpRuntimeSca,
          deviceInfo: fp.deviceInfo || null,
          activeChecksCount: activeScanners.length,
          skippedChecksCount: skippedScanners.length,
          skippedChecks: skippedScanners.map(s => s.name)
        });

        broadcastJobEvent(job, {
          type: 'fingerprint',
          target: initialTarget,
          primary: fp.primary,
          confidence: fp.confidence,
          summary: fp.summary,
          stack: fp.stack,
          detectedTags: fp.detectedTags,
          recommendedProfile: fp.recommendedProfile,
          categories: fp.categories,
          apiCommunication: safeFpApiComm,
          runtimeSca: safeFpRuntimeSca,
          deviceInfo: fp.deviceInfo || null,
          activeChecksCount: activeScanners.length,
          skippedChecksCount: skippedScanners.length,
          skippedChecks: skippedScanners.map(s => s.name),
          message: `Detected stack: ${
            fp.summary ||
            (fp.stack && fp.stack.length
              ? fp.stack.map(s => `${s.tech} (${s.score})`).join(', ')
              : 'Generic Web Application')
          } (${activeScanners.length} checks active, ${skippedScanners.length} skipped)`
        });

        // 2. Autonomous Web Crawling
        job.phase = 'crawling';
        job.progress = Math.min(job.progress + 10, 35);
        broadcastJobEvent(job, {
          type: 'crawling',
          target: initialTarget,
          message: isDeviceBasePortClosed
            ? `Standard HTTP port closed on ${initialTarget}; skipping web crawl and routing to device ports...`
            : `Discovering pages on ${initialTarget} (max depth: ${job.maxDepth})...`
        });

        const normalizedInitialTarget = String(initialTarget || '').replace(/\/+$/, '');
        const { discoveredUrls, discoveredMenus, discoveredForms } = await runTargetCrawlPipeline(
          initialTarget,
          fetchWithRetry,
          {
            maxDepth: job.maxDepth,
            authManager: activeAuthManager,
            fp,
            activeScanners,
            activeFuzzingChecks: ACTIVE_FUZZING_CHECKS,
            isDeviceBasePortClosed,
            seenBundleUrls,
            seenConfigUrls,
            budgetState,
            onCrawlDepth: ({ depth, pending, pagesFound }) => {
              broadcastJobEvent(job, {
                type: 'crawl_depth',
                target: initialTarget,
                depth,
                pending,
                pagesFound,
                message: `Depth ${depth}: Analyzing ${pending} pages for links, menus & forms...`
              });
            }
          }
        );

        allDiscoveredMenus.push(...discoveredMenus);
        allDiscoveredForms.push(...discoveredForms);
        for (const u of discoveredUrls) {
          if (!allDiscoveredPages.includes(u)) allDiscoveredPages.push(u);
        }
        totalPagesFound += discoveredUrls.length;

        if (job.spa && !isDeviceBasePortClosed) {
          try {
            const spaRes = await crawlSpaWithBrowser(initialTarget, {
              maxDepth: job.maxDepth,
              allowPrivate,
              enforceDnsValidation: true,
              ...(Array.isArray(activeScopeRules) && activeScopeRules.length ? { scopeRules: activeScopeRules } : {}),
              targetPinStore,
              ...(job.sourceIp ? { sourceIp: job.sourceIp } : {}),
              ...(job.sourceIpMap ? { sourceIpMap: job.sourceIpMap } : {}),
              ...(ctx.dnsResolver ? { dnsResolver: ctx.dnsResolver } : {}),
              governedFetch: fetchWithRetry,
              headers: customHeaders
            });
            const spaDiscovery = {
              target: initialTarget,
              backend: spaRes?.backend || 'node-spa-fallback',
              routesCount: Array.isArray(spaRes?.routes) ? spaRes.routes.length : 0,
              apiEndpointsCount: Array.isArray(spaRes?.apiEndpoints) ? spaRes.apiEndpoints.length : 0,
              graphqlOperationsCount: Array.isArray(spaRes?.graphqlOperations) ? spaRes.graphqlOperations.length : 0,
              domFindingsCount: Array.isArray(spaRes?.domFindings) ? spaRes.domFindings.length : 0,
              routes: Array.isArray(spaRes?.routes) ? spaRes.routes.slice(0, 50) : [],
              apiEndpoints: Array.isArray(spaRes?.apiEndpoints) ? spaRes.apiEndpoints.slice(0, 50) : [],
              graphqlOperations: Array.isArray(spaRes?.graphqlOperations) ? spaRes.graphqlOperations.slice(0, 50) : [],
              domFindings: Array.isArray(spaRes?.domFindings) ? spaRes.domFindings.slice(0, 50) : []
            };
            allSpaDiscoveries.push(spaDiscovery);
            broadcastJobEvent(job, {
              type: 'spa_crawl',
              target: initialTarget,
              spaDiscovery,
              message: `SPA crawler (${spaDiscovery.backend}) discovered ${spaDiscovery.routesCount} route(s), ${spaDiscovery.apiEndpointsCount} API endpoint(s), and ${spaDiscovery.domFindingsCount} DOM finding(s) on ${initialTarget}`
            });
          } catch {}
        }

        let targetRbacFindings = [];
        if (
          activeAuthManager?.getRecordedSession()?.authenticated === true &&
          (discoveredMenus.length > 0 || discoveredForms.length > 0)
        ) {
          try {
            const targetRbac = await auditMenuAndFormAccessControl({
              discoveredMenus,
              discoveredForms,
              unauthFetch: governedFetch,
              authManager: activeAuthManager,
              maxProbes: 12
            });
            allRbacMatrices.push(targetRbac);
            if (Array.isArray(targetRbac.findings) && targetRbac.findings.length > 0) {
              targetRbacFindings = targetRbac.findings.map(rf => {
                const meta = getCheckMeta(rf.checkId || 'bola-mass-assignment');
                const enriched = enrichEngine.enrichFinding(
                  {
                    target: rf.url || initialTarget,
                    ...rf,
                    meta
                  },
                  { allowPrivate }
                );
                if (enriched.status !== 'SAFE' && enriched.status !== 'ERROR') {
                  registerFindingTenant(`${enriched.checkId}::${enriched.target}`);
                  registerFindingTenant(`${enriched.checkId}::${initialTarget}`);
                  registerFindingTenant(`${enriched.checkId}::${normalizedInitialTarget}`);
                  if (enriched.id) registerFindingTenant(enriched.id);
                }
                return enriched;
              });
            }
          } catch {
            // Non-fatal RBAC matrix probe error
          }
        }

        broadcastJobEvent(job, {
          type: 'crawl_complete',
          target: initialTarget,
          pagesFound: discoveredUrls.length,
          pages: discoveredUrls,
          menusFound: discoveredMenus.length,
          formsFound: discoveredForms.length,
          menus: discoveredMenus,
          forms: discoveredForms,
          message: `Crawl complete. Found ${discoveredUrls.length} unique pages, ${discoveredMenus.length} menu/submenu items, and ${discoveredForms.length} forms on ${initialTarget}`
        });

        // 3. Run active scanners across discovered pages
        job.phase = 'scanning';

        const pageScannersMap = new Map();
        let targetPlanned = 0;
        for (const page of discoveredUrls) {
          const isRoot = (page.replace(/\/+$/, '') === normalizedInitialTarget || discoveredUrls.length === 1);
          const checksForPage = isRoot
            ? activeScanners
            : activeScanners.filter(s => ACTIVE_FUZZING_CHECKS.has(s.name));
          pageScannersMap.set(page, checksForPage);
          targetPlanned += checksForPage.length;
        }

        const totalChecks = Math.max(1, targetPlanned);
        let completedChecks = 0;

        broadcastJobEvent(job, {
          type: 'scanning',
          target: initialTarget,
          checkCount: activeScanners.length,
          pageCount: discoveredUrls.length,
          plannedChecks: totalChecks,
          message: `Running checks against ${discoveredUrls.length} discovered pages (${totalChecks} total checks planned)...`
        });

        const pageLimit = pLimit(3);
        const scannerOptions = {
          allowPrivate,
          deviceMode: Boolean(job.deviceMode),
          deviceCategory: job.deviceCategory || 'all',
          spa: Boolean(job.spa),
          oastMode: job.oastResolvedMode || job.oastMode || 'off',
          ...(job.oastRelay ? { oastRelay: redactEndpointQuery(job.oastRelay) } : {}),
          ...(activeOastServer ? { oastServer: activeOastServer } : {}),
          siblingSchemes,
          ...(typeof ctx.tcpProbe === 'function' ? { tcpProbe: ctx.tcpProbe } : {}),
          ...(typeof ctx.portProbe === 'function' ? { portProbe: ctx.portProbe } : {}),
          ...(typeof ctx.rtspProbe === 'function' ? { rtspProbe: ctx.rtspProbe } : {}),
          ...(typeof ctx.udpProbe === 'function' ? { udpProbe: ctx.udpProbe } : {}),
          ...(typeof ctx.tlsProbe === 'function' ? { tlsProbe: ctx.tlsProbe } : {}),
          ...(typeof ctx.tlsConnect === 'function' ? { tlsConnect: ctx.tlsConnect } : {}),
          ...(ctx.multiPort !== undefined ? { multiPort: ctx.multiPort } : {}),
          ...(fp.deviceInfo?.detected ? {
            cachedDeviceScan: {
              isQuickFingerprint: true,
              deviceProfile: fp.deviceInfo,
              host: fp.deviceInfo.host,
              openPorts: Array.isArray(fp.deviceInfo.openPorts) ? fp.deviceInfo.openPorts : [],
              ...(Array.isArray(fp.deviceInfo.openServices) ? { openServices: fp.deviceInfo.openServices } : {}),
              deviceCategory: job.deviceCategory || 'all'
            }
          } : {}),
          ...(Array.isArray(activeScopeRules) && activeScopeRules.length ? { scopeRules: activeScopeRules } : {}),
          ...(activeGovernor ? { governor: activeGovernor } : {}),
          ...(ctx.dnsResolver ? { dnsResolver: ctx.dnsResolver } : {}),
          ...(discoveredForms.length > 0 ? { discoveredForms } : {}),
          ...(discoveredUrls.length > 0 ? { verificationUrls: discoveredUrls.slice(0, 3) } : {}),
          targetPinStore
        };

        const pageResultsNested = await Promise.all(
          discoveredUrls.map(page =>
            pageLimit(async () => {
              const targetPageResults = [];
              const scannersForPage = pageScannersMap.get(page) || [];

              for (const scanner of scannersForPage) {
                let targetForCheck = page;
                if (isDeviceBasePortClosed && scanner.name !== 'device-security') {
                  if (scanner.name === 'ssl-tls' && fp.deviceInfo.activeHttpsOrigin) {
                    targetForCheck = fp.deviceInfo.activeHttpsOrigin;
                  } else if (fp.deviceInfo.activeHttpOrigin) {
                    targetForCheck = fp.deviceInfo.activeHttpOrigin;
                  } else if (fp.deviceInfo.activeHttpsOrigin) {
                    targetForCheck = fp.deviceInfo.activeHttpsOrigin;
                  }
                }
                try {
                  const trackedFetch = createTrackedFetch(fetchWithRetry);
                  const res = await scanner.run(targetForCheck, trackedFetch, scannerOptions);
                  const meta = res.meta || scanner.meta || getCheckMeta(scanner.name);
                  const finding = enrichEngine.enrichFinding({
                    target: targetForCheck,
                    checkId: scanner.name,
                    ...res,
                    meta
                  }, { allowPrivate, capturedTraces: trackedFetch.getTraces() });

                  if (finding.status !== 'SAFE' && finding.status !== 'ERROR') {
                    const findingIdsToBind = new Set([
                      `${finding.checkId}::${finding.target}`,
                      `${finding.checkId}::${initialTarget}`,
                      `${finding.checkId}::${normalizedInitialTarget}`
                    ]);
                    for (const fid of findingIdsToBind) {
                      registerFindingTenant(fid);
                    }
                    if (finding.id) {
                      registerFindingTenant(finding.id);
                    }
                    if (
                      finding.trafficId &&
                      ctx.evidenceStore &&
                      typeof ctx.evidenceStore.captureSnapshotFromExchange === 'function' &&
                      typeof ctx.evidenceStore.bindEvidence === 'function'
                    ) {
                      try {
                        const snap = ctx.evidenceStore.captureSnapshotFromExchange(finding.trafficId, {
                          taskId: scanTaskId
                        });
                        if (snap?.id) {
                          registerSnapshotTenant(snap.id);
                          const firstQuote = Array.isArray(finding.evidenceQuotes) && finding.evidenceQuotes.length > 0
                            ? finding.evidenceQuotes[0]
                            : '';
                          for (const fid of findingIdsToBind) {
                            ctx.evidenceStore.bindEvidence({
                              findingId: fid,
                              snapshotId: snap.id,
                              role: 'proof',
                              quote: firstQuote
                            });
                          }
                        }
                      } catch {
                        // Non-fatal evidence binding error
                      }
                    }
                  }

                  targetPageResults.push(finding);

                  completedChecks++;
                  const progressPct = 35 + Math.round((completedChecks / totalChecks) * 55);
                  job.progress = Math.min(progressPct, 92);

                  broadcastJobEvent(job, {
                    type: 'check',
                    target: targetForCheck,
                    checkId: scanner.name,
                    status: finding.status,
                    severity: finding.severity,
                    name: finding.name || scanner.name,
                    title: meta?.title || finding.name || scanner.name,
                    fix: finding.fix || meta?.defaultFix || null,
                    reason: finding.reason || null,
                    ...(finding.detail ? { detail: finding.detail } : {}),
                    ...(finding.path ? { path: finding.path } : {}),
                    ...(finding.device ? { device: finding.device } : {}),
                    ...(finding.deviceCategory ? { deviceCategory: finding.deviceCategory } : {}),
                    ...(Array.isArray(finding.openPorts) ? { openPorts: finding.openPorts } : {}),
                    ...(Array.isArray(finding.files) ? { files: finding.files } : {}),
                    ...(Array.isArray(finding.findings) ? { findings: finding.findings } : {}),
                    ...(Array.isArray(finding.missing) ? { missing: finding.missing } : {}),
                    ...(Array.isArray(finding.present) ? { present: finding.present } : {}),
                    ...(Array.isArray(finding.evidenceQuotes) ? { evidenceQuotes: finding.evidenceQuotes } : {}),
                    ...(finding.reproVerified !== undefined ? { reproVerified: finding.reproVerified } : {}),
                    ...(finding.poeLevel !== undefined ? { poeLevel: finding.poeLevel } : {}),
                    ...(finding.trafficId !== undefined ? { trafficId: finding.trafficId } : {}),
                    cwe: finding.cwe,
                    owasp: finding.owasp,
                    cvssScore: finding.cvssScore,
                    cveIds: finding.cveIds,
                    ...(finding.reproduction ? { reproduction: finding.reproduction } : {})
                  });
                } catch (err) {
                  const meta = scanner.meta || getCheckMeta(scanner.name);
                  const safeErrMessage = redactErrMessageForUi(err?.message);
                  const errorFinding = enrichEngine.enrichFinding({
                    target: targetForCheck,
                    checkId: scanner.name,
                    name: scanner.name,
                    status: 'ERROR',
                    severity: 'LOW',
                    reason: safeErrMessage,
                    meta
                  }, { allowPrivate });
                  targetPageResults.push(errorFinding);
                  completedChecks++;
                  const progressPct = 35 + Math.round((completedChecks / totalChecks) * 55);
                  job.progress = Math.min(progressPct, 92);

                  broadcastJobEvent(job, {
                    type: 'check',
                    target: targetForCheck,
                    checkId: scanner.name,
                    status: errorFinding.status,
                    severity: errorFinding.severity,
                    name: errorFinding.name || scanner.name,
                    title: meta?.title || errorFinding.name || scanner.name,
                    fix: errorFinding.fix || meta?.defaultFix || null,
                    reason: errorFinding.reason || safeErrMessage || null,
                    cwe: errorFinding.cwe,
                    owasp: errorFinding.owasp,
                    cvssScore: errorFinding.cvssScore,
                    cveIds: errorFinding.cveIds
                  });
                }
              }
              return targetPageResults;
            })
          )
        );

        return [...pageResultsNested.flat(), ...targetRbacFindings];
      })
    );

    const nestedResults = await Promise.all(targetPromises);
    nestedResults.forEach(list => allResults.push(...list));

    const rbacMatrix = allRbacMatrices.length === 1
      ? allRbacMatrices[0]
      : allRbacMatrices.length > 1
        ? {
            summary: allRbacMatrices.reduce(
              (acc, m) => {
                acc.totalEvaluated += m.summary?.totalEvaluated || 0;
                acc.enforcedCount += m.summary?.enforcedCount || 0;
                acc.unauthenticatedBflaCount += m.summary?.unauthenticatedBflaCount || 0;
                acc.lowPrivilegeBflaCount += m.summary?.lowPrivilegeBflaCount || 0;
                acc.skippedCount += m.summary?.skippedCount || 0;
                if (m.summary?.status === 'VULNERABLE') acc.status = 'VULNERABLE';
                return acc;
              },
              {
                totalEvaluated: 0,
                enforcedCount: 0,
                unauthenticatedBflaCount: 0,
                lowPrivilegeBflaCount: 0,
                skippedCount: 0,
                status: 'SAFE'
              }
            ),
            menuMatrix: allDiscoveredMenus,
            formMatrix: allDiscoveredForms,
            findings: allRbacMatrices.flatMap(m => m.findings || [])
          }
        : null;

    // 5. Finalizing results and calculating risk
    job.phase = 'finalizing';
    job.progress = 96;
    broadcastJobEvent(job, {
      type: 'finalizing',
      message: 'Calculating security grade and compiling executive summary...'
    });

    const risk = calculateRisk(allResults);
    const groupedResults = groupFindings(allResults);
    const apiCommunication = mergeApiCommunication(stacks, allResults);
    const runtimeSca = mergeRuntimeSca(stacks, allResults);
    for (const s of stacks) {
      if (s && typeof s === 'object') {
        const targetFindings = allResults.filter(r => r && r.target && s.target && r.target.startsWith(s.target));
        const mergedTargetApi = mergeApiCommunication([s], targetFindings);
        if (mergedTargetApi) {
          s.apiCommunication = mergedTargetApi;
        }
        const mergedTargetSca = mergeRuntimeSca([s], targetFindings);
        if (mergedTargetSca) {
          s.runtimeSca = mergedTargetSca;
        }
      }
    }

    let cveCoverage = null;
    try {
      const detectedTagSet = new Set();
      for (const s of stacks) {
        if (Array.isArray(s?.detectedTags)) {
          for (const t of s.detectedTags) {
            if (typeof t === 'string' && t.trim()) detectedTagSet.add(t.trim().toLowerCase());
          }
        }
      }
      if (Array.isArray(job.techOverride)) {
        for (const t of job.techOverride) {
          if (typeof t === 'string' && t.trim()) detectedTagSet.add(t.trim().toLowerCase());
        }
      }
      const cveAudit = await auditCveCoverage({ scanners, techTags: Array.from(detectedTagSet) });
      cveCoverage = summarizeCveAudit(cveAudit);
    } catch {}

    let historyFile = null;
    let htmlReportFile = null;
    let jsonReportFile = null;
    if (!job.noHistory && !ctx.inMemory) {
      historyFile = saveHistory(job.targets, allResults, risk, stacks, {
        tenantId: jobTenantId,
        ...(ctx.historyDir ? { historyDir: ctx.historyDir } : {})
      });
      if (historyFile) {
        try {
          const histRaw = JSON.parse(fs.readFileSync(historyFile, 'utf8'));
          histRaw.tenantId = jobTenantId;
          if (apiCommunication) histRaw.apiCommunication = apiCommunication;
          if (runtimeSca) histRaw.runtimeSca = runtimeSca;
          if (cveCoverage) histRaw.cveCoverage = cveCoverage;
          if (allDiscoveredMenus.length || allDiscoveredForms.length || allDiscoveredPages.length) {
            histRaw.discoveredMenus = allDiscoveredMenus;
            histRaw.discoveredForms = allDiscoveredForms;
            histRaw.discoveredPages = allDiscoveredPages;
            histRaw.pagesCount = totalPagesFound;
          }
          if (rbacMatrix) histRaw.rbacMatrix = rbacMatrix;
          fs.writeFileSync(historyFile, JSON.stringify(histRaw, null, 2));
        } catch {}
      }
      try {
        const autoReports = saveAutoReports(job.targets, allResults, risk, stacks, {
          cveCoverage,
          ...(apiCommunication ? { apiCommunication } : {}),
          ...(runtimeSca ? { runtimeSca } : {})
        });
        htmlReportFile = autoReports.htmlPath;
        jsonReportFile = autoReports.jsonPath;
      } catch {}
    }

    let ingestedTask = null;
    if (ctx.graphStore && typeof ctx.graphStore.ingestStaticScanResult === 'function') {
      try {
        if (typeof ctx.setTaskTenant === 'function') {
          ctx.setTaskTenant(scanTaskId, jobTenantId);
        }
        ingestedTask = ctx.graphStore.ingestStaticScanResult({
          taskId: scanTaskId,
          title: `Scan: ${job.targets.join(', ')}`,
          targets: job.targets,
          results: allResults,
          risk,
          stacks,
          allow_private: allowPrivate,
          allowPrivate
        });
        for (const fNode of ingestedTask?.findings || []) {
          if (fNode?.id) {
            registerFindingTenant(fNode.id);
          }
        }
      } catch {}
    }

    let agentSummary = null;
    if (job.agent && ctx.graphStore && ctx.agentEngine) {
      try {
        job.phase = 'agent';
        broadcastJobEvent(job, {
          type: 'agent',
          message: `Running Agentic Verification loop for ${job.targets[0]}...`
        });
        const primaryTarget = job.targets[0];
        const agentTask = ctx.graphStore.createTask({
          title: `Agentic Verification: ${primaryTarget}`,
          target: primaryTarget,
          goal: job.goal || `Discover and verify security findings on ${primaryTarget}`,
          mode: 'auto',
          noise_profile: activeGovernor ? activeGovernor.profile : (job.noiseProfile || 'balanced'),
          scope: Array.isArray(activeScopeRules) ? activeScopeRules : undefined,
          allow_private: allowPrivate,
          allowPrivate,
        });
        if (typeof ctx.setTaskTenant === 'function') {
          ctx.setTaskTenant(agentTask.id, jobTenantId);
        }
        if (typeof ctx.setTaskAllowPrivate === 'function') {
          ctx.setTaskAllowPrivate(agentTask.id, allowPrivate);
        }
        try {
          agentSummary = await ctx.agentEngine.runTaskLoop(agentTask.id, {
            maxRounds: Number(job.maxAgentRounds || 5),
            debounceMs: 0,
            allowPrivate,
            ...(deploymentGuardCheck ? { deploymentGuardCheck } : {}),
            ...(typeof ctx.getScopeRules === 'function'
              ? { getScopeRules: ctx.getScopeRules }
              : Array.isArray(activeScopeRules)
                ? { scopeRules: [...activeScopeRules] }
                : {}),
          });
        } finally {
          const agentFindings = typeof ctx.graphStore.listNodes === 'function'
            ? ctx.graphStore.listNodes(agentTask.id, { node_type: 'finding' })
            : [];
          for (const af of agentFindings) {
            if (af?.id) {
              registerFindingTenant(af.id);
              const snapIds = Array.isArray(af.data?.snapshotIds) ? af.data.snapshotIds : [];
              for (const sid of snapIds) {
                registerSnapshotTenant(sid);
              }
              if (ctx.evidenceStore && typeof ctx.evidenceStore.getFindingEvidence === 'function') {
                try {
                  const ev = ctx.evidenceStore.getFindingEvidence(af.id);
                  for (const b of ev?.bindings || []) {
                    if (b?.snapshotId) registerSnapshotTenant(b.snapshotId);
                  }
                } catch {}
              }
            }
          }
          if (ctx.evidenceStore?.db) {
            try {
              const snapRows = ctx.evidenceStore.db
                .prepare('SELECT id FROM evidence_snapshots WHERE task_id = ?')
                .all(agentTask.id);
              for (const row of snapRows) {
                if (row?.id) registerSnapshotTenant(row.id);
              }
            } catch {}
          }
        }
      } catch {}
    }

    const completedAtIso = new Date().toISOString();
    let targetSystemSummary = null;
    if (job.targetSystemId && ctx.targetSystems?.has(job.targetSystemId)) {
      const sys = ctx.targetSystems.get(job.targetSystemId);
      if (!ctx.authEnabled || normalizeTenantId(sys?.tenantId) === jobTenantId) {
        sys.lastScanSummary = mergeDeltaScanSummary(
          sys.lastScanSummary,
          {
            scanId: job.id,
            results: allResults,
            risk,
            historyFile,
            completedAt: completedAtIso
          },
          job.scanMode || 'full_profile',
          job.checks || []
        );
        sys.updatedAt = completedAtIso;
        targetSystemSummary = sys.lastScanSummary;
        if (!ctx.inMemory && ctx.historyDir) {
          savePersistedTargetSystems(ctx.historyDir, ctx.targetSystems);
        }
        if (ctx.dbRepos?.targetSystems?.upsertTargetSystem) {
          await ctx.ensureDbTenant?.(ctx.dbRepos, jobTenantId);
          await ctx.dbRepos.targetSystems.upsertTargetSystem({
            tenantId: jobTenantId,
            systemId: sys.id,
            name: sys.name,
            environment: sys.environment || 'production',
            targetUrl: sys.targetUrl,
            config: exportTargetSystem(sys, { includeSecrets: true })
          }).catch(() => {});
        }
      }
    }

    const oastSummary = buildScanOastSummary(job, activeOastServer);
    job.oastSummary = oastSummary;

    job.status = 'completed';
    job.progress = 100;
    job.phase = 'completed';
    job.result = {
      scanId: job.id,
      targetSystemId: job.targetSystemId || null,
      scanMode: job.scanMode || 'full_profile',
      spa: Boolean(job.spa),
      oastMode: job.oastMode || 'auto',
      oastResolvedMode: job.oastResolvedMode || (job.oastMode === 'off' ? 'off' : job.oastMode || 'off'),
      ...(job.oastResolutionReason ? { oastResolutionReason: job.oastResolutionReason } : {}),
      ...(job.oastRelay ? { oastRelay: redactEndpointQuery(job.oastRelay) } : {}),
      oastSummary,
      ...(allSpaDiscoveries.length > 0 ? { spaDiscoveries: allSpaDiscoveries } : {}),
      ...(targetSystemSummary ? { targetSystemSummary } : {}),
      results: allResults,
      groupedResults,
      risk,
      historyFile,
      htmlReportFile,
      jsonReportFile,
      stacks,
      apiCommunication: apiCommunication || null,
      runtimeSca: runtimeSca || null,
      ...(cveCoverage ? { cveCoverage } : {}),
      ...(job.authSession ? { authSession: job.authSession } : {}),
      taskId: ingestedTask?.taskId || null,
      ...(agentSummary ? { agentSummary } : {}),
      pagesCount: totalPagesFound,
      discoveredMenus: allDiscoveredMenus,
      discoveredForms: allDiscoveredForms,
      discoveredPages: allDiscoveredPages,
      ...(rbacMatrix ? { rbacMatrix } : {}),
      completedAt: completedAtIso
    };

    if (ctx.dbRepos?.scans?.saveScan) {
      await ctx.ensureDbTenant?.(ctx.dbRepos, jobTenantId);
      await ctx.dbRepos.scans.saveScan({
        scanId: job.id,
        tenantId: jobTenantId,
        createdBy: job.createdBy || null,
        status: 'completed',
        targets: job.targets,
        risk,
        stacks,
        results: allResults,
        createdAt: job.createdAt,
        completedAt: completedAtIso
      }).catch(() => {});
    }

    broadcastJobEvent(job, {
      type: 'complete',
      status: 'completed',
      result: job.result,
      runtimeSca: runtimeSca || null,
      message: `Scan complete! Grade: ${risk.grade} (${risk.level} Risk, Score ${risk.score})`
    });

    for (const client of job.clients) {
      try {
        client.end();
      } catch {}
    }
    job.clients.clear();
  } catch (err) {
    const safeErrMessage = redactErrMessageForUi(err?.message);
    job.status = 'failed';
    job.phase = 'failed';
    job.error = safeErrMessage;

    if (ctx.dbRepos?.scans?.updateScanStatus) {
      await ctx.dbRepos.scans.updateScanStatus(jobTenantId, job.id, {
        status: 'failed',
        completedAt: new Date().toISOString()
      }).catch(() => {});
    }

    broadcastJobEvent(job, {
      type: 'error',
      status: 'failed',
      error: safeErrMessage,
      message: `Scan failed: ${safeErrMessage}`
    });

    for (const client of job.clients) {
      try {
        client.end();
      } catch {}
    }
    job.clients.clear();
  } finally {
    if (!job.oastSummary) {
      try {
        job.oastSummary = buildScanOastSummary(job, activeOastServer);
      } catch {}
    }
    job._activeOastServer = null;
    if (ownedOastProvider) {
      try {
        await ownedOastProvider.stop();
      } catch {}
    }
    try {
      activeGovernedFetch?.destroyAgents?.();
    } catch {}
  }
}

/**
 * Serves static files strictly confined within the `ui/` folder.
 */
function serveStaticFile(req, res, pathname) {
  const method = req.method ? req.method.toUpperCase() : 'GET';
  const headOnly = method === 'HEAD';

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    sendJson(res, 400, { error: 'Malformed URL path' }, {}, { headOnly });
    return;
  }

  if (decodedPath.includes('..') || decodedPath.includes('\0')) {
    sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
    return;
  }

  let filePath;
  if (decodedPath.startsWith('/components/')) {
    const compName = decodedPath.slice('/components/'.length);
    if (!/^[a-z0-9-]+\.js$/.test(compName)) {
      sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
      return;
    }
    filePath = path.resolve(UI_COMPONENTS_DIR, compName);
    if (!filePath.startsWith(UI_COMPONENTS_DIR + path.sep)) {
      sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
      return;
    }
  } else {
    let cleanPath = decodedPath;
    if (cleanPath === '/' || cleanPath === '') {
      cleanPath = '/index.html';
    } else if (cleanPath === '/docs' || cleanPath === '/docs/') {
      cleanPath = '/docs.html';
    }

    // Sanitize path and prevent directory traversal
    const normalized = path.normalize(cleanPath).replace(/^(\.\.[/\\])+/, '');
    filePath = path.resolve(UI_DIR, '.' + normalized);

    if (!filePath.startsWith(UI_DIR + path.sep) && filePath !== path.join(UI_DIR, 'index.html')) {
      sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
      return;
    }
  }

  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    sendJson(res, 404, { error: 'File not found' }, {}, { headOnly });
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const fileContent = fs.readFileSync(filePath);

  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': fileContent.length,
    'Cache-Control': 'no-cache'
  });
  res.end(headOnly ? undefined : fileContent);
}

/**
 * Parses an RFC 9110 single byte-range header against `totalSize`.
 */
function parseSingleByteRange(rawRangeHeader, totalSize) {
  const rangeHeader = rawRangeHeader.trim();
  if (rangeHeader.includes(',')) {
    return { kind: 'full' };
  }

  const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader);
  if (!match) {
    return { kind: 'invalid' };
  }

  const [, startStr, endStr] = match;
  if (startStr === '' && endStr === '') {
    return { kind: 'invalid' };
  }

  let start;
  let end;
  if (startStr === '') {
    const suffix = Number.parseInt(endStr, 10);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) {
      return { kind: 'invalid' };
    }
    start = Math.max(0, totalSize - suffix);
    end = totalSize - 1;
  } else {
    start = Number.parseInt(startStr, 10);
    end = endStr === '' ? totalSize - 1 : Math.min(totalSize - 1, Number.parseInt(endStr, 10));
  }

  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    start < 0 ||
    start >= totalSize ||
    end < start
  ) {
    return { kind: 'invalid' };
  }

  return { kind: 'partial', start, end };
}

/**
 * Streams a validated file or open file descriptor slice to the HTTP response
 * with listener detachment and stream cleanup guards.
 */
function pipeReadStreamToResponse(filePathOrNull, res, streamOptions = undefined) {
  const resolvedOptions =
    streamOptions && streamOptions.fd !== undefined && streamOptions.autoClose === undefined
      ? { ...streamOptions, autoClose: true }
      : streamOptions;
  const stream = fs.createReadStream(filePathOrNull, resolvedOptions);

  const detachListeners = () => {
    if (typeof res.off === 'function') {
      res.off('close', cleanup);
      res.off('error', cleanup);
    } else if (typeof res.removeListener === 'function') {
      res.removeListener('close', cleanup);
      res.removeListener('error', cleanup);
    }
  };

  const cleanup = () => {
    detachListeners();
    if (!stream.destroyed) {
      stream.destroy();
    }
  };

  stream.on('error', () => {
    cleanup();
    if (!res.headersSent && !res.writableEnded && !res.destroyed) {
      sendJson(res, 500, { error: 'Failed to stream media file' });
      return;
    }
    if (!res.writableEnded && !res.destroyed) {
      if (typeof res.destroy === 'function') {
        res.destroy();
      } else if (typeof res.end === 'function') {
        res.end();
      }
    }
  });

  stream.once('close', detachListeners);

  if (typeof res.on === 'function') {
    res.on('close', cleanup);
    res.on('error', cleanup);
  }

  if (typeof res.on === 'function' && typeof res.once === 'function' && typeof res.emit === 'function') {
    stream.pipe(res);
  } else {
    stream.on('data', chunk => {
      if (!res.destroyed && !res.writableEnded) {
        res.write(chunk);
      } else {
        cleanup();
      }
    });
    stream.on('close', () => {
      detachListeners();
      if (!res.destroyed && !res.writableEnded) {
        res.end();
      }
    });
  }
}

/**
 * Serves `.gif` and `.mp4` assets strictly confined to `docs/media/` with symlink
 * rejection, canonical realpath validation, FD-pinned O_NOFOLLOW open, and RFC 9110 byte-range streaming.
 */
function serveDocsMedia(req, res, pathname) {
  const method = req.method ? req.method.toUpperCase() : 'GET';
  const headOnly = method === 'HEAD';

  if (typeof pathname !== 'string' || !pathname.startsWith('/docs/media/')) {
    sendJson(res, 404, { error: 'Media file not found' }, {}, { headOnly });
    return;
  }

  const rawSlice = pathname.slice('/docs/media/'.length);
  if (!rawSlice || /(?:%2f|%5c|\/|\\|\0)/i.test(rawSlice)) {
    sendJson(res, 400, { error: 'Invalid media filename' }, {}, { headOnly });
    return;
  }

  let filename;
  try {
    filename = decodeURIComponent(rawSlice);
  } catch {
    sendJson(res, 400, { error: 'Malformed URL encoding' }, {}, { headOnly });
    return;
  }

  if (!SAFE_DOCS_MEDIA_FILENAME_RE.test(filename) || filename.includes('..')) {
    sendJson(res, 400, { error: 'Invalid or unsupported media filename' }, {}, { headOnly });
    return;
  }

  let rootStat;
  try {
    rootStat = fs.lstatSync(DOCS_MEDIA_DIR);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      sendJson(res, 404, { error: 'Media directory not found' }, {}, { headOnly });
      return;
    }
    sendJson(res, 500, { error: 'Failed to inspect media directory' }, {}, { headOnly });
    return;
  }

  if (rootStat.isSymbolicLink()) {
    sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
    return;
  }
  if (!rootStat.isDirectory()) {
    sendJson(res, 404, { error: 'Media directory not found' }, {}, { headOnly });
    return;
  }

  const candidatePath = path.resolve(DOCS_MEDIA_DIR, filename);
  if (!candidatePath.startsWith(DOCS_MEDIA_DIR + path.sep)) {
    sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
    return;
  }

  let lstat;
  try {
    lstat = fs.lstatSync(candidatePath);
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      sendJson(res, 404, { error: 'Media file not found' }, {}, { headOnly });
      return;
    }
    sendJson(res, 500, { error: 'Failed to inspect media file' }, {}, { headOnly });
    return;
  }

  if (lstat.isSymbolicLink()) {
    sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
    return;
  }
  if (!lstat.isFile()) {
    sendJson(res, 404, { error: 'Media file not found' }, {}, { headOnly });
    return;
  }

  let realRoot;
  let realFile;
  try {
    realRoot = fs.realpathSync(DOCS_MEDIA_DIR);
    realFile = fs.realpathSync(candidatePath);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      sendJson(res, 404, { error: 'Media file not found' }, {}, { headOnly });
      return;
    }
    sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
    return;
  }

  if (!realFile.startsWith(realRoot + path.sep)) {
    sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
    return;
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  let fdHandedOff = false;
  try {
    fd = fs.openSync(realFile, openFlags);
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile()) {
      sendJson(res, 404, { error: 'Media file not found' }, {}, { headOnly });
      return;
    }

    const totalSize = fdStat.size;
    const ext = path.extname(realFile).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';

    const rangeParsed = typeof req.headers?.range === 'string'
      ? parseSingleByteRange(req.headers.range, totalSize)
      : { kind: 'full' };

    if (rangeParsed.kind === 'invalid') {
      sendJson(
        res,
        416,
        { error: 'Range Not Satisfiable' },
        {
          'Content-Range': `bytes */${totalSize}`,
          'Accept-Ranges': 'bytes'
        },
        { headOnly }
      );
      return;
    }

    if (rangeParsed.kind === 'partial') {
      const { start, end } = rangeParsed;
      res.writeHead(206, {
        'Content-Type': mime,
        'Content-Length': end - start + 1,
        'Content-Range': `bytes ${start}-${end}/${totalSize}`,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'public, max-age=300'
      });
      if (headOnly) {
        res.end();
        return;
      }
      pipeReadStreamToResponse(null, res, { fd, start, end, autoClose: true });
      fdHandedOff = true;
      return;
    }

    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': totalSize,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'public, max-age=300'
    });
    if (headOnly || totalSize === 0) {
      res.end();
      return;
    }
    pipeReadStreamToResponse(null, res, { fd, autoClose: true });
    fdHandedOff = true;
  } catch (err) {
    if (!res.headersSent && !res.writableEnded && !res.destroyed) {
      const code = err?.code;
      if (code === 'ENOENT' || code === 'ENOTDIR') {
        sendJson(res, 404, { error: 'Media file not found' }, {}, { headOnly });
      } else if (code === 'ELOOP' || code === 'EACCES' || code === 'EPERM') {
        sendJson(res, 403, { error: 'Access denied' }, {}, { headOnly });
      } else {
        sendJson(res, 500, { error: 'Failed to open media file' }, {}, { headOnly });
      }
    } else if (!res.writableEnded && !res.destroyed) {
      if (typeof res.destroy === 'function') {
        res.destroy();
      } else if (typeof res.end === 'function') {
        res.end();
      }
    }
  } finally {
    if (fd !== null && !fdHandedOff) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

/**
 * Creates the HTTP Server with all security controls and API endpoints.
 */
export function createAppServer(options = {}) {
  const jobs = new Map();
  const MAX_JOBS = 100;
  const pendingTenantScans = new Map();
  let pendingTotalScans = 0;
  const recordedSessions = new Map();
  const savedSequences = new Map();
  const systemVariables = new Map();
  const targetSystems = new Map();
  const oastWorkbenches = new Map();
  let serverClosing = false;
  let oastWorkbenchLifecycleChain = Promise.resolve();
  let cveLabBenchmarkInFlight = false;
  let pcLocalAuditInFlight = false;
  let cveDbSyncInFlight = false;

  function runWorkbenchLifecycle(fn) {
    const next = oastWorkbenchLifecycleChain.then(fn, fn);
    oastWorkbenchLifecycleChain = next.catch(() => {});
    return next;
  }

  async function stopWorkbenchForTenant(tenantId) {
    const tid = normalizeTenantId(tenantId);
    const entry = oastWorkbenches.get(tid);
    if (!entry) return false;
    oastWorkbenches.delete(tid);
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    try {
      await entry.provider?.stop?.();
    } catch {}
    return true;
  }

  function touchWorkbenchActivity(entry) {
    if (!entry || serverClosing || oastWorkbenches.get(entry.tenantId) !== entry || !entry.provider?.running) {
      return;
    }
    entry.lastActivityAt = Date.now();
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
    }
    const timer = setTimeout(() => {
      if (oastWorkbenches.get(entry.tenantId) === entry) {
        stopWorkbenchForTenant(entry.tenantId).catch(() => {});
      }
    }, OAST_WORKBENCH_IDLE_MS);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    entry.idleTimer = timer;
  }

  function buildWorkbenchStatusSnapshot(entry = null) {
    if (!entry || !entry.provider) {
      return {
        running: false,
        mode: null,
        httpBaseUrl: null,
        httpPort: null,
        dnsPort: null,
        baseDomain: null,
        issuedTokensCount: 0,
        verifiedInteractionsCount: 0,
        startedAt: null,
        idleTimeoutMs: OAST_WORKBENCH_IDLE_MS,
        probes: [],
        interactions: []
      };
    }

    const rawInteractions = entry.provider.getInteractions();
    const status = entry.provider.getStatus();
    const httpBaseUrl = status?.httpBaseUrl || status?.baseUrl || null;

    const probes = [];
    if (entry.provider.probes instanceof Map) {
      const probeValues = Array.from(entry.provider.probes.values()).slice(-MAX_OAST_UI_INTERACTIONS);
      for (const p of probeValues) {
        const hmacPreview = maskOastHmacSig(p?.hmacSig);
        const cleanTokenId = String(p?.tokenId || '').replace(/[\x00-\x1F\x7F]+/g, '').trim();
        const callbackPathMasked = cleanTokenId ? `/oast/${cleanTokenId}/${hmacPreview || '***'}` : null;
        const dnsDomain = status?.baseDomain || entry.provider.dnsServer?.baseDomain || null;
        const dnsHostMasked = (entry.provider.dnsServer && cleanTokenId && dnsDomain)
          ? `${cleanTokenId}.${hmacPreview || '***'}.${dnsDomain}`
          : null;
        probes.push({
          tokenId: cleanTokenId || null,
          hmacPreview,
          callbackPathMasked,
          dnsHostMasked,
          checkId: sanitizeWorkbenchText(p?.checkId ?? '', 128) || 'unknown',
          target: sanitizeWorkbenchText(p?.target ?? '', 128),
          parameter: sanitizeWorkbenchText(p?.parameter ?? '', 128),
          createdAt: p?.createdAt ?? null,
          expiresAt: p?.expiresAt ?? null,
          interactionsCount: Array.isArray(p?.interactions) ? p.interactions.length : 0
        });
      }
    }

    const interactions = Array.isArray(rawInteractions)
      ? rawInteractions.slice(-MAX_OAST_UI_INTERACTIONS).map(serializeOastInteractionForUi)
      : [];

    return {
      running: Boolean(status?.running),
      mode: status?.mode || entry.mode || null,
      httpBaseUrl,
      httpPort: status?.httpPort ?? null,
      dnsPort: status?.dnsPort ?? null,
      baseDomain: status?.baseDomain || null,
      issuedTokensCount: Number(status?.issuedTokensCount ?? probes.length),
      verifiedInteractionsCount: Number(status?.verifiedInteractionsCount ?? 0),
      startedAt: entry.startedAt,
      idleTimeoutMs: OAST_WORKBENCH_IDLE_MS,
      probes,
      interactions
    };
  }

  const historyDir = options.historyDir || path.join(process.cwd(), '.secscan-history');
  const useInMemory = Boolean(options.inMemory);

  const authEnabled = Boolean(
    options.authEnabled ||
    process.env.SECSCAN_AUTH_ENABLED === '1' ||
    (options.authEnabled !== false && options.authStore)
  );

  const effectiveBindHost = String(options.host ?? process.env.HOST ?? '127.0.0.1').trim();
  if (options.enforceProductionGuard === true) {
    validateProductionStartup({
      host: effectiveBindHost,
      nodeEnv: options.nodeEnv ?? process.env.NODE_ENV,
      authEnabled,
      authStore: options.authStore,
      tokenSecret: options.tokenSecret ?? process.env.SECSCAN_TOKEN_SECRET,
      vaultKey: options.vaultKey ?? process.env.SECSCAN_VAULT_KEY,
      databaseUrl: options.databaseUrl ?? process.env.DATABASE_URL,
      pgHost: process.env.PGHOST,
      pgDatabase: process.env.PGDATABASE,
      allowLocalStorageInProd: options.allowLocalStorageInProd ?? process.env.SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD,
      allowUnsafeLocalNoAuth: options.allowUnsafeLocalNoAuth ?? process.env.SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH,
      db: options.db,
      dbRepos: options.dbRepos
    });
  }

  const hostOriginConfig = {
    allowedHosts: parseAllowedHosts(options.allowedHosts ?? process.env.SECSCAN_ALLOWED_HOSTS),
    allowedOrigins: parseAllowedOrigins(options.allowedOrigins ?? process.env.SECSCAN_ALLOWED_ORIGINS)
  };
  const { deployedMode } = isDeployedMode({
    host: effectiveBindHost,
    nodeEnv: options.nodeEnv ?? process.env.NODE_ENV,
    deployedMode: options.deployedMode
  });
  const requireDomainVerification =
    options.requireDomainVerification !== undefined
      ? Boolean(options.requireDomainVerification)
      : (process.env.SECSCAN_REQUIRE_DOMAIN_VERIFICATION === '1'
          ? true
          : (process.env.SECSCAN_REQUIRE_DOMAIN_VERIFICATION === '0'
              ? false
              : Boolean(deployedMode && authEnabled)));

  let dbLayer = options.db || null;
  let dbRepos = options.dbRepos || dbLayer?.repos || null;
  let ownsDbLayer = Boolean(options.ownsDb);
  let dbInitPromise = null;

  const cache = options.cache || createCacheLayer({
    dbRepos,
    ...(options.redisUrl !== undefined ? { redisUrl: options.redisUrl } : {}),
    ...(options.redisClient !== undefined ? { redisClient: options.redisClient } : {})
  });
  const ownsCache = !options.cache || Boolean(options.ownsCache);

  const domainVerificationService = options.domainVerificationService || new DomainVerificationService({
    dbRepos,
    cache,
    dnsResolver: options.dnsResolver ?? null,
    fetcher: options.fetcher ?? null
  });

  let authStore = options.authStore || null;
  if (authEnabled && !authStore) {
    const tokenSecret = options.tokenSecret || process.env.SECSCAN_TOKEN_SECRET || undefined;
    authStore = new AuthRbacStore({ tokenSecret, cache, dbRepos });
    const defaultTenant = String(process.env.SECSCAN_DEFAULT_TENANT || 'default').trim() || 'default';
    try {
      authStore.createOrg({ tenantId: defaultTenant, name: defaultTenant });
    } catch {}
    const adminEmail = String(process.env.SECSCAN_ADMIN_EMAIL || '').trim();
    const adminPassword = String(process.env.SECSCAN_ADMIN_PASSWORD || '');
    if (adminEmail && adminPassword) {
      try {
        authStore.createUser({
          tenantId: defaultTenant,
          email: adminEmail,
          password: adminPassword,
          role: 'admin'
        });
      } catch {}
    }
  } else if (authStore && typeof authStore.attachPersistence === 'function') {
    authStore.attachPersistence({
      cache,
      ...(dbRepos ? { dbRepos } : {})
    });
  }

  const shouldLazyInitDb =
    !dbLayer &&
    !dbRepos &&
    !useInMemory &&
    (Boolean(options.databaseUrl) ||
      Boolean(process.env.DATABASE_URL && process.env.DATABASE_URL.trim()) ||
      String(options.storageBackend ?? process.env.STORAGE_BACKEND ?? '').trim().toLowerCase() === 'postgres');

  if (shouldLazyInitDb) {
    ownsDbLayer = true;
    dbInitPromise = createDatabaseLayer({
      ...(options.databaseUrl !== undefined ? { databaseUrl: options.databaseUrl } : {}),
      ...(options.storageBackend !== undefined ? { storageBackend: options.storageBackend } : {})
    })
      .then(async (layer) => {
        dbLayer = layer;
        dbRepos = layer?.repos || null;
        if (dbRepos) {
          domainVerificationService.attachPersistence({ cache, dbRepos });
          if (authStore && typeof authStore.attachPersistence === 'function') {
            authStore.attachPersistence({ cache, dbRepos });
            await authStore.hydrateFromDb(dbRepos).catch(() => {});
          }
        }
        return layer;
      })
      .catch(() => null);
  }

  async function ensureDbReady() {
    if (dbInitPromise) {
      await dbInitPromise;
    }
    return dbRepos;
  }

  const ensuredDbTenants = new Set();
  async function ensureDbTenant(repos, tenantId) {
    if (!repos?.tenants?.upsertTenant) return;
    const cleanTenant = normalizeTenantId(tenantId);
    if (ensuredDbTenants.has(cleanTenant)) return;
    try {
      const existing = repos.tenants.getTenant ? await repos.tenants.getTenant(cleanTenant) : null;
      if (!existing) {
        const org = authStore?.listOrgs?.().find(o => o.tenantId === cleanTenant);
        await repos.tenants.upsertTenant({
          tenantId: cleanTenant,
          name: org?.name || cleanTenant,
          metadata: org?.metadata || {}
        });
      }
      ensuredDbTenants.add(cleanTenant);
    } catch {
      // Best-effort tenant upsert for FK integrity
    }
  }

  async function syncVaultFromDb(repos, tenantId) {
    if (!secretVault || !repos?.vault?.listSecrets) return;
    try {
      const rows = await repos.vault.listSecrets(normalizeTenantId(tenantId), { includeEnvelope: true, limit: 500 });
      for (const row of rows) {
        if (!row?.name || !row?.envelope) continue;
        if (!secretVault.getEncryptedRecord(row.tenantId, row.name)) {
          try {
            secretVault.importEncryptedRecord({
              tenantId: row.tenantId,
              name: row.name,
              envelope: row.envelope,
              updatedAt: row.updatedAt,
              maskedPreview: row.maskedPreview
            });
          } catch {}
        }
      }
    } catch {}
  }

  async function syncTargetSystemsFromDb(repos, tenantId) {
    if (!repos?.targetSystems?.listTargetSystems) return;
    const cleanTenant = normalizeTenantId(tenantId);
    try {
      const rows = await repos.targetSystems.listTargetSystems(cleanTenant, { limit: 500 });
      for (const row of rows) {
        if (!row?.systemId || !row?.config || typeof row.config !== 'object') continue;
        if (!targetSystems.has(row.systemId)) {
          try {
            const hydrated = normalizeTargetSystem({
              ...row.config,
              id: row.systemId,
              name: row.name || row.config.name,
              environment: row.environment || row.config.environment,
              targetUrl: row.targetUrl || row.config.targetUrl
            });
            hydrated.tenantId = cleanTenant;
            storeTargetSystem(targetSystems, hydrated);
          } catch {}
        }
      }
    } catch {}
  }

  async function persistTargetSystemToDb(repos, tenantId, sys) {
    if (!repos?.targetSystems?.upsertTargetSystem || !sys) return;
    const cleanTenant = normalizeTenantId(tenantId);
    await ensureDbTenant(repos, cleanTenant);
    await repos.targetSystems.upsertTargetSystem({
      tenantId: cleanTenant,
      systemId: sys.id,
      name: sys.name,
      environment: sys.environment || 'production',
      targetUrl: sys.targetUrl,
      config: exportTargetSystem(sys, { includeSecrets: true })
    }).catch(() => {});
  }

  function getClientIp(req) {
    const raw = req?.socket?.remoteAddress || '127.0.0.1';
    return canonicalizeIpAddress(raw) || String(raw);
  }

  const trustProxy = Boolean(options.trustProxy ?? process.env.SECSCAN_TRUST_PROXY === '1');
  function isHttpsRequest(req) {
    if (req?.socket?.encrypted) return true;
    if (deployedMode || trustProxy) {
      const xfProto = String(req?.headers?.['x-forwarded-proto'] || '')
        .split(',')[0]
        .trim()
        .toLowerCase();
      if (xfProto === 'https') return true;
    }
    return false;
  }

  function buildAuthCookies({ accessToken, refreshToken, csrfToken, isHttps }) {
    const sec = isHttps ? '; Secure' : '';
    return [
      `secscan_session=${accessToken}; HttpOnly; SameSite=Strict; Path=/${sec}`,
      `secscan_refresh=${refreshToken}; HttpOnly; SameSite=Strict; Path=/api/auth${sec}`,
      `secscan_csrf=${csrfToken}; SameSite=Strict; Path=/${sec}`
    ];
  }

  function buildClearAuthCookies(isHttps) {
    const sec = isHttps ? '; Secure' : '';
    return [
      `secscan_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${sec}`,
      `secscan_refresh=; HttpOnly; SameSite=Strict; Path=/api/auth; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${sec}`,
      `secscan_csrf=; SameSite=Strict; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${sec}`
    ];
  }

  async function checkEndpointRateLimit(req, res, presetName, scopeKey = null, tenantId = null, pathname = '') {
    if (options.disableRateLimit === true || !cache?.rateLimiter) {
      return true;
    }
    const clientIp = getClientIp(req);
    const bucketKey = scopeKey || `${presetName}:${tenantId || 'anon'}:${clientIp}`;
    const rl = await cache.rateLimiter.consume(bucketKey, presetName);
    const rlHeaders = buildRateLimitHeaders(rl);
    if (typeof res?.setHeader === 'function' && !res.headersSent) {
      for (const [hk, hv] of Object.entries(rlHeaders)) {
        res.setHeader(hk, hv);
      }
    }
    if (!rl.allowed) {
      if (dbRepos?.rateLimitEvents?.recordEvent) {
        dbRepos.rateLimitEvents.recordEvent({
          tenantId: tenantId || null,
          actorKey: bucketKey,
          endpoint: pathname || presetName,
          statusCode: 429,
          reason: `rate_limit_${presetName}`
        }).catch(() => {});
      }
      sendJson(
        res,
        429,
        { error: 'Rate limit exceeded. Please retry later.', retryAfterSec: rl.retryAfterSec },
        rlHeaders
      );
      return false;
    }
    return true;
  }

  function getPendingTenantScans(tenantId) {
    return pendingTenantScans.get(normalizeTenantId(tenantId)) || 0;
  }

  function reserveTenantScanSlot(tenantId) {
    const tid = normalizeTenantId(tenantId);
    pendingTenantScans.set(tid, (pendingTenantScans.get(tid) || 0) + 1);
    pendingTotalScans += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const cur = pendingTenantScans.get(tid) || 0;
      if (cur <= 1) {
        pendingTenantScans.delete(tid);
      } else {
        pendingTenantScans.set(tid, cur - 1);
      }
      pendingTotalScans = Math.max(0, pendingTotalScans - 1);
    };
  }

  function countTenantScanStats(tenantId) {
    const tid = normalizeTenantId(tenantId);
    const now = new Date();
    const dayStartMs = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 0, 0, 0, 0);
    const pendingForTenant = getPendingTenantScans(tid);
    let activeScansCount = pendingForTenant;
    let dailyScansCount = pendingForTenant;
    for (const j of jobs.values()) {
      if (normalizeTenantId(j?.tenantId) !== tid) continue;
      if (j.status === 'running') activeScansCount += 1;
      const createdMs = Date.parse(j.createdAt || '');
      if (Number.isFinite(createdMs) && createdMs >= dayStartMs) {
        dailyScansCount += 1;
      }
    }
    return { activeScansCount, dailyScansCount };
  }

  function resolvePolicyQuotaInt(candidate, fallback, min = 0) {
    if (candidate === undefined || candidate === null || candidate === '') {
      return fallback;
    }
    const num = Number(candidate);
    if (!Number.isFinite(num) || num < min) {
      return fallback;
    }
    return Math.floor(num);
  }

  function getMaxGlobalConcurrentScans() {
    const configuredPerTenant = resolvePolicyQuotaInt(
      options.maxConcurrentScans ?? options.maxConcurrentScansPerTenant ?? resolveEnvMaxConcurrentScans(process.env),
      DEFAULT_MAX_CONCURRENT_SCANS,
      1
    );
    return resolvePolicyQuotaInt(
      options.maxGlobalConcurrentScans ?? process.env.SECSCAN_MAX_GLOBAL_CONCURRENT_SCANS,
      Math.max(DEFAULT_MAX_CONCURRENT_SCANS, configuredPerTenant),
      1
    );
  }

  function evaluateScanBlackoutPolicy({ principal = null, overrideBlackout = false } = {}) {
    const rawSpec = options.blackoutUtc !== undefined
      ? options.blackoutUtc
      : (process.env.SECSCAN_SCAN_BLACKOUT_UTC ?? '');
    const windows = parseBlackoutWindows(rawSpec);
    if (windows.length === 0) {
      return {
        configured: false,
        rawSpec: null,
        windows: [],
        blocked: false,
        overridden: false,
        activeWindow: null,
        nextAllowedAt: null
      };
    }
    const nowDate = typeof options.now === 'function' ? new Date(options.now()) : new Date();
    const status = isInsideBlackoutWindow(windows, nowDate);
    const isAdmin = hasEffectivePermission(principal, 'admin:manage');
    const canOverride = Boolean(overrideBlackout === true && isAdmin);
    return {
      configured: true,
      rawSpec: Array.isArray(rawSpec) ? rawSpec.join(', ') : String(rawSpec).trim(),
      windows,
      blocked: Boolean(status.blocked && !canOverride),
      overridden: Boolean(status.blocked && canOverride),
      activeWindow: status.activeWindow,
      nextAllowedAt: status.nextAllowedAt
    };
  }

  function enforceScanBlackoutPolicy({
    principal = null,
    overrideBlackout = false,
    tenantId = 'default',
    resource = 'scan'
  } = {}) {
    let blackoutCheck;
    try {
      blackoutCheck = evaluateScanBlackoutPolicy({ principal, overrideBlackout });
    } catch (err) {
      return {
        ok: false,
        status: err instanceof ScanPolicyError ? 423 : 500,
        payload: {
          error: `Invalid blackout policy configuration: ${err.message}`,
          code: err?.code || 'SCAN_BLACKOUT_CONFIG_ERROR'
        }
      };
    }
    if (blackoutCheck.blocked) {
      if (authStore) {
        authStore.recordAudit({
          tenantId,
          actorId: principal?.userId || principal?.keyId || null,
          actorRole: principal?.role || null,
          action: 'scan.blackout_blocked',
          resource,
          outcome: 'denied',
          statusCode: 423,
          details: {
            activeWindow: blackoutCheck.activeWindow,
            nextAllowedAt: blackoutCheck.nextAllowedAt
          }
        });
      }
      return {
        ok: false,
        status: 423,
        payload: {
          error: 'Scan blocked during configured UTC blackout window',
          code: 'SCAN_BLACKOUT_WINDOW',
          activeWindow: blackoutCheck.activeWindow,
          nextAllowedAt: blackoutCheck.nextAllowedAt
        }
      };
    }
    if (blackoutCheck.overridden && authStore) {
      authStore.recordAudit({
        tenantId,
        actorId: principal?.userId || principal?.keyId || null,
        actorRole: principal?.role || null,
        action: 'scan.blackout_overridden',
        resource,
        outcome: 'allowed',
        statusCode: 202,
        details: {
          activeWindow: blackoutCheck.activeWindow,
          nextAllowedAt: blackoutCheck.nextAllowedAt
        }
      });
    }
    return { ok: true, blackout: blackoutCheck };
  }

  function buildScanGuardContext({
    tenantId,
    principal = null,
    targets = [],
    resolvedIpsByTarget = null,
    allowPrivate = false,
    skipQuota = false
  } = {}) {
    const tid = normalizeTenantId(tenantId);
    const { activeScansCount, dailyScansCount } = countTenantScanStats(tid);
    const explicitMaxConcurrent = options.maxConcurrentScans ?? options.maxConcurrentScansPerTenant;
    return {
      tenantId: tid,
      principal,
      targets,
      resolvedIpsByTarget,
      allowPrivate,
      deployedMode,
      authEnabled,
      requireDomainVerification,
      domainVerificationService,
      dbRepos,
      env: process.env,
      activeScansCount,
      dailyScansCount,
      skipQuota,
      ...(explicitMaxConcurrent !== undefined ? { maxConcurrentScans: explicitMaxConcurrent } : {}),
      ...(options.dailyScanQuota !== undefined ? { dailyScanQuota: options.dailyScanQuota } : {})
    };
  }

  async function enforceOutboundRouteGuardrails(
    _req,
    res,
    {
      authz = null,
      targets = [],
      resolvedIpsByTarget = {},
      allowPrivate = false,
      overrideBlackout = false,
      action = 'outbound.probe',
      checkBlackout = true
    } = {}
  ) {
    const callerTenantId = authEnabled ? normalizeTenantId(authz?.tenantId) : 'default';
    if (checkBlackout) {
      const blackoutGate = enforceScanBlackoutPolicy({
        principal: authz?.principal || null,
        overrideBlackout: overrideBlackout === true,
        tenantId: callerTenantId,
        resource: action
      });
      if (!blackoutGate.ok) {
        sendJson(res, blackoutGate.status, blackoutGate.payload);
        return false;
      }
    }

    const targetList = Array.isArray(targets)
      ? targets.filter(t => typeof t === 'string' && t.trim())
      : (typeof targets === 'string' && targets.trim() ? [targets.trim()] : []);
    const guardTargets = (authEnabled || deployedMode || requireDomainVerification)
      ? targetList
      : [];

    if (guardTargets.length > 0 || (allowPrivate && deployedMode)) {
      try {
        await enforceScanDeploymentGuardrails(
          buildScanGuardContext({
            tenantId: callerTenantId,
            principal: authz?.principal || null,
            targets: guardTargets,
            resolvedIpsByTarget,
            allowPrivate: Boolean(allowPrivate),
            skipQuota: true
          })
        );
      } catch (guardErr) {
        const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
        if (authStore) {
          authStore.recordAudit({
            tenantId: callerTenantId,
            actorId: authz?.principal?.userId || authz?.principal?.keyId || null,
            actorRole: authz?.principal?.role || null,
            action: `${action}.guardrail_blocked`,
            resource: action,
            outcome: 'denied',
            statusCode: status,
            details: { code: guardErr?.code || 'DEPLOYMENT_GUARD_ERROR' }
          });
        }
        sendJson(res, status, {
          error: guardErr.message,
          ...(guardErr?.code ? { code: guardErr.code } : {})
        });
        return false;
      }
    }

    return true;
  }

  function createDeploymentHopGuard({
    authz = null,
    tenantId = null,
    principal = null,
    allowPrivate = false,
    action = 'outbound.hop'
  } = {}) {
    if (!authEnabled && !deployedMode && !requireDomainVerification) {
      return null;
    }
    const tid = authEnabled ? normalizeTenantId(tenantId ?? authz?.tenantId) : 'default';
    const activePrincipal = principal ?? authz?.principal ?? null;
    return async ({ url, resolvedIps, isRedirect } = {}) => {
      try {
        await enforceScanDeploymentGuardrails(
          buildScanGuardContext({
            tenantId: tid,
            principal: activePrincipal,
            targets: url ? [url] : [],
            resolvedIpsByTarget:
              url && Array.isArray(resolvedIps) && resolvedIps.length > 0
                ? { [url]: resolvedIps }
                : {},
            allowPrivate: Boolean(allowPrivate),
            skipQuota: true
          })
        );
      } catch (guardErr) {
        if (authStore && isRedirect) {
          authStore.recordAudit({
            tenantId: tid,
            actorId: activePrincipal?.userId || activePrincipal?.keyId || null,
            actorRole: activePrincipal?.role || null,
            action: `${action}.redirect_guardrail_blocked`,
            resource: action,
            outcome: 'denied',
            statusCode: guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403,
            details: { code: guardErr?.code || 'DEPLOYMENT_GUARD_ERROR' }
          });
        }
        throw guardErr;
      }
    };
  }

  async function validateCallerCveFeedUrl(
    req,
    res,
    {
      rawUrl = '',
      provider = '',
      overrideBlackout = false,
      checkBlackout = true,
      action = 'cves:feed'
    } = {}
  ) {
    const cleanUrl = typeof rawUrl === 'string' ? rawUrl.trim() : '';
    const cleanProv = typeof provider === 'string' ? provider.trim() : '';
    const callerFeedUrl = cleanUrl || (/^https?:\/\//i.test(cleanProv) ? cleanProv : '');
    if (!callerFeedUrl) {
      return { ok: true, hasCustomUrl: false, feedUrl: null, authz: null, deploymentGuardCheck: null };
    }

    const requiredPerm = (authEnabled || deployedMode) ? 'cves:sync' : 'scans:write';
    const authz = requirePrincipalAuthz(req, res, requiredPerm);
    if (!authz) {
      return { ok: false, handled: true };
    }

    if (!(await enforceOutboundRouteGuardrails(req, res, {
      authz,
      targets: [callerFeedUrl],
      allowPrivate: defaultAllowPrivate,
      overrideBlackout: overrideBlackout === true,
      checkBlackout,
      action
    }))) {
      return { ok: false, handled: true };
    }

    const gated = validateAndGateUrl(callerFeedUrl, {
      allowPrivate: defaultAllowPrivate,
      scopeRules,
      normalizeBare: true
    });
    if (!gated.ok) {
      sendJson(res, gated.status, gated.payload);
      return { ok: false, handled: true };
    }

    const dnsCheck = await prevalidateResolvedTarget(gated.url, {
      allowPrivate: defaultAllowPrivate,
      scopeRules,
      dnsResolver: agentDnsResolver
    });
    if (!dnsCheck.ok) {
      sendJson(res, dnsCheck.status, dnsCheck.payload);
      return { ok: false, handled: true };
    }

    const resolvedIpsByTarget = new Map();
    if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
      resolvedIpsByTarget.set(gated.url, dnsCheck.preDns.resolvedIps);
    }

    if (!(await enforceOutboundRouteGuardrails(req, res, {
      authz,
      targets: [gated.url],
      resolvedIpsByTarget,
      allowPrivate: defaultAllowPrivate,
      checkBlackout: false,
      action
    }))) {
      return { ok: false, handled: true };
    }

    return {
      ok: true,
      hasCustomUrl: true,
      feedUrl: gated.url,
      authz,
      deploymentGuardCheck: createDeploymentHopGuard({
        authz,
        allowPrivate: defaultAllowPrivate,
        action
      })
    };
  }

  async function guardCveFeedExecution(
    req,
    res,
    {
      requiresCveSync = false,
      willFetchExternalFeed = false,
      rawUrl = '',
      provider = '',
      overrideBlackout = false,
      action = 'cves:coverage'
    } = {}
  ) {
    let authz = null;
    if (requiresCveSync && (authEnabled || deployedMode)) {
      authz = requirePrincipalAuthz(req, res, 'cves:sync');
      if (!authz) {
        return { ok: false, handled: true };
      }
    }

    const feedGuard = await validateCallerCveFeedUrl(req, res, {
      rawUrl,
      provider,
      overrideBlackout: overrideBlackout === true,
      checkBlackout: true,
      action
    });
    if (!feedGuard.ok) {
      return feedGuard;
    }

    if (willFetchExternalFeed && (authEnabled || deployedMode) && !feedGuard.hasCustomUrl) {
      const callerTenantId = authEnabled ? normalizeTenantId(authz?.tenantId) : 'default';
      const blackoutGate = enforceScanBlackoutPolicy({
        principal: authz?.principal || null,
        overrideBlackout: overrideBlackout === true,
        tenantId: callerTenantId,
        resource: action
      });
      if (!blackoutGate.ok) {
        sendJson(res, blackoutGate.status, blackoutGate.payload);
        return { ok: false, handled: true };
      }
    }

    return feedGuard;
  }

  function createDeploymentValidateUrlWrapper({
    callerTenantId,
    principal = null,
    allowPrivate = false,
    dnsResolver = null,
    targetPinStore = null
  }) {
    const baseValidateUrl =
      options.retestOptions?.validateUrl ||
      ((u, vOpts = {}) =>
        resolveAndValidateTarget(u, {
          resolver: vOpts.resolver ?? dnsResolver,
          targetPinStore: vOpts.targetPinStore ?? targetPinStore,
          allowPrivate: vOpts.allowPrivate ?? allowPrivate
        }));
    return async (u, vOpts = {}) => {
      const effectiveHopAllowPrivate = vOpts.allowPrivate ?? allowPrivate;
      const validation = await baseValidateUrl(u, vOpts);
      if (!validation || validation.valid === false) {
        return validation;
      }
      const hopResolvedMap = new Map();
      if (Array.isArray(validation.resolvedIps) && validation.resolvedIps.length > 0) {
        hopResolvedMap.set(u, validation.resolvedIps);
      }
      try {
        await enforceScanDeploymentGuardrails(
          buildScanGuardContext({
            tenantId: callerTenantId,
            principal,
            targets: [u],
            resolvedIpsByTarget: hopResolvedMap,
            allowPrivate: effectiveHopAllowPrivate,
            skipQuota: true
          })
        );
      } catch (guardErr) {
        return {
          valid: false,
          error: guardErr.message,
          reason: guardErr.message,
          code: guardErr?.code || 'DEPLOYMENT_GUARD_ERROR'
        };
      }
      return validation;
    };
  }

  async function reserveDbScanSlot({
    scanId,
    tenantId,
    principal = null,
    targets = [],
    resource = 'scan'
  }) {
    if (typeof dbRepos?.scans?.reserveTenantScanSlot !== 'function') {
      return { ok: true, reserved: false };
    }
    const tid = normalizeTenantId(tenantId);
    await ensureDbTenant(dbRepos, tid);
    let tenantRecord = null;
    if (dbRepos?.tenants?.getTenant) {
      try {
        tenantRecord = await dbRepos.tenants.getTenant(tid);
      } catch {
        if (authStore) {
          authStore.recordAudit({
            tenantId: tid,
            actorId: principal?.userId || principal?.keyId || null,
            actorRole: principal?.role || null,
            action: 'scan.quota_store_unavailable',
            resource,
            outcome: 'error',
            statusCode: 503
          });
        }
        return {
          ok: false,
          reserved: false,
          status: 503,
          payload: {
            error: 'Scan quota store unavailable',
            code: 'QUOTA_STORE_UNAVAILABLE'
          }
        };
      }
    }

    const effectiveMaxConcurrent = resolvePolicyQuotaInt(
      options.maxConcurrentScans ??
        options.maxConcurrentScansPerTenant ??
        tenantRecord?.maxConcurrentScans ??
        resolveEnvMaxConcurrentScans(process.env),
      DEFAULT_MAX_CONCURRENT_SCANS,
      1
    );
    const effectiveDailyQuota = resolvePolicyQuotaInt(
      options.dailyScanQuota ??
        tenantRecord?.dailyScanQuota ??
        process.env.SECSCAN_DAILY_SCAN_QUOTA,
      DEFAULT_DAILY_SCAN_QUOTA,
      0
    );
    const nowMs = typeof options.now === 'function' ? options.now() : Date.now();
    const d = new Date(nowMs);
    const sinceIso = new Date(
      Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 0, 0, 0, 0)
    ).toISOString();

    let dbReservation;
    try {
      dbReservation = await dbRepos.scans.reserveTenantScanSlot({
        scanId,
        tenantId: tid,
        createdBy: principal?.userId || principal?.keyId || null,
        targets: Array.isArray(targets) ? targets : [],
        maxConcurrentScans: effectiveMaxConcurrent,
        dailyScanQuota: effectiveDailyQuota,
        sinceIso
      });
    } catch {
      if (authStore) {
        authStore.recordAudit({
          tenantId: tid,
          actorId: principal?.userId || principal?.keyId || null,
          actorRole: principal?.role || null,
          action: 'scan.quota_store_unavailable',
          resource,
          outcome: 'error',
          statusCode: 503
        });
      }
      return {
        ok: false,
        reserved: false,
        status: 503,
        payload: {
          error: 'Scan quota store unavailable',
          code: 'QUOTA_STORE_UNAVAILABLE'
        }
      };
    }

    if (!dbReservation || dbReservation.allowed === false) {
      const code = dbReservation?.code || 'CONCURRENT_SCAN_LIMIT';
      const error = code === 'DAILY_SCAN_QUOTA_EXCEEDED'
        ? `Daily scan quota reached (${effectiveDailyQuota} scans/day for tenant "${tid}").`
        : `Maximum concurrent scans reached (${effectiveMaxConcurrent}). Please wait for an existing scan to finish.`;
      if (authStore) {
        authStore.recordAudit({
          tenantId: tid,
          actorId: principal?.userId || principal?.keyId || null,
          actorRole: principal?.role || null,
          action: code === 'DAILY_SCAN_QUOTA_EXCEEDED'
            ? 'scan.daily_quota_exceeded'
            : 'scan.concurrent_limit_exceeded',
          resource,
          outcome: 'denied',
          statusCode: 429,
          details: {
            code,
            activeCount: dbReservation?.activeCount,
            dailyCount: dbReservation?.dailyCount
          }
        });
      }
      return {
        ok: false,
        reserved: false,
        status: 429,
        payload: { error, code }
      };
    }

    return { ok: true, reserved: true, reservation: dbReservation };
  }

  const vaultStoragePath = useInMemory ? null : path.join(historyDir, 'vault.enc.json');
  const previousVaultKeys = parseVaultPreviousKeys(
    options.previousVaultKeys ?? process.env.SECSCAN_VAULT_PREVIOUS_KEYS
  );
  const secretVault = options.secretVault ||
    (process.env.SECSCAN_VAULT_KEY
      ? new SecretVault({
          masterKey: process.env.SECSCAN_VAULT_KEY,
          previousKeys: previousVaultKeys,
          storagePath: vaultStoragePath
        })
      : null);
  const triageStore = options.triageStore || new FindingsTriageStore({
    storagePath: useInMemory ? null : path.join(historyDir, 'findings-triage.json')
  });
  const runnerBroker = options.runnerBroker || new RunnerJobBroker();
  const easmHistoryDir = options.easmHistoryDir || path.join(historyDir, 'easm');

  const authMiddleware = authEnabled
    ? createAuthMiddleware(authStore, {
        enabled: true,
        publicPaths: [
          '/healthz',
          '/api/health',
          '/api/auth/status',
          '/api/auth/login',
          '/api/auth/refresh',
          '/api/runners/poll',
          '/api/runners/heartbeat',
          '/api/runners/complete'
        ],
        resolvePolicy: resolveApiRbacPolicy
      })
    : null;

  function resolveCallerPermissionsList(principal) {
    if (!principal || typeof principal !== 'object') return [];
    if (Array.isArray(principal.permissions)) {
      return principal.permissions;
    }
    return authStore ? authStore.getPrincipalEffectivePermissions(principal) : [];
  }

  function isFullAdminKeyManager(principal) {
    return hasEffectivePermission(principal, 'admin:manage') && hasEffectivePermission(principal, 'users:manage');
  }

  function requirePrincipalAuthz(req, res, permission, targetTenantId = undefined) {
    if (!authEnabled) {
      return {
        principal: null,
        tenantId: targetTenantId || 'default'
      };
    }
    const principal = req.auth?.principal;
    try {
      const result = authStore.authorize(principal, permission, {
        ...(targetTenantId !== undefined ? { targetTenantId } : {})
      });
      return { principal, tenantId: result.tenantId };
    } catch (err) {
      const status = err instanceof AuthRbacError ? err.statusCode : 403;
      if (err instanceof AuthRbacError && err.code === 'PERMISSION_DENIED') {
        const reqPerm = err.requiredPermission ?? permission;
        sendJson(res, status, {
          error: err.message,
          code: 'PERMISSION_DENIED',
          requiredPermission: reqPerm,
          role: err.role ?? principal?.role ?? null,
          hint: `Ask a tenant administrator to grant '${reqPerm}' to your role or user account.`
        });
        return null;
      }
      sendJson(res, status, { error: err.message });
      return null;
    }
  }

  async function handleSignedRunnerRequest(req, res, maxBytes, handler) {
    const rawBodyStr = await readRawBodyWithLimit(req, res, { maxBytes });
    if (rawBodyStr === null) return;

    const runnerId = req.headers['x-secscan-runner-id'];
    const timestamp = req.headers['x-secscan-timestamp'];
    const signature = req.headers['x-secscan-signature'];
    const nonce = req.headers['x-secscan-nonce'];

    let verified;
    try {
      verified = runnerBroker.verifyRunnerSignature(runnerId, timestamp, rawBodyStr, signature, { nonce });
    } catch (err) {
      const status = err instanceof RunnerAgentError ? err.statusCode : 401;
      sendJson(res, status, { error: err.message });
      return;
    }

    let parsedBody;
    try {
      parsedBody = rawBodyStr.trim() ? JSON.parse(rawBodyStr) : {};
    } catch (err) {
      sendJson(res, 400, { error: `Invalid JSON body: ${err.message}` });
      return;
    }
    if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
      sendJson(res, 400, { error: 'Request body must be a JSON object' });
      return;
    }
    if (parsedBody.runnerId !== undefined && String(parsedBody.runnerId).trim() !== verified.runnerId) {
      sendJson(res, 403, { error: 'Runner ID mismatch' });
      return;
    }

    try {
      const result = await handler(verified, parsedBody);
      sendJson(res, 200, result);
    } catch (err) {
      const status = err instanceof RunnerAgentError ? err.statusCode : 400;
      sendJson(res, status, { error: err.message });
    }
  }

  let cveDbSyncState = normalizeCveDbSyncState(
    options.cveDbSyncState || (!useInMemory ? loadPersistedCveDbSyncState(historyDir) : {})
  );

  const persistedOwnership = !useInMemory
    ? loadPersistedTenantOwnership(historyDir)
    : { tasks: {}, exchanges: {}, rewriteRules: {}, assets: {}, findings: {}, snapshots: {} };
  const taskTenants = new Map(Object.entries(persistedOwnership.tasks));
  const exchangeTenants = new Map(Object.entries(persistedOwnership.exchanges));
  const rewriteRuleTenants = new Map(Object.entries(persistedOwnership.rewriteRules));
  const assetTenants = new Map(
    Object.entries(persistedOwnership.assets).map(([assetId, list]) => [
      assetId,
      new Set(Array.isArray(list) ? list.map(t => normalizeTenantId(t)) : [])
    ])
  );
  const findingTenants = new Map(Object.entries(persistedOwnership.findings));
  const snapshotTenants = new Map(Object.entries(persistedOwnership.snapshots));

  function persistTenantOwnership() {
    if (useInMemory) return;
    savePersistedTenantOwnership(historyDir, {
      taskTenants,
      exchangeTenants,
      rewriteRuleTenants,
      assetTenants,
      findingTenants,
      snapshotTenants
    });
  }

  function setTaskTenant(taskId, tenantId) {
    if (!taskId) return;
    taskTenants.set(String(taskId), normalizeTenantId(tenantId));
    persistTenantOwnership();
  }

  function resolveTaskTenant(taskId) {
    if (!taskId) return 'default';
    const cleanId = String(taskId);
    if (taskTenants.has(cleanId)) {
      return normalizeTenantId(taskTenants.get(cleanId));
    }
    if (cleanId.startsWith('scan_')) {
      const job = jobs.get(cleanId.slice(5));
      if (job) return normalizeTenantId(job.tenantId);
    }
    return 'default';
  }

  function isTaskOwnedByTenant(taskId, tenantId) {
    return resolveTaskTenant(taskId) === normalizeTenantId(tenantId);
  }

  function setExchangeTenant(exchangeId, tenantId) {
    if (!exchangeId) return;
    exchangeTenants.set(String(exchangeId), normalizeTenantId(tenantId));
    persistTenantOwnership();
  }

  function resolveExchangeTenant(exchange) {
    if (!exchange) return 'default';
    if (exchange.id && exchangeTenants.has(exchange.id)) {
      return normalizeTenantId(exchangeTenants.get(exchange.id));
    }
    if (exchange.taskId) {
      return resolveTaskTenant(exchange.taskId);
    }
    if (exchange.task_id) {
      return resolveTaskTenant(exchange.task_id);
    }
    return 'default';
  }

  function isExchangeOwnedByTenant(exchange, tenantId) {
    return resolveExchangeTenant(exchange) === normalizeTenantId(tenantId);
  }

  function setRewriteRuleTenant(ruleId, tenantId) {
    if (!ruleId) return;
    rewriteRuleTenants.set(String(ruleId), normalizeTenantId(tenantId));
    persistTenantOwnership();
  }

  function isRewriteRuleOwnedByTenant(ruleId, tenantId) {
    const owner = rewriteRuleTenants.has(String(ruleId))
      ? normalizeTenantId(rewriteRuleTenants.get(String(ruleId)))
      : 'default';
    return owner === normalizeTenantId(tenantId);
  }

  function recordAssetTenant(assetId, tenantId) {
    if (!assetId) return;
    const tid = normalizeTenantId(tenantId);
    let set = assetTenants.get(assetId);
    if (!set) {
      set = new Set();
      assetTenants.set(assetId, set);
    }
    if (!set.has(tid)) {
      set.add(tid);
      persistTenantOwnership();
    }
  }

  function setFindingTenant(findingId, tenantId) {
    if (!findingId) return;
    findingTenants.set(String(findingId), normalizeTenantId(tenantId));
    persistTenantOwnership();
  }

  function setSnapshotTenant(snapshotId, tenantId) {
    if (!snapshotId) return;
    snapshotTenants.set(String(snapshotId), normalizeTenantId(tenantId));
    persistTenantOwnership();
  }

  function isSnapshotOwnedByTenant(snapshot, tenantId) {
    if (!snapshot) return false;
    const tid = normalizeTenantId(tenantId);
    if (snapshot.id && snapshotTenants.has(snapshot.id)) {
      return normalizeTenantId(snapshotTenants.get(snapshot.id)) === tid;
    }
    if (snapshot.taskId || snapshot.task_id) {
      return isTaskOwnedByTenant(snapshot.taskId || snapshot.task_id, tid);
    }
    return tid === 'default';
  }

  function resolveFindingTenant(findingId) {
    const cleanId = String(findingId || '');
    if (!cleanId) return null;
    if (findingTenants.has(cleanId)) {
      return normalizeTenantId(findingTenants.get(cleanId));
    }
    try {
      const ev = evidenceStore.getFindingEvidence(cleanId);
      if (ev && Array.isArray(ev.bindings) && ev.bindings.length > 0) {
        for (const b of ev.bindings) {
          if (b.snapshotId && snapshotTenants.has(b.snapshotId)) {
            return normalizeTenantId(snapshotTenants.get(b.snapshotId));
          }
          const snap = b.snapshotId ? evidenceStore.getSnapshot(b.snapshotId) : null;
          if (snap && (snap.taskId || snap.task_id)) {
            return resolveTaskTenant(snap.taskId || snap.task_id);
          }
        }
        return 'default';
      }
    } catch {}
    try {
      if (graphStore?.db) {
        const nodeRow = graphStore.db
          .prepare('SELECT task_id FROM exploration_nodes WHERE id = ? LIMIT 1')
          .get(cleanId);
        if (nodeRow?.task_id) {
          return resolveTaskTenant(nodeRow.task_id);
        }
      }
    } catch {}
    return null;
  }

  function makeTenantScopedFindingId(tenantId, findingId) {
    return `tenant:${normalizeTenantId(tenantId)}:${String(findingId || '')}`;
  }

  function resolveFindingAccessForTenant(findingId, tenantId) {
    const cleanId = String(findingId || '');
    if (!cleanId) {
      return { allowed: false, storageFindingId: null };
    }
    if (!authEnabled) {
      return { allowed: true, storageFindingId: cleanId };
    }
    const tid = normalizeTenantId(tenantId);
    const prefixedMatch = cleanId.match(/^tenant:([^:]+):/);
    if (prefixedMatch && normalizeTenantId(prefixedMatch[1]) !== tid) {
      return { allowed: false, storageFindingId: null };
    }
    const owner = resolveFindingTenant(cleanId);
    if (owner !== null) {
      return owner === tid
        ? { allowed: true, storageFindingId: cleanId }
        : { allowed: false, storageFindingId: null };
    }
    const scopedId = makeTenantScopedFindingId(tid, cleanId);
    const scopedOwner = resolveFindingTenant(scopedId);
    if (scopedOwner === tid) {
      return { allowed: true, storageFindingId: scopedId };
    }
    return { allowed: false, storageFindingId: null };
  }

  function isFindingOwnedByTenant(findingId, tenantId) {
    return resolveFindingAccessForTenant(findingId, tenantId).allowed;
  }

  function buildRetestFetchOptions({ allowPrivate, dnsResolver, targetPinStore, timeout, deploymentGuardCheck = null } = {}) {
    const customFetcher = options.retestOptions?.fetcher ?? null;
    const customPinnedDialer = options.retestOptions?.pinnedDialer ?? dialPinnedSourceIpRequest;
    const customValidateUrl = options.retestOptions?.validateUrl ?? null;

    let governedFetch = null;
    let fetcher = customFetcher;
    if (!customFetcher && !customValidateUrl) {
      governedFetch = createGovernedFetch({
        ...(scopeRules.length ? { scopeRules } : {}),
        ...(dnsResolver ? { dnsResolver } : {}),
        ...(typeof deploymentGuardCheck === 'function' ? { deploymentGuardCheck } : {}),
        enforceDnsValidation: true,
        allowPrivate,
        targetPinStore,
        usePinnedDialer: true,
        retries: 0,
        timeout: timeout ?? 15000
      });
      fetcher = (targetUrl, init = {}) =>
        governedFetch(targetUrl, {
          ...init,
          followRedirects: false
        });
    }

    return {
      fetcher,
      pinnedDialer: customPinnedDialer,
      cleanup: () => {
        try {
          governedFetch?.destroyAgents?.();
        } catch {}
      }
    };
  }

  function getCallerOwnedAssetIds(callerTenantId) {
    const tid = normalizeTenantId(callerTenantId);
    const ownedIds = new Set();
    const callerTasks = graphStore.listTasks({ limit: 10000 }).filter(t => isTaskOwnedByTenant(t.id, tid));
    for (const t of callerTasks) {
      const res = graphStore.queryAssets({ taskId: t.id, limit: 10000 });
      for (const a of res.items || []) {
        if (a?.id) ownedIds.add(a.id);
      }
    }
    for (const [assetId, set] of assetTenants.entries()) {
      if (set.has(tid)) ownedIds.add(assetId);
    }
    return ownedIds;
  }

  function loadTenantScanOrHistoryRecord(id, callerTenantId) {
    const cleanId = String(id || '').trim();
    if (!cleanId) return { record: null, forbidden: false };
    const job = jobs.get(cleanId);
    if (job) {
      if (authEnabled && normalizeTenantId(job.tenantId) !== normalizeTenantId(callerTenantId)) {
        return { record: null, forbidden: true };
      }
      if (job.result) {
        return {
          forbidden: false,
          record: {
            tenantId: normalizeTenantId(job.tenantId),
            targets: job.targets,
            results: job.result.results || [],
            risk: job.result.risk,
            stacks: job.result.stacks || null,
            apiCommunication: job.result.apiCommunication || null,
            runtimeSca: job.result.runtimeSca || null,
            cveCoverage: job.result.cveCoverage || null,
            discoveredMenus: job.result.discoveredMenus || [],
            discoveredForms: job.result.discoveredForms || []
          }
        };
      }
      return { record: null, forbidden: false };
    }
    if (authEnabled && useInMemory) {
      return { record: null, forbidden: false };
    }
    const hist = loadHistoryById(cleanId, {
      tenantId: callerTenantId,
      authEnabled,
      ...(options.historyDir || authEnabled ? { historyDir } : {})
    });
    return { record: hist || null, forbidden: false };
  }

  function createTenantTrafficStore(tenantId) {
    if (!authEnabled) return trafficStore;
    const tid = normalizeTenantId(tenantId);
    const proxy = Object.create(trafficStore);
    proxy.recordExchange = function recordExchangeForTenant(...args) {
      const rec = trafficStore.recordExchange(...args);
      if (rec?.id) {
        setExchangeTenant(rec.id, tid);
      }
      return rec;
    };
    proxy.recordExternal = function recordExternalForTenant(...args) {
      const rec = trafficStore.recordExternal(...args);
      const list = Array.isArray(rec) ? rec : (rec ? [rec] : []);
      for (const ex of list) {
        if (ex?.id) setExchangeTenant(ex.id, tid);
      }
      return rec;
    };
    return proxy;
  }

  if (!useInMemory) {
    loadPersistedSequences(historyDir, savedSequences);
    loadPersistedSystemVariables(historyDir, systemVariables, { secretVault });
    loadPersistedTargetSystems(historyDir, targetSystems);
  }
  if (Array.isArray(options.savedSequences)) {
    for (const item of options.savedSequences) {
      if (item && typeof item === 'object') {
        const norm = normalizeLoginSequence(item);
        norm.tenantId = normalizeTenantId(item.tenantId);
        storeSavedSequence(savedSequences, norm);
      }
    }
  }
  if (options.systemVariables) {
    if (Array.isArray(options.systemVariables)) {
      for (const item of options.systemVariables) {
        if (item && typeof item === 'object' && !Array.isArray(item)) {
          storeTenantSystemVariables(systemVariables, normalizeTenantId(item.tenantId), [item]);
        }
      }
    } else {
      storeTenantSystemVariables(systemVariables, 'default', options.systemVariables);
    }
  }
  if (Array.isArray(options.targetSystems)) {
    for (const item of options.targetSystems) {
      if (item && typeof item === 'object') {
        try {
          const norm = normalizeTargetSystem(item);
          norm.tenantId = normalizeTenantId(item.tenantId);
          storeTargetSystem(targetSystems, norm);
        } catch {}
      }
    }
  }

  const ownsGraphStore = !options.graphStore;
  const graphStore = options.graphStore || new GraphStore({
    dbPath: options.graphDbPath || (useInMemory ? ':memory:' : path.join(historyDir, 'secscan-graph.sqlite'))
  });

  const ownsTrafficStore = !options.trafficStore;
  const trafficStore = options.trafficStore || new TrafficStore({
    dbPath: options.trafficDbPath || (useInMemory ? ':memory:' : path.join(historyDir, 'secscan-traffic.sqlite')),
    blobDir: options.trafficBlobDir !== undefined ? options.trafficBlobDir : (useInMemory ? null : path.join(historyDir, 'traffic-blobs'))
  });

  const ownsEvidenceStore = !options.evidenceStore;
  const evidenceStore = options.evidenceStore || new EvidenceStore({
    dbPath: options.evidenceDbPath || (useInMemory ? ':memory:' : path.join(historyDir, 'secscan-evidence.sqlite')),
    blobDir: options.evidenceBlobDir !== undefined ? options.evidenceBlobDir : (useInMemory ? null : path.join(historyDir, 'evidence-blobs')),
    trafficStore
  });

  const llmRecorder = options.llmRecorder || new LlmRecorder();
  const llmPool = options.llmPool || new LlmPool({ recorder: llmRecorder, autoDiscoverEnv: true, cache });
  if (!llmPool.cache) {
    llmPool.cache = cache;
  }
  const aiAdvisor = options.aiAdvisor || new AiAdvisorService({ llmPool, cache });
  if (!aiAdvisor.cache && typeof aiAdvisor.setCache === 'function') {
    aiAdvisor.setCache(cache);
  }
  const sideQuestionService = options.sideQuestionService || new SideQuestionService({ llmPool });
  let noiseGovernor = options.noiseGovernor || new NoiseGovernor({ profile: options.noiseProfile || 'balanced' });
  const skillRegistry = options.skillRegistry || new SkillRegistry();
  const defaultAllowPrivate = Boolean(options.allowPrivate);
  let scopeRules = Array.isArray(options.scopeRules) ? normalizeScopeRules(options.scopeRules) : [];
  let interceptRules = Array.isArray(options.interceptRules) ? [...options.interceptRules] : [];
  const agentDnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
  const agentEngine = options.agentEngine || new AgentEngine({
    graphStore,
    llmPool,
    trafficStore,
    evidenceStore,
    skillRegistry,
    getScopeRules: () => scopeRules,
    ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
    ...(options.agentOptions || {})
  });
  const enrichEngine = new EnrichEngine({ allowPrivate: defaultAllowPrivate });
  const taskAllowPrivateMap = new Map();
  const withTaskAllowPrivate = (task) => {
    if (!task) return task;
    const flag = Boolean(task.allowPrivate || task.allow_private || taskAllowPrivateMap.get(task.id));
    return {
      ...task,
      allowPrivate: flag,
      allow_private: flag
    };
  };

  function pruneJobs() {
    if (jobs.size <= MAX_JOBS) return;

    // Evict oldest completed or failed jobs first
    for (const [id, job] of jobs.entries()) {
      if (job.status === 'completed' || job.status === 'failed') {
        jobs.delete(id);
        if (jobs.size <= MAX_JOBS) return;
      }
    }

    // If still over cap, evict oldest jobs
    for (const [id] of jobs.entries()) {
      jobs.delete(id);
      if (jobs.size <= MAX_JOBS) return;
    }
  }

  function buildExecutionContext() {
    return {
      authEnabled,
      dbRepos,
      ensureDbTenant,
      graphStore,
      trafficStore,
      evidenceStore,
      agentEngine,
      recordedSessions,
      savedSequences,
      systemVariables,
      targetSystems,
      historyDir,
      inMemory: useInMemory,
      setTaskTenant,
      setFindingTenant,
      setSnapshotTenant,
      setExchangeTenant,
      recordAssetTenant,
      createTenantTrafficStore,
      setTaskAllowPrivate: (taskId, flag) => taskAllowPrivateMap.set(taskId, Boolean(flag)),
      dnsResolver: options.dnsResolver ?? null,
      fetcher: options.fetcher ?? null,
      ...(typeof options.tcpProbe === 'function' ? { tcpProbe: options.tcpProbe } : {}),
      ...(typeof options.portProbe === 'function' ? { portProbe: options.portProbe } : {}),
      ...(typeof options.rtspProbe === 'function' ? { rtspProbe: options.rtspProbe } : {}),
      ...(typeof options.udpProbe === 'function' ? { udpProbe: options.udpProbe } : {}),
      ...(typeof options.tlsProbe === 'function' ? { tlsProbe: options.tlsProbe } : {}),
      ...(typeof options.tlsConnect === 'function' ? { tlsConnect: options.tlsConnect } : {}),
      ...(options.multiPort !== undefined ? { multiPort: options.multiPort } : {}),
      createDeploymentHopGuard,
      getNoiseGovernor: () => noiseGovernor,
      getScopeRules: () => scopeRules
    };
  }

  async function validateTargetSystemUrls(sys, { checkDns = false } = {}) {
    const allowPrivate = Boolean(sys.allowPrivate);
    const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
    const rawTargets = Array.isArray(sys.targets) && sys.targets.length > 0 ? sys.targets : [sys.targetUrl];
    const validatedTargets = [];
    const allTargetUrls = [];
    const resolvedIpsByTarget = new Map();
    const recordValidatedUrl = (u, resolvedIps = null) => {
      if (u && !allTargetUrls.includes(u)) {
        allTargetUrls.push(u);
      }
      if (u && Array.isArray(resolvedIps) && resolvedIps.length > 0) {
        resolvedIpsByTarget.set(u, resolvedIps);
      }
    };
    for (const rawT of rawTargets) {
      const gated = validateAndGateUrl(rawT, {
        allowPrivate,
        scopeRules,
        normalizeBare: true
      });
      if (!gated.ok) return gated;
      let resolvedIps = null;
      if (checkDns) {
        const dnsCheck = await prevalidateResolvedTarget(gated.url, {
          allowPrivate,
          scopeRules,
          dnsResolver,
          sourceIp: sys.sourceIp || null
        });
        if (!dnsCheck.ok) return dnsCheck;
        resolvedIps = dnsCheck.preDns?.resolvedIps || null;
      }
      recordValidatedUrl(gated.url, resolvedIps);
      if (!validatedTargets.includes(gated.url)) {
        validatedTargets.push(gated.url);
      }
    }
    sys.targets = validatedTargets;
    sys.targetUrl = validatedTargets[0];

    if (sys.loginUrl) {
      const loginGated = validateAndGateUrl(sys.loginUrl, {
        allowPrivate,
        scopeRules,
        normalizeBare: false
      });
      if (!loginGated.ok) return loginGated;
      sys.loginUrl = loginGated.url;
      let loginIps = null;
      if (checkDns) {
        const loginDns = await prevalidateResolvedTarget(loginGated.url, {
          allowPrivate,
          scopeRules,
          dnsResolver,
          sourceIp: sys.sourceIp || null
        });
        if (!loginDns.ok) return loginDns;
        loginIps = loginDns.preDns?.resolvedIps || null;
      }
      recordValidatedUrl(loginGated.url, loginIps);
    }

    const hdrValidation = validateCustomHeadersResult(sys.customHeaders);
    if (!hdrValidation.valid) {
      return {
        ok: false,
        status: 400,
        payload: { error: hdrValidation.error }
      };
    }
    sys.customHeaders = hdrValidation.headers;

    const sysTenantId = normalizeTenantId(sys.tenantId);
    if (sys.sequenceId && savedSequences.has(sys.sequenceId)) {
      const seqObj = savedSequences.get(sys.sequenceId);
      if (authEnabled && normalizeTenantId(seqObj?.tenantId) !== sysTenantId) {
        return {
          ok: false,
          status: 403,
          payload: { error: 'Cross-tenant access denied' }
        };
      }
      if (!sys.sequenceName) {
        sys.sequenceName = seqObj?.name || sys.sequenceId;
      }
      const normSeq = normalizeLoginSequence(seqObj, sys.targetUrl);
      const effectiveSysVars = Array.from(getTenantSystemVariablesMap(systemVariables, sysTenantId).values());
      let resolvedSeqBaseUrl = null;
      if (normSeq.targetUrl) {
        const resolvedSeqTarget = resolveUrlPlaceholders(normSeq.targetUrl, {
          systemVariables: effectiveSysVars,
          secrets: normSeq.secrets
        });
        if (resolvedSeqTarget.resolvedUrl && (!resolvedSeqTarget.hadPlaceholder || /^https?:\/\//i.test(resolvedSeqTarget.resolvedUrl))) {
          const seqTargetCheck = validateAndGateUrl(resolvedSeqTarget.resolvedUrl, {
            allowPrivate,
            scopeRules,
            normalizeBare: true
          });
          if (!seqTargetCheck.ok) return seqTargetCheck;
          let seqTargetIps = null;
          if (checkDns) {
            const seqTargetDns = await prevalidateResolvedTarget(seqTargetCheck.url, {
              allowPrivate,
              scopeRules,
              dnsResolver,
              sourceIp: sys.sourceIp || null
            });
            if (!seqTargetDns.ok) return seqTargetDns;
            seqTargetIps = seqTargetDns.preDns?.resolvedIps || null;
          }
          resolvedSeqBaseUrl = seqTargetCheck.url;
          recordValidatedUrl(seqTargetCheck.url, seqTargetIps);
        }
      }
      const seqActionsCheck = await validateSequenceActionUrls(normSeq, {
        allowPrivate,
        scopeRules,
        dnsResolver,
        baseUrl: resolvedSeqBaseUrl || sys.targetUrl || sys.loginUrl || null,
        sourceIp: sys.sourceIp || null,
        checkDns,
        systemVariables: effectiveSysVars,
        secrets: normSeq.secrets
      });
      if (!seqActionsCheck.ok) return seqActionsCheck;
      for (const actionUrl of seqActionsCheck.validatedUrls || []) {
        recordValidatedUrl(actionUrl, seqActionsCheck.resolvedIpsByTarget?.get(actionUrl) || null);
      }
    }
    if (sys.recordedSessionId && recordedSessions.has(sys.recordedSessionId)) {
      const recSess = recordedSessions.get(sys.recordedSessionId);
      if (authEnabled && normalizeTenantId(recSess?.tenantId) !== sysTenantId) {
        return {
          ok: false,
          status: 403,
          payload: { error: 'Cross-tenant access denied' }
        };
      }
    }

    return { ok: true, system: sys, targets: allTargetUrls, resolvedIpsByTarget };
  }

  async function launchTargetSystemScan(sys, { runMode = 'full_profile', checks = [], tenantId = null, principal = null, overrideBlackout = false } = {}) {
    const sysTenantId = normalizeTenantId(tenantId || sys.tenantId);
    const blackoutGate = enforceScanBlackoutPolicy({
      principal,
      overrideBlackout,
      tenantId: sysTenantId,
      resource: `target-system:${sys?.id || 'scan'}`
    });
    if (!blackoutGate.ok) {
      return blackoutGate;
    }

    const maxGlobalConcurrent = getMaxGlobalConcurrentScans();
    const activeRunningJobs = Array.from(jobs.values()).filter(j => j.status === 'running');
    if (activeRunningJobs.length + pendingTotalScans >= maxGlobalConcurrent) {
      return {
        ok: false,
        status: 429,
        payload: {
          error: `Maximum concurrent scans reached (${maxGlobalConcurrent}). Please wait for an existing scan to finish.`,
          code: 'CONCURRENT_SCAN_LIMIT'
        }
      };
    }

    const preGuardTargetsSet = new Set(Array.isArray(sys.targets) ? sys.targets : []);
    if (sys.loginUrl) preGuardTargetsSet.add(sys.loginUrl);
    if (sys.sequenceId && savedSequences.has(sys.sequenceId)) {
      const preSeq = savedSequences.get(sys.sequenceId);
      if (!authEnabled || normalizeTenantId(preSeq?.tenantId) === sysTenantId) {
        if (preSeq?.targetUrl) preGuardTargetsSet.add(preSeq.targetUrl);
        if (Array.isArray(preSeq?.actions)) {
          for (const act of preSeq.actions) {
            const u = act?.type === 'click_button' ? act.submitUrl : act?.url;
            if (typeof u === 'string' && /^https?:\/\//i.test(u.trim())) {
              preGuardTargetsSet.add(u.trim());
            }
          }
        }
      }
    }

    const preGuardCtx = buildScanGuardContext({
      tenantId: sysTenantId,
      principal,
      targets: (authEnabled || deployedMode || requireDomainVerification) ? Array.from(preGuardTargetsSet) : [],
      allowPrivate: Boolean(sys.allowPrivate),
      skipQuota: typeof dbRepos?.scans?.reserveTenantScanSlot === 'function'
    });
    const scanId = crypto.randomUUID();
    const releaseScanSlot = reserveTenantScanSlot(sysTenantId);
    let dbReservationActive = false;
    let scanCommitted = false;
    try {
      try {
        await enforceScanDeploymentGuardrails(preGuardCtx);
      } catch (guardErr) {
        const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
        return {
          ok: false,
          status,
          payload: {
            error: guardErr.message,
            ...(guardErr?.code ? { code: guardErr.code } : {})
          }
        };
      }

      const dbRes = await reserveDbScanSlot({
        scanId,
        tenantId: sysTenantId,
        principal,
        targets: Array.isArray(sys.targets) ? sys.targets : [],
        resource: `target-system:${sys?.id || 'scan'}`
      });
      if (!dbRes.ok) {
        return { ok: false, status: dbRes.status, payload: dbRes.payload };
      }
      dbReservationActive = dbRes.reserved;

      const urlValidation = await validateTargetSystemUrls(sys, { checkDns: true });
      if (!urlValidation.ok) return urlValidation;
      try {
        await enforceScanDeploymentGuardrails(
          buildScanGuardContext({
            tenantId: sysTenantId,
            principal,
            targets: urlValidation.targets || sys.targets,
            resolvedIpsByTarget: urlValidation.resolvedIpsByTarget,
            allowPrivate: Boolean(sys.allowPrivate),
            skipQuota: true
          })
        );
      } catch (guardErr) {
        const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
        return {
          ok: false,
          status,
          payload: {
            error: guardErr.message,
            ...(guardErr?.code ? { code: guardErr.code } : {})
          }
        };
      }
      let authSessionConfig = null;
      const savedSeqRaw = sys.sequenceId && savedSequences.has(sys.sequenceId)
        ? savedSequences.get(sys.sequenceId)
        : null;
      const savedSeq = savedSeqRaw && (!authEnabled || normalizeTenantId(savedSeqRaw.tenantId) === sysTenantId)
        ? normalizeLoginSequence(savedSeqRaw)
        : null;
      const hasAuthConfig = Boolean(
        sys.sequenceId ||
        savedSeq ||
        sys.recordedSessionId ||
        sys.loginUrl ||
        sys.username
      );
      if (hasAuthConfig) {
        const effectiveVars = Array.from(getTenantSystemVariablesMap(systemVariables, sysTenantId).values());
        authSessionConfig = {
          targetUrl: sys.targetUrl,
          ...(sys.recordedSessionId ? { recordedSessionId: sys.recordedSessionId } : {}),
          ...(sys.sequenceId ? { sequenceId: sys.sequenceId } : {}),
          ...(savedSeq ? { loginSequence: savedSeq } : {}),
          ...(sys.loginUrl ? { loginUrl: sys.loginUrl } : {}),
          ...(sys.username ? { username: sys.username } : {}),
          ...(effectiveVars.length > 0 ? { systemVariables: effectiveVars } : {})
        };
      }

      const effectiveProfile = typeof sys.profile === 'string' && sys.profile.trim() ? sys.profile.trim() : 'smart';
      const isDeviceProfile = effectiveProfile.toLowerCase() === 'device' || DEVICE_PROFILE_ALIASES.has(effectiveProfile.toLowerCase());
      const parsedCat = parseValidatedDeviceCategory(sys.deviceCategory || 'all');
      const effectiveDeviceCat = parsedCat.valid ? parsedCat.category : 'all';
      const effectiveDeviceMode = Boolean(sys.deviceMode) || isDeviceProfile || effectiveDeviceCat !== 'all';

      const job = {
        id: scanId,
        tenantId: tenantId || sys.tenantId || 'default',
        createdBy: principal?.userId || principal?.keyId || null,
        principal: principal
          ? {
              userId: principal.userId || null,
              keyId: principal.keyId || null,
              role: principal.role || null
            }
          : null,
        status: 'running',
        progress: 0,
        phase: 'initializing',
        targetSystemId: sys.id,
        scanMode: runMode === 'open_issues_only' ? 'open_issues_only' : 'full_profile',
        targets: [...sys.targets],
        profile: effectiveProfile,
        deviceMode: effectiveDeviceMode,
        deviceCategory: effectiveDeviceCat,
        spa: Boolean(sys.spa),
        oastMode: OAST_SCAN_MODES_SET.has(String(sys.oastMode || '').toLowerCase()) ? String(sys.oastMode).toLowerCase() : 'auto',
        oastRelay: null,
        forceAll: Boolean(sys.forceAll),
        allowPrivate: Boolean(sys.allowPrivate),
        noiseProfile: sys.noiseProfile && Object.hasOwn(NOISE_PROFILES, sys.noiseProfile) ? sys.noiseProfile : null,
        agent: Boolean(sys.agentMode),
        goal: sys.goal || null,
        maxDepth: Number.isFinite(Number(sys.maxDepth)) ? Math.max(0, Math.min(Math.floor(Number(sys.maxDepth)), 5)) : 3,
        concurrency: Math.max(1, Math.min(Number(sys.concurrency) || 5, 10)),
        timeout: Math.max(1000, Math.min(Number(sys.timeout) || 10000, 60000)),
        auth: sys.authHeader || null,
        headers: sys.customHeaders || {},
        techOverride: Array.isArray(sys.techOverride) ? [...sys.techOverride] : null,
        noHistory: false,
        sourceIp: sys.sourceIp || null,
        sourceIpMap: null,
        checks: Array.isArray(checks) && checks.length > 0 ? [...checks] : null,
        authSessionConfig,
        authSession: null,
        oastInteractions: [],
        oastInteractionsTruncated: false,
        oastSummary: null,
        createdAt: new Date().toISOString(),
        events: [],
        clients: new Set(),
        result: null,
        error: null
      };

      pruneJobs();
      jobs.set(scanId, job);
      if (dbRepos?.scans?.saveScan) {
        await ensureDbTenant(dbRepos, sysTenantId);
        try {
          await dbRepos.scans.saveScan({
            scanId: job.id,
            tenantId: sysTenantId,
            createdBy: job.createdBy,
            status: 'running',
            targets: job.targets,
            createdAt: job.createdAt
          });
        } catch {
          jobs.delete(scanId);
          if (deployedMode || dbReservationActive) {
            return {
              ok: false,
              status: 503,
              payload: {
                error: 'Scan quota store unavailable',
                code: 'QUOTA_STORE_UNAVAILABLE'
              }
            };
          }
        }
      }
      setTaskTenant(`scan_${scanId}`, sysTenantId);
      scanCommitted = true;
      releaseScanSlot();
      executeScanJob(job, buildExecutionContext());

      return { ok: true, job };
    } finally {
      if (dbReservationActive && !scanCommitted && typeof dbRepos?.scans?.releaseScanReservation === 'function') {
        await dbRepos.scans.releaseScanReservation(sysTenantId, scanId).catch(() => {});
      }
      releaseScanSlot();
    }
  }

  async function runDueScheduledTargetSystems() {
    const triggered = [];
    const nowMs = Date.now();
    for (const sys of targetSystems.values()) {
      if (!sys?.schedule?.enabled || !sys.schedule.nextRunAt) continue;
      const dueMs = Date.parse(sys.schedule.nextRunAt);
      if (Number.isNaN(dueMs) || dueMs > nowMs) continue;

      const activeRunningCount = Array.from(jobs.values()).filter(j => j.status === 'running').length;
      if (activeRunningCount >= 3) break;

      const nowDate = new Date();
      sys.schedule.lastTriggeredAt = nowDate.toISOString();
      sys.schedule.nextRunAt = computeNextScheduleRunAt(sys.schedule, nowDate);
      sys.updatedAt = nowDate.toISOString();
      if (!useInMemory) {
        savePersistedTargetSystems(historyDir, targetSystems);
      }
      if (dbRepos?.targetSystems?.upsertTargetSystem) {
        await persistTargetSystemToDb(dbRepos, sys.tenantId || 'default', sys);
      }

      const runMode = sys.schedule.mode === 'full_profile' ? 'full_profile' : 'open_issues_only';
      const { checks, fallbackToFullProfile } = resolveChecksForTargetSystemRun(sys, runMode);
      const launched = await launchTargetSystemScan(sys, {
        runMode,
        checks,
        tenantId: sys.tenantId || 'default'
      });
      if (launched.ok) {
        triggered.push({
          scanId: launched.job.id,
          targetSystemId: sys.id,
          targetSystemName: sys.name,
          mode: runMode,
          checks,
          fallbackToFullProfile
        });
      }
    }
    return triggered;
  }

  async function runDueCveDbSyncSchedule() {
    if (
      cveDbSyncInFlight ||
      !cveDbSyncState?.schedule?.enabled ||
      !cveDbSyncState.schedule.nextRunAt
    ) {
      return { triggered: false };
    }
    const dueMs = Date.parse(cveDbSyncState.schedule.nextRunAt);
    if (Number.isNaN(dueMs) || dueMs > Date.now()) {
      return { triggered: false };
    }

    cveDbSyncInFlight = true;
    try {
      const nowDate = new Date();
      cveDbSyncState.schedule.lastTriggeredAt = nowDate.toISOString();
      cveDbSyncState.schedule.nextRunAt = computeNextCveSyncRunAt(cveDbSyncState.schedule, nowDate);
      cveDbSyncState.updatedAt = nowDate.toISOString();
      if (!useInMemory) {
        savePersistedCveDbSyncState(historyDir, cveDbSyncState);
      }

      const sched = cveDbSyncState.schedule;
      const { comparison, audit } = await runCveDbComparisonCheck({
        provider: sched.provider || 'osv',
        techTags: sched.techTags || [],
        packages: sched.packages || '',
        dbUrl: sched.dbUrl || options.cveFeedUrl || null,
        includeFeed: true,
        allowPrivate: defaultAllowPrivate,
        ...(scopeRules.length ? { scopeRules } : {}),
        ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
        ...(options.fetcher ? { fetchImpl: options.fetcher } : {}),
        trigger: 'cron'
      });

      cveDbSyncState.lastComparison = comparison;
      cveDbSyncState.updatedAt = new Date().toISOString();
      if (!useInMemory) {
        savePersistedCveDbSyncState(historyDir, cveDbSyncState);
      }
      return { triggered: true, comparison, audit };
    } catch (err) {
      return { triggered: false, error: err.message };
    } finally {
      cveDbSyncInFlight = false;
    }
  }

  const scheduleIntervalMs = Math.max(1000, Number(options.schedulePollIntervalMs) || 15000);
  const scheduleTimer = options.enableScheduler === false
    ? null
    : setInterval(() => {
        runDueScheduledTargetSystems().catch(() => {});
        runDueCveDbSyncSchedule().catch(() => {});
      }, scheduleIntervalMs);
  if (scheduleTimer && typeof scheduleTimer.unref === 'function') {
    scheduleTimer.unref();
  }

  const server = http.createServer(async (req, res) => {
    let earlyBodyState = null;
    if (typeof req?.pause !== 'function' && typeof req?.on === 'function' && req?.readable === undefined) {
      const state = { chunks: [], ended: false, errored: null, active: true };
      const onEarlyData = (chunk) => {
        if (state.active) state.chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      };
      const onEarlyEnd = () => {
        if (state.active) state.ended = true;
      };
      const onEarlyError = (err) => {
        if (state.active) state.errored = err || new Error('Stream read error');
      };
      state.detach = () => {
        state.active = false;
        req.removeListener?.('data', onEarlyData);
        req.removeListener?.('end', onEarlyEnd);
        req.removeListener?.('error', onEarlyError);
      };
      req.on('data', onEarlyData);
      req.on('end', onEarlyEnd);
      req.on('error', onEarlyError);
      earlyBodyState = state;
      req.__secscanEarlyBody = state;
    }
    try {
      applySecurityHeaders(res, { isHttps: isHttpsRequest(req) });

    // ── Host & Origin validation on ALL requests ────────────────────────────
    if (!isHostAndOriginAllowed(req, hostOriginConfig)) {
      sendJson(res, 403, { error: 'Forbidden: Invalid Origin or Host header' });
      return;
    }

    const rawPathOnly = String(req.url || '').split('?')[0];
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e/i.test(rawPathOnly)) {
      sendJson(res, 403, { error: 'Access denied' });
      return;
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    } catch {
      sendJson(res, 400, { error: 'Malformed request URL' });
      return;
    }

    const pathname = parsedUrl.pathname;
    const method = req.method ? req.method.toUpperCase() : 'GET';

    // Disable insecure demo SSO endpoint in production or whenever auth is enabled
    if (pathname === '/api/auth/demo-login' && (process.env.NODE_ENV === 'production' || authEnabled)) {
      sendJson(res, 404, { error: 'Not Found' });
      return;
    }

    // Ensure lazy PostgreSQL initialization has completed for API endpoints
    if (dbInitPromise && pathname.startsWith('/api/')) {
      await ensureDbReady();
    }

    // ── Opt-In Enterprise Auth / RBAC Middleware ────────────────────────────
    if (authEnabled && (pathname === '/healthz' || pathname.startsWith('/api/'))) {
      const authOutcome = await authMiddleware(req, res);
      if (!authOutcome?.allowed) {
        return;
      }
    } else if (!authEnabled) {
      req.auth = { mode: 'local-single-user', authenticated: true };
    }

    // ── General API & AI Endpoint Distributed Rate Limiting ─────────────────
    const isScanStatusPoll =
      method === 'GET' && /^\/api\/scan\/[a-zA-Z0-9_-]+(?:\/stream)?$/.test(pathname);
    if (
      pathname.startsWith('/api/') &&
      pathname !== '/api/health' &&
      pathname !== '/api/auth/status' &&
      !isScanStatusPoll &&
      !(method === 'POST' && (pathname === '/api/auth/login' || pathname === '/api/auth/refresh'))
    ) {
      const rlTenant = req.auth?.principal?.tenantId || null;
      if (!(await checkEndpointRateLimit(req, res, 'api', null, rlTenant, pathname))) {
        return;
      }
      if (method === 'POST' && (pathname.startsWith('/api/ai/') || pathname.startsWith('/api/advisor/'))) {
        if (!(await checkEndpointRateLimit(req, res, 'ai', null, rlTenant, pathname))) {
          return;
        }
      }
    }

    // ── Health / Auth / Vault / Runners / P1-P3 Enterprise APIs ─────────────
    if (method === 'GET' && (pathname === '/healthz' || pathname === '/api/health')) {
      await ensureDbReady();
      let storageOk = true;
      const storageBackend = dbLayer?.backend || (dbRepos ? 'postgres' : (useInMemory ? 'memory' : 'file'));
      if (dbLayer?.healthCheck) {
        try {
          const hc = await dbLayer.healthCheck();
          storageOk = Boolean(hc?.ok);
        } catch {
          storageOk = false;
        }
      }
      let l1Entries = 0;
      let l2Healthy = false;
      if (cache && typeof cache.healthCheck === 'function') {
        try {
          const cacheHc = await cache.healthCheck({ activePing: false });
          l1Entries = Number(cacheHc?.l1?.entries ?? 0);
          l2Healthy = Boolean(cacheHc?.l2?.healthy);
        } catch {}
      }
      sendJson(res, storageOk ? 200 : 503, {
        status: storageOk ? 'ok' : 'degraded',
        authEnabled,
        storage: { backend: storageBackend, ok: storageOk },
        cache: { l1Entries, l2Healthy }
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/auth/status') {
      await ensureDbReady();
      const storageBackend = dbLayer?.backend || (dbRepos ? 'postgres' : (useInMemory ? 'memory' : 'file'));
      let cacheBackend = 'memory';
      if (cache && typeof cache.healthCheck === 'function') {
        try {
          const cacheHc = await cache.healthCheck({ activePing: false });
          if (cacheHc?.l2?.healthy) cacheBackend = 'redis+memory';
        } catch {}
      }
      sendJson(res, 200, {
        authEnabled,
        deployedMode,
        requireDomainVerification,
        storageBackend,
        cacheBackend
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      await ensureDbReady();
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const rawEmail = typeof body.email === 'string' && body.email.trim() ? body.email.trim().toLowerCase() : null;
      const rawUserId = typeof body.userId === 'string' && body.userId.trim() ? body.userId.trim() : null;
      const rawPassword = typeof body.password === 'string' ? body.password : '';
      const requestedTenantRaw = typeof body.tenantId === 'string' && body.tenantId.trim() ? body.tenantId.trim() : null;

      const loginRlKey = `login:${getClientIp(req)}:${(requestedTenantRaw || 'auto').toLowerCase()}:${(rawUserId || rawEmail || 'anon').toLowerCase()}`;
      if (!(await checkEndpointRateLimit(req, res, 'login', loginRlKey, requestedTenantRaw, pathname))) {
        return;
      }

      if (!rawPassword || (!rawEmail && !rawUserId)) {
        sendJson(res, 400, { error: 'email (or userId) and password are required' });
        return;
      }

      const lockoutKey = `acct:${(requestedTenantRaw || 'auto').toLowerCase()}:${(rawUserId || rawEmail).toLowerCase()}`;
      if (options.disableRateLimit !== true && cache?.rateLimiter?.checkAuthLockout) {
        try {
          const lockState = await cache.rateLimiter.checkAuthLockout(lockoutKey);
          if (lockState?.locked) {
            const retrySec = Math.max(1, Number(lockState.retryAfterSec) || 60);
            sendJson(
              res,
              429,
              {
                error: 'Too many failed login attempts. Account temporarily locked.',
                retryAfterSec: retrySec
              },
              { 'Retry-After': String(retrySec) }
            );
            return;
          }
        } catch {}
      }

      const authenticateUserWithStore = (params) => (
        typeof authStore.authenticateUserAsync === 'function'
          ? authStore.authenticateUserAsync(params)
          : authStore.authenticateUser(params)
      );

      let resolvedTenantId = requestedTenantRaw;
      let principal = null;
      if (!resolvedTenantId) {
        const matches = [];
        if (typeof authStore.findTenantsForIdentityAsync === 'function') {
          const foundMatches = await authStore.findTenantsForIdentityAsync({
            ...(rawUserId ? { userId: rawUserId } : {}),
            ...(rawEmail ? { email: rawEmail } : {})
          });
          const seenTenants = new Set();
          for (const item of Array.isArray(foundMatches) ? foundMatches : []) {
            const tid = typeof item === 'string' ? item : item?.tenantId;
            if (typeof tid === 'string' && tid.trim() && !seenTenants.has(tid)) {
              seenTenants.add(tid);
              matches.push(tid);
            }
          }
        } else {
          for (const org of authStore.listOrgs()) {
            const users = authStore.listUsers(org.tenantId);
            for (const u of users) {
              const matchesIdentity = rawUserId
                ? u.userId === rawUserId
                : (rawEmail ? u.email === rawEmail : false);
              if (matchesIdentity) {
                matches.push(org.tenantId);
                break;
              }
            }
          }
        }
        if (matches.length > 1) {
          const authenticatedPrincipals = [];
          for (const candidateTenantId of matches) {
            try {
              const candidatePrincipal = await authenticateUserWithStore({
                tenantId: candidateTenantId,
                ...(rawUserId ? { userId: rawUserId } : {}),
                ...(rawEmail ? { email: rawEmail } : {}),
                password: rawPassword
              });
              authenticatedPrincipals.push(candidatePrincipal);
            } catch {
              // Evaluate all matching tenants with constant-time scrypt checks to prevent account enumeration
            }
          }
          if (authenticatedPrincipals.length === 0) {
            if (options.disableRateLimit !== true && cache?.rateLimiter?.recordAuthFailure) {
              await cache.rateLimiter.recordAuthFailure(lockoutKey).catch(() => {});
            }
            sendJson(res, 401, { error: 'Invalid credentials' });
            return;
          }
          if (authenticatedPrincipals.length >= 2) {
            sendJson(res, 400, { error: 'tenantId is required when credentials match multiple tenants' });
            return;
          }
          principal = authenticatedPrincipals[0];
        } else {
          resolvedTenantId = matches[0] || authStore.listOrgs()[0]?.tenantId || 'default';
        }
      }

      try {
        if (!principal) {
          principal = await authenticateUserWithStore({
            tenantId: resolvedTenantId,
            ...(rawUserId ? { userId: rawUserId } : {}),
            ...(rawEmail ? { email: rawEmail } : {}),
            password: rawPassword
          });
        }

        if (cache?.rateLimiter?.clearAuthFailures) {
          await cache.rateLimiter.clearAuthFailures(lockoutKey).catch(() => {});
        }
        if (dbRepos?.users?.resetLoginFailures) {
          await dbRepos.users.resetLoginFailures(principal.tenantId, principal.userId).catch(() => {});
        }

        const token = authStore.signSessionToken({
          tenantId: principal.tenantId,
          userId: principal.userId,
          role: principal.role
        });
        const refresh = await authStore.issueRefreshToken({
          tenantId: principal.tenantId,
          userId: principal.userId,
          role: principal.role,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'] || null
        });
        const csrfToken = crypto.randomBytes(24).toString('hex');
        const expiresIn = Math.floor((authStore.defaultTokenTtlMs || 3600_000) / 1000);
        const setCookies = buildAuthCookies({
          accessToken: token,
          refreshToken: refresh.refreshToken,
          csrfToken,
          isHttps: isHttpsRequest(req)
        });
        sendJson(
          res,
          200,
          {
            token,
            accessToken: token,
            refreshToken: refresh.refreshToken,
            csrfToken,
            expiresIn,
            userId: principal.userId,
            tenantId: principal.tenantId,
            email: principal.email,
            role: principal.role
          },
          { 'Set-Cookie': setCookies }
        );
      } catch (err) {
        if (options.disableRateLimit !== true && cache?.rateLimiter?.recordAuthFailure) {
          await cache.rateLimiter.recordAuthFailure(lockoutKey).catch(() => {});
        }
        const status = err instanceof AuthRbacError ? err.statusCode : 401;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;

      const cookies = parseCookieHeader(req.headers.cookie);
      const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
      const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : null;
      const sessionToken = bearerToken || cookies.secscan_session || null;
      const refreshToken = (typeof body.refreshToken === 'string' && body.refreshToken.trim())
        ? body.refreshToken.trim()
        : (cookies.secscan_refresh || null);

      const p = req.auth?.principal || null;
      if (sessionToken && sessionToken.includes('.')) {
        await authStore.revokeSessionToken(sessionToken, {
          tenantId: p?.tenantId || null,
          userId: p?.userId || null,
          reason: 'logout'
        }).catch(() => {});
      }
      if (refreshToken) {
        await authStore.revokeRefreshToken(refreshToken, {
          tenantId: p?.tenantId || null
        }).catch(() => {});
      }

      const clearCookies = buildClearAuthCookies(isHttpsRequest(req));
      sendJson(res, 200, { loggedOut: true }, { 'Set-Cookie': clearCookies });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/refresh') {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      if (!(await checkEndpointRateLimit(req, res, 'login', `refresh:${getClientIp(req)}`, null, pathname))) {
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      const cookies = parseCookieHeader(req.headers.cookie);
      let rawRefreshToken = typeof body.refreshToken === 'string' && body.refreshToken.trim()
        ? body.refreshToken.trim()
        : null;

      if (!rawRefreshToken && cookies.secscan_refresh) {
        const csrfCookie = cookies.secscan_csrf || '';
        const rawCsrfHeader = req.headers['x-csrf-token'];
        const csrfHeader = Array.isArray(rawCsrfHeader) ? rawCsrfHeader[0] : String(rawCsrfHeader || '');
        const aBuf = Buffer.from(csrfCookie, 'utf8');
        const bBuf = Buffer.from(csrfHeader, 'utf8');
        if (!csrfCookie || !csrfHeader || aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {
          sendJson(res, 403, { error: 'Missing or invalid CSRF token' });
          return;
        }
        rawRefreshToken = cookies.secscan_refresh;
      }

      if (!rawRefreshToken) {
        sendJson(res, 400, { error: 'refreshToken is required' });
        return;
      }

      try {
        const rotated = await authStore.rotateRefreshToken(rawRefreshToken, {
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'] || null
        });
        const csrfToken = crypto.randomBytes(24).toString('hex');
        const setCookies = buildAuthCookies({
          accessToken: rotated.accessToken,
          refreshToken: rotated.refreshToken,
          csrfToken,
          isHttps: isHttpsRequest(req)
        });
        sendJson(
          res,
          200,
          {
            token: rotated.token,
            accessToken: rotated.accessToken,
            refreshToken: rotated.refreshToken,
            csrfToken,
            expiresIn: rotated.expiresIn,
            userId: rotated.userId,
            tenantId: rotated.tenantId,
            role: rotated.role
          },
          { 'Set-Cookie': setCookies }
        );
      } catch (err) {
        const status = err instanceof AuthRbacError ? err.statusCode : 401;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'GET' && pathname === '/api/auth/me') {
      const p = req.auth?.principal || null;
      const effectivePermissions = p
        ? (Array.isArray(p.permissions)
            ? p.permissions
            : (authStore ? authStore.getPrincipalEffectivePermissions(p) : []))
        : [...VALID_PERMISSIONS].sort();
      sendJson(res, 200, {
        authenticated: Boolean(req.auth?.authenticated),
        mode: req.auth?.mode || 'local-single-user',
        permissions: effectivePermissions,
        allowPermissions: p && Array.isArray(p.allowPermissions) ? p.allowPermissions : [],
        denyPermissions: p && Array.isArray(p.denyPermissions) ? p.denyPermissions : [],
        ...(p ? {
          userId: p.userId || null,
          keyId: p.keyId || null,
          tenantId: p.tenantId,
          role: p.role,
          authType: p.authType,
          principal: p
        } : {})
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/auth/permissions') {
      if (authEnabled && authStore) {
        const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth?.principal?.tenantId;
        const authz = requirePrincipalAuthz(req, res, null, requestedTenant);
        if (!authz) return;
        const rolePoliciesList = await authStore.listTenantRolePoliciesAsync(authz.tenantId);
        const tenantRolePolicies = Object.fromEntries(
          rolePoliciesList.map(rp => [rp.role, rp.permissions])
        );
        const p = req.auth?.principal || null;
        const permissions = p && Array.isArray(p.permissions)
          ? p.permissions
          : (p ? authStore.getPrincipalEffectivePermissions(p) : []);
        sendJson(res, 200, {
          tenantId: authz.tenantId,
          catalog: PERMISSION_CATALOG,
          roles: ROLES,
          editableRoles: EDITABLE_ROLES,
          defaultRolePermissions: ROLE_PERMISSIONS,
          tenantRolePolicies,
          rolePolicies: rolePoliciesList,
          permissions
        });
        return;
      }

      const tenantRolePolicies = {
        admin: [...VALID_PERMISSIONS].sort(),
        analyst: [...ROLE_PERMISSIONS.analyst].sort(),
        viewer: [...ROLE_PERMISSIONS.viewer].sort(),
        runner: [...ROLE_PERMISSIONS.runner].sort()
      };
      sendJson(res, 200, {
        tenantId: 'default',
        catalog: PERMISSION_CATALOG,
        roles: ROLES,
        editableRoles: EDITABLE_ROLES,
        defaultRolePermissions: ROLE_PERMISSIONS,
        tenantRolePolicies,
        permissions: [...VALID_PERMISSIONS].sort()
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/auth/roles') {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'users:manage', requestedTenant);
      if (!authz) return;
      const rolesList = await authStore.listTenantRolePoliciesAsync(authz.tenantId);
      const policies = Object.fromEntries(rolesList.map(rp => [rp.role, rp.permissions]));
      sendJson(res, 200, {
        tenantId: authz.tenantId,
        editableRoles: EDITABLE_ROLES,
        roles: rolesList,
        policies
      });
      return;
    }

    const rolePolicyMatch = pathname.match(/^\/api\/auth\/roles\/([^/]+)$/);
    if (rolePolicyMatch && (method === 'PUT' || method === 'DELETE')) {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      let targetRole;
      try {
        targetRole = decodeURIComponent(rolePolicyMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid role name' });
        return;
      }

      if (method === 'PUT') {
        const body = await parseJsonBody(req, res);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        const requestedTenant = body.tenantId ?? parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
        const authz = requirePrincipalAuthz(req, res, 'users:manage', requestedTenant);
        if (!authz) return;
        if (body.permissions === undefined) {
          sendJson(res, 400, { error: 'permissions array is required', code: 'INVALID_PERMISSION' });
          return;
        }
        try {
          const rolePolicy = await authStore.setRolePermissionsPersisted({
            tenantId: authz.tenantId,
            role: targetRole,
            permissions: body.permissions,
            updatedBy: authz.principal?.userId || authz.principal?.keyId || null,
            actorRole: authz.principal?.role || null,
            callerRole: authz.principal?.role || null,
            callerPermissions: resolveCallerPermissionsList(authz.principal)
          });
          sendJson(res, 200, { tenantId: authz.tenantId, rolePolicy });
        } catch (err) {
          const status = err instanceof AuthRbacError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
        }
        return;
      }

      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'users:manage', requestedTenant);
      if (!authz) return;
      try {
        const rolePolicy = await authStore.resetRolePermissionsPersisted({
          tenantId: authz.tenantId,
          role: targetRole,
          updatedBy: authz.principal?.userId || authz.principal?.keyId || null,
          actorRole: authz.principal?.role || null,
          callerRole: authz.principal?.role || null,
          callerPermissions: resolveCallerPermissionsList(authz.principal)
        });
        sendJson(res, 200, { tenantId: authz.tenantId, rolePolicy });
      } catch (err) {
        const status = err instanceof AuthRbacError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (pathname === '/api/auth/users' && (method === 'GET' || method === 'POST')) {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      if (method === 'GET') {
        const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
        const authz = requirePrincipalAuthz(req, res, 'users:manage', requestedTenant);
        if (!authz) return;
        const rolePoliciesList = await authStore.listTenantRolePoliciesAsync(authz.tenantId);
        const rolePolicyMap = new Map(
          rolePoliciesList.map(rp => [rp.role, rp.customized ? rp.permissions : null])
        );
        const userMap = new Map();
        for (const u of authStore.listUsers(authz.tenantId)) {
          userMap.set(u.userId, u);
        }
        if (dbRepos?.users?.listUsers) {
          const dbUsers = await dbRepos.users.listUsers(authz.tenantId, { limit: 500 }).catch(() => []);
          for (const u of dbUsers) {
            const existing = userMap.get(u.userId);
            const allowPermissions = Array.isArray(u.allowPermissions)
              ? u.allowPermissions
              : (existing?.allowPermissions || []);
            const denyPermissions = Array.isArray(u.denyPermissions)
              ? u.denyPermissions
              : (existing?.denyPermissions || []);
            userMap.set(u.userId, {
              ...u,
              allowPermissions,
              denyPermissions
            });
          }
        }
        const enrichedUsers = Array.from(userMap.values()).map((u) => {
          const allowPermissions = Array.isArray(u.allowPermissions) ? u.allowPermissions : [];
          const denyPermissions = Array.isArray(u.denyPermissions) ? u.denyPermissions : [];
          const effectivePermissions = resolveEffectivePermissions({
            role: u.role,
            rolePolicyPermissions: rolePolicyMap.get(u.role) ?? null,
            allowPermissions,
            denyPermissions
          });
          return {
            ...u,
            allowPermissions,
            denyPermissions,
            effectivePermissions
          };
        });
        sendJson(res, 200, { tenantId: authz.tenantId, users: enrichedUsers });
        return;
      }

      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'users:manage', requestedTenant);
      if (!authz) return;
      try {
        const user = await authStore.createUserPersisted({
          ...(body.userId ? { userId: body.userId } : {}),
          tenantId: authz.tenantId,
          email: body.email ?? null,
          password: body.password,
          role: body.role || 'viewer',
          ...(body.allowPermissions !== undefined ? { allowPermissions: body.allowPermissions } : {}),
          ...(body.denyPermissions !== undefined ? { denyPermissions: body.denyPermissions } : {}),
          callerRole: authz.principal?.role || null,
          callerPermissions: resolveCallerPermissionsList(authz.principal)
        });
        sendJson(res, 201, { user });
      } catch (err) {
        const status = err instanceof AuthRbacError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    const userUpdateMatch = pathname.match(/^\/api\/auth\/users\/([^/]+)$/);
    if (method === 'PATCH' && userUpdateMatch) {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      let targetUserId;
      try {
        targetUserId = decodeURIComponent(userUpdateMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid user ID' });
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'users:manage', requestedTenant);
      if (!authz) return;
      if (
        body.role === undefined &&
        body.disabled === undefined &&
        body.allowPermissions === undefined &&
        body.denyPermissions === undefined
      ) {
        sendJson(res, 400, { error: 'At least one of role, disabled, allowPermissions, or denyPermissions is required' });
        return;
      }
      if (body.disabled !== undefined && typeof body.disabled !== 'boolean') {
        sendJson(res, 400, { error: 'disabled must be a boolean', code: 'INVALID_DISABLED_FLAG' });
        return;
      }
      try {
        const updated = await authStore.updateUserPersisted(
          authz.tenantId,
          targetUserId,
          {
            ...(body.role !== undefined ? { role: body.role } : {}),
            ...(body.disabled !== undefined ? { disabled: body.disabled } : {}),
            ...(body.allowPermissions !== undefined ? { allowPermissions: body.allowPermissions } : {}),
            ...(body.denyPermissions !== undefined ? { denyPermissions: body.denyPermissions } : {})
          },
          {
            callerRole: authz.principal?.role || null,
            callerPermissions: resolveCallerPermissionsList(authz.principal),
            callerUserId: authz.principal?.userId || null
          }
        );
        authStore.recordAudit({
          tenantId: authz.tenantId,
          actorId: authz.principal?.userId || authz.principal?.keyId || null,
          actorRole: authz.principal?.role || null,
          action: 'user.updated',
          resource: `user:${targetUserId}`,
          outcome: 'allowed',
          statusCode: 200,
          details: {
            role: updated.role,
            disabled: updated.disabled,
            allowPermissions: updated.allowPermissions,
            denyPermissions: updated.denyPermissions
          }
        });
        sendJson(res, 200, { user: updated });
      } catch (err) {
        const status = err instanceof AuthRbacError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (pathname === '/api/auth/api-keys' && (method === 'GET' || method === 'POST')) {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      if (method === 'GET') {
        const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
        const authz = requirePrincipalAuthz(req, res, 'apikeys:manage', requestedTenant);
        if (!authz) return;
        const keyMap = new Map();
        for (const k of authStore.listApiKeys(authz.tenantId)) {
          keyMap.set(k.keyId, k);
        }
        if (dbRepos?.apiKeys?.listApiKeys) {
          const dbKeys = await dbRepos.apiKeys.listApiKeys(authz.tenantId, { limit: 500 });
          for (const k of dbKeys) {
            if (!keyMap.has(k.keyId)) keyMap.set(k.keyId, k);
          }
        }
        let apiKeys = Array.from(keyMap.values());
        if (!isFullAdminKeyManager(authz.principal)) {
          apiKeys = apiKeys.filter(k => k.userId && k.userId === authz.principal?.userId);
        }
        sendJson(res, 200, { tenantId: authz.tenantId, apiKeys });
        return;
      }

      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'apikeys:manage', requestedTenant);
      if (!authz) return;

      const callerRole = authz.principal?.role || 'viewer';
      const isCallerAdmin = isFullAdminKeyManager(authz.principal);
      let targetUserId = body.userId ?? null;
      if (!isCallerAdmin) {
        if (targetUserId !== null && (!authz.principal?.userId || targetUserId !== authz.principal.userId)) {
          sendJson(res, 403, { error: 'Only admins may create API keys for another user' });
          return;
        }
        targetUserId = authz.principal?.userId || null;
      }
      const requestedRole = body.role !== undefined ? String(body.role).trim() : callerRole;
      const allowedDelegated = ALLOWED_DELEGATED_ROLES[callerRole] || [];
      if (!allowedDelegated.includes(requestedRole)) {
        sendJson(res, 403, { error: 'API key role cannot exceed caller role' });
        return;
      }

      const callerPermissions = resolveCallerPermissionsList(authz.principal);
      const callerIsScoped = Array.isArray(authz.principal?.scopedPermissions);

      try {
        const apiKey = await authStore.createApiKeyPersisted({
          tenantId: authz.tenantId,
          userId: targetUserId,
          role: requestedRole,
          name: body.name || 'api-key',
          ...(body.permissions !== undefined ? { permissions: body.permissions } : {}),
          callerPermissions,
          callerIsScoped,
          callerRole,
          ...(body.expiresAt !== undefined ? { expiresAt: body.expiresAt } : {}),
          ...(body.expiresInMs !== undefined ? { expiresInMs: body.expiresInMs } : {})
        });
        sendJson(res, 201, { apiKey });
      } catch (err) {
        const status = err instanceof AuthRbacError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    const apiKeyDeleteMatch = pathname.match(/^\/api\/auth\/api-keys\/([^/]+)$/);
    if (method === 'DELETE' && apiKeyDeleteMatch) {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      let keyId;
      try {
        keyId = decodeURIComponent(apiKeyDeleteMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid API key ID' });
        return;
      }
      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'apikeys:manage', requestedTenant);
      if (!authz) return;
      if (!isFullAdminKeyManager(authz.principal)) {
        let existingKey = authStore.listApiKeys(authz.tenantId).find(k => k.keyId === keyId) || null;
        if (!existingKey && dbRepos?.apiKeys?.getApiKeyById) {
          existingKey = await dbRepos.apiKeys.getApiKeyById(authz.tenantId, keyId).catch(() => null);
        }
        if (existingKey && (!authz.principal?.userId || existingKey.userId !== authz.principal.userId)) {
          sendJson(res, 403, { error: 'Only admins may revoke another user\'s API key' });
          return;
        }
      }
      try {
        const revoked = await authStore.revokeApiKeyPersisted(authz.tenantId, keyId);
        sendJson(res, 200, { revoked });
      } catch (err) {
        const status = err instanceof AuthRbacError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'GET' && pathname === '/api/auth/audit') {
      if (!authEnabled || !authStore) {
        sendJson(res, 503, { error: 'Enterprise authentication is not enabled' });
        return;
      }
      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? req.auth.principal.tenantId;
      const authz = requirePrincipalAuthz(req, res, 'audit:read', requestedTenant);
      if (!authz) return;
      const rawLimit = Number(parsedUrl.searchParams.get('limit') || 100);
      const rawOffset = Number(parsedUrl.searchParams.get('offset') || 0);
      const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(500, Math.floor(rawLimit))) : 100;
      const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0;
      const entries = dbRepos?.audit?.listAudit
        ? await dbRepos.audit.listAudit({ tenantId: authz.tenantId, limit, offset })
        : authStore.getAuditLog({ tenantId: authz.tenantId }).slice(offset, offset + limit);
      const integrity = dbRepos?.audit?.verifyAuditChain
        ? await dbRepos.audit.verifyAuditChain()
        : authStore.verifyAuditLogIntegrity();
      sendJson(res, 200, { tenantId: authz.tenantId, entries, integrity });
      return;
    }

    if (method === 'GET' && pathname === '/api/targets/verify') {
      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'targets:verify', requestedTenant);
      if (!authz) return;
      try {
        const targets = await domainVerificationService.listTargets(authz.tenantId);
        sendJson(res, 200, { tenantId: authz.tenantId, targets });
      } catch (err) {
        const status = err instanceof DomainVerificationError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/targets/verify/challenge') {
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'targets:verify', requestedTenant);
      if (!authz) return;
      if (!(await checkEndpointRateLimit(req, res, 'verifyDomain', null, authz.tenantId, pathname))) {
        return;
      }
      try {
        const challenge = await domainVerificationService.createChallenge({
          tenantId: authz.tenantId,
          domain: body.domain,
          method: body.method || 'dns_txt',
          createdBy: authz.principal?.userId || authz.principal?.keyId || 'local-operator'
        });
        if (authStore) {
          authStore.recordAudit({
            tenantId: authz.tenantId,
            actorId: authz.principal?.userId || authz.principal?.keyId || null,
            actorRole: authz.principal?.role || null,
            action: 'target.verification_challenge_created',
            resource: `domain:${challenge.domain}`,
            outcome: 'allowed',
            statusCode: 201,
            details: { method: challenge.method }
          });
        }
        sendJson(res, 201, { challenge });
      } catch (err) {
        const status = err instanceof DomainVerificationError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/targets/verify/check') {
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'targets:verify', requestedTenant);
      if (!authz) return;
      if (!(await checkEndpointRateLimit(req, res, 'verifyDomain', null, authz.tenantId, pathname))) {
        return;
      }
      try {
        const result = await domainVerificationService.verifyChallenge({
          tenantId: authz.tenantId,
          domain: body.domain,
          method: body.method
        });
        if (authStore) {
          authStore.recordAudit({
            tenantId: authz.tenantId,
            actorId: authz.principal?.userId || authz.principal?.keyId || null,
            actorRole: authz.principal?.role || null,
            action: 'target.verified',
            resource: `domain:${result.domain}`,
            outcome: 'allowed',
            statusCode: 200,
            details: { method: result.method }
          });
        }
        sendJson(res, 200, { target: result, verified: true });
      } catch (err) {
        const status = err instanceof DomainVerificationError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    const verifyDomainDeleteMatch = pathname.match(/^\/api\/targets\/verify\/([^/]+)$/);
    if (method === 'DELETE' && verifyDomainDeleteMatch) {
      let targetDomain;
      try {
        targetDomain = decodeURIComponent(verifyDomainDeleteMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid domain parameter' });
        return;
      }
      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'targets:verify', requestedTenant);
      if (!authz) return;
      try {
        const deleted = await domainVerificationService.deleteTarget(authz.tenantId, targetDomain);
        if (authStore) {
          authStore.recordAudit({
            tenantId: authz.tenantId,
            actorId: authz.principal?.userId || authz.principal?.keyId || null,
            actorRole: authz.principal?.role || null,
            action: 'target.verification_deleted',
            resource: `domain:${targetDomain}`,
            outcome: 'allowed',
            statusCode: 200,
            details: { deleted }
          });
        }
        sendJson(res, 200, { deleted, tenantId: authz.tenantId, domain: targetDomain });
      } catch (err) {
        const status = err instanceof DomainVerificationError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (pathname === '/api/vault/secrets' && (method === 'GET' || method === 'POST' || method === 'DELETE')) {
      if (!secretVault) {
        sendJson(res, 503, { error: 'Secret vault is not configured' });
        return;
      }

      if (method === 'GET') {
        const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default');
        const authz = requirePrincipalAuthz(req, res, 'vault:read', requestedTenant);
        if (!authz) return;
        try {
          if (dbRepos?.vault?.listSecrets) {
            await syncVaultFromDb(dbRepos, authz.tenantId);
          }
          const secrets = secretVault.listMetadata(authz.tenantId);
          const rotationStatus = secretVault.getRotationStatus(authz.tenantId);
          sendJson(res, 200, { tenantId: authz.tenantId, secrets, rotationStatus });
        } catch (err) {
          const status = err instanceof AuthRbacError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message });
        }
        return;
      }

      if (method === 'POST') {
        const body = await parseJsonBody(req, res);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        const requestedTenant = body.tenantId ?? (authEnabled ? req.auth.principal.tenantId : 'default');
        const authz = requirePrincipalAuthz(req, res, 'vault:write', requestedTenant);
        if (!authz) return;
        try {
          const meta = secretVault.set(authz.tenantId, body.name, body.value);
          if (dbRepos?.vault?.upsertSecret) {
            const encRecord = secretVault.getEncryptedRecord(authz.tenantId, meta.name);
            if (encRecord) {
              await ensureDbTenant(dbRepos, authz.tenantId);
              await dbRepos.vault.upsertSecret({
                tenantId: encRecord.tenantId,
                name: encRecord.name,
                envelope: encRecord.envelope,
                maskedPreview: encRecord.maskedPreview
              });
            }
          }
          if (authStore) {
            authStore.recordAudit({
              tenantId: authz.tenantId,
              actorId: authz.principal?.userId || authz.principal?.keyId || null,
              actorRole: authz.principal?.role || null,
              action: 'vault.secret_set',
              resource: `vault:${meta.name}`,
              outcome: 'allowed',
              statusCode: 201
            });
          }
          sendJson(res, 201, { secret: meta });
        } catch (err) {
          const status = err instanceof AuthRbacError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message });
        }
        return;
      }

      if (method === 'DELETE') {
        const body = await parseOptionalJsonBody(req, res);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        const requestedTenant = body.tenantId ?? parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default');
        const authz = requirePrincipalAuthz(req, res, 'vault:write', requestedTenant);
        if (!authz) return;
        const secretName = typeof body.name === 'string' && body.name.trim()
          ? body.name.trim()
          : (parsedUrl.searchParams.get('name') || '').trim();
        if (!secretName) {
          sendJson(res, 400, { error: 'Secret name is required' });
          return;
        }
        try {
          let deleted = secretVault.delete(authz.tenantId, secretName);
          if (dbRepos?.vault?.deleteSecret) {
            const dbDeleted = await dbRepos.vault.deleteSecret(authz.tenantId, secretName);
            deleted = deleted || dbDeleted;
          }
          if (authStore) {
            authStore.recordAudit({
              tenantId: authz.tenantId,
              actorId: authz.principal?.userId || authz.principal?.keyId || null,
              actorRole: authz.principal?.role || null,
              action: 'vault.secret_deleted',
              resource: `vault:${secretName}`,
              outcome: 'allowed',
              statusCode: 200
            });
          }
          sendJson(res, 200, { deleted, tenantId: authz.tenantId, name: secretName });
        } catch (err) {
          const status = err instanceof AuthRbacError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message });
        }
        return;
      }
    }

    if (method === 'GET' && pathname === '/api/vault/status') {
      if (!secretVault) {
        sendJson(res, 503, { error: 'Secret vault is not configured' });
        return;
      }
      const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'vault:read', requestedTenant);
      if (!authz) return;
      try {
        if (dbRepos?.vault?.listSecrets) {
          await syncVaultFromDb(dbRepos, authz.tenantId);
        }
        const vaultStatus = secretVault.getRotationStatus(authz.tenantId);
        const sysVarStatus = inspectSystemVariablesRotationStatus(
          historyDir,
          secretVault,
          authz.tenantId,
          systemVariables,
          useInMemory
        );
        const totalStaleCount =
          vaultStatus.staleKeyCount +
          sysVarStatus.staleCount +
          sysVarStatus.plaintextSecretCount;
        const canRetirePreviousKeys =
          Boolean(vaultStatus.canRetirePreviousKeys) &&
          sysVarStatus.staleCount === 0 &&
          sysVarStatus.undecryptableCount === 0 &&
          sysVarStatus.plaintextSecretCount === 0;
        sendJson(res, 200, {
          tenantId: authz.tenantId,
          vault: vaultStatus,
          systemVariables: sysVarStatus,
          totalStaleCount,
          canRetirePreviousKeys
        });
      } catch (err) {
        const status = err instanceof AuthRbacError
          ? err.statusCode
          : (Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400);
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/vault/reencrypt') {
      if (!secretVault) {
        sendJson(res, 503, { error: 'Secret vault is not configured' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const rawBodyTenant = body.tenantId !== undefined && body.tenantId !== null ? body.tenantId : undefined;
      const requestedTenant = rawBodyTenant !== undefined
        ? rawBodyTenant
        : (parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default'));
      const authz = requirePrincipalAuthz(req, res, 'vault:write', requestedTenant);
      if (!authz) return;
      if (authEnabled && body.allTenants === true) {
        if (authStore) {
          authStore.recordAudit({
            tenantId: authz.tenantId,
            actorId: authz.principal?.userId || authz.principal?.keyId || null,
            actorRole: authz.principal?.role || null,
            action: 'vault.reencrypt',
            resource: 'vault:all',
            outcome: 'denied',
            statusCode: 403,
            details: { reason: 'Cross-tenant vault re-encryption is forbidden in multi-tenant mode' }
          });
        }
        sendJson(res, 403, { error: 'Cross-tenant vault re-encryption is forbidden in multi-tenant mode' });
        return;
      }
      try {
        const scopeTenant = authEnabled ? authz.tenantId : null;
        if (dbRepos?.vault?.listSecrets) {
          await syncVaultFromDb(dbRepos, scopeTenant || authz.tenantId);
        }

        const vaultRes = secretVault.reencryptAll({ tenantId: scopeTenant });
        if (dbRepos?.vault?.upsertSecret) {
          const metas = secretVault.listMetadata(scopeTenant ?? authz.tenantId);
          for (const m of metas) {
            const enc = secretVault.getEncryptedRecord(m.tenantId, m.name);
            if (enc) {
              await ensureDbTenant(dbRepos, enc.tenantId);
              await dbRepos.vault.upsertSecret({
                tenantId: enc.tenantId,
                name: enc.name,
                envelope: enc.envelope,
                maskedPreview: enc.maskedPreview
              }).catch(() => {});
            }
          }
        }
        let sysVarRes = {
          totalVariables: 0,
          rotatedCount: 0,
          alreadyCurrentCount: 0,
          failedCount: 0,
          failedVariables: []
        };
        if (!useInMemory) {
          const sysVarPath = path.join(historyDir, 'system-variables.json');
          assertSafeJsonStorageFile(sysVarPath, { allowMissing: true });
          sysVarRes = reencryptPersistedSystemVariablesFile(sysVarPath, secretVault, { tenantId: scopeTenant });
          loadPersistedSystemVariables(historyDir, systemVariables, { secretVault });
        }

        const statusTenant = scopeTenant;
        const scopedVaultStatus = secretVault.getRotationStatus(statusTenant);
        const scopedSysVarStatus = inspectSystemVariablesRotationStatus(
          historyDir,
          secretVault,
          statusTenant,
          systemVariables,
          useInMemory
        );

        const totalFailedCount = vaultRes.failedCount + sysVarRes.failedCount;
        const totalStaleCount =
          scopedVaultStatus.staleKeyCount +
          scopedSysVarStatus.staleCount +
          scopedSysVarStatus.plaintextSecretCount;
        const canRetirePreviousKeys =
          totalFailedCount === 0 &&
          Boolean(scopedVaultStatus.canRetirePreviousKeys) &&
          scopedSysVarStatus.staleCount === 0 &&
          scopedSysVarStatus.undecryptableCount === 0 &&
          scopedSysVarStatus.plaintextSecretCount === 0;

        if (authStore) {
          authStore.recordAudit({
            tenantId: authz.tenantId,
            actorId: authz.principal?.userId || authz.principal?.keyId || null,
            actorRole: authz.principal?.role || null,
            action: 'vault.reencrypt',
            resource: scopeTenant ? `vault:${scopeTenant}` : 'vault:all',
            outcome: 'allowed',
            statusCode: 200,
            details: {
              activeKeyId: secretVault.activeKeyId,
              rotatedVaultCount: vaultRes.rotatedCount,
              failedVaultCount: vaultRes.failedCount,
              rotatedVariablesCount: sysVarRes.rotatedCount,
              failedVariablesCount: sysVarRes.failedCount
            }
          });
        }

        sendJson(res, 200, {
          activeKeyId: secretVault.activeKeyId,
          rotatedVaultCount: vaultRes.rotatedCount,
          alreadyCurrentVaultCount: vaultRes.alreadyCurrentCount,
          failedVaultCount: vaultRes.failedCount,
          rotatedVariablesCount: sysVarRes.rotatedCount,
          alreadyCurrentVariablesCount: sysVarRes.alreadyCurrentCount,
          failedVariablesCount: sysVarRes.failedCount,
          totalFailedCount,
          canRetirePreviousKeys,
          status: {
            tenantId: statusTenant ?? authz.tenantId,
            vault: scopedVaultStatus,
            systemVariables: scopedSysVarStatus,
            totalStaleCount,
            canRetirePreviousKeys
          }
        });
      } catch (err) {
        const status = err instanceof AuthRbacError
          ? err.statusCode
          : (Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400);
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/runners/register') {
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'runners:manage', requestedTenant);
      if (!authz) return;
      try {
        const runner = runnerBroker.registerRunner({
          runnerId: body.runnerId,
          tenantId: authz.tenantId,
          name: body.name,
          labels: body.labels,
          secret: body.secret
        });
        sendJson(res, 201, { runner });
      } catch (err) {
        const status = err instanceof RunnerAgentError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'GET' && pathname === '/api/runners') {
      const queryTenant = parsedUrl.searchParams.get('tenantId');
      const targetTenant = authEnabled ? (queryTenant ?? req.auth.principal.tenantId) : (queryTenant ?? null);
      const authz = requirePrincipalAuthz(req, res, 'scans:read', targetTenant ?? undefined);
      if (!authz) return;
      try {
        const runners = runnerBroker.listRunners({
          tenantId: authEnabled ? authz.tenantId : targetTenant
        });
        sendJson(res, 200, { runners });
      } catch (err) {
        const status = err instanceof RunnerAgentError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/runners/jobs') {
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = body.tenantId ?? (authEnabled ? req.auth.principal.tenantId : 'default');
      const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
      if (!authz) return;
      try {
        const effectiveAllowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const job = runnerBroker.enqueueJob({
          tenantId: authz.tenantId,
          target: body.target,
          profile: body.profile,
          checks: body.checks,
          labels: body.labels,
          createdBy: authz.principal?.userId || authz.principal?.keyId || null,
          allowPrivate: effectiveAllowPrivate
        });
        sendJson(res, 201, { job });
      } catch (err) {
        const status = err instanceof RunnerAgentError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'GET' && pathname === '/api/runners/jobs') {
      const queryTenant = parsedUrl.searchParams.get('tenantId');
      const targetTenant = authEnabled ? (queryTenant ?? req.auth.principal.tenantId) : (queryTenant ?? null);
      const authz = requirePrincipalAuthz(req, res, 'scans:read', targetTenant ?? undefined);
      if (!authz) return;
      try {
        const jobsList = runnerBroker.listJobs({
          tenantId: authEnabled ? authz.tenantId : targetTenant
        });
        sendJson(res, 200, { jobs: jobsList });
      } catch (err) {
        const status = err instanceof RunnerAgentError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    const runnerJobMatch = pathname.match(/^\/api\/runners\/jobs\/([A-Za-z0-9._-]+)$/);
    if (method === 'GET' && runnerJobMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      try {
        const job = runnerBroker.getJob(runnerJobMatch[1], {
          tenantId: authEnabled ? authz.tenantId : null
        });
        if (!job) {
          sendJson(res, 404, { error: 'Runner job not found' });
          return;
        }
        sendJson(res, 200, { job });
      } catch (err) {
        const status = err instanceof RunnerAgentError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/runners/poll') {
      await handleSignedRunnerRequest(req, res, 65536, (verified, body) => {
        const job = runnerBroker.pollJob(verified.runnerId, {
          ...(body.leaseMs !== undefined ? { leaseMs: body.leaseMs } : {})
        });
        return { job };
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/runners/heartbeat') {
      await handleSignedRunnerRequest(req, res, 65536, (verified, body) => {
        return runnerBroker.heartbeat(verified.runnerId, body.jobId, body.leaseToken, {
          ...(body.extendMs !== undefined ? { extendMs: body.extendMs } : {})
        });
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/runners/complete') {
      await handleSignedRunnerRequest(req, res, MAX_RESULT_PAYLOAD_BYTES + 65536, (verified, body) => {
        return runnerBroker.completeJob(verified.runnerId, body.jobId, body.leaseToken, {
          status: body.status,
          results: body.results,
          summary: body.summary,
          error: body.error
        });
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/sbom/correlate') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res, 5 * 1024 * 1024);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      // SECURITY: Never accept arbitrary server filesystem paths over HTTP
      if (body.repoPath !== undefined) {
        sendJson(res, 400, { error: 'repoPath is not permitted over HTTP API; supply inline CycloneDX JSON via cyclonedx' });
        return;
      }
      const rawCycloneDx = body.cyclonedx;
      const isInlineJsonObj = rawCycloneDx && typeof rawCycloneDx === 'object' && !Array.isArray(rawCycloneDx) && !Buffer.isBuffer(rawCycloneDx);
      const isInlineJsonStr = typeof rawCycloneDx === 'string' && rawCycloneDx.trim().startsWith('{');
      if (!isInlineJsonObj && !isInlineJsonStr) {
        sendJson(res, 400, { error: 'Inline CycloneDX JSON payload (cyclonedx) is required' });
        return;
      }
      if (body.dastFindings !== undefined && body.dastFindings !== null && typeof body.dastFindings !== 'object') {
        sendJson(res, 400, { error: 'dastFindings must be an array or report object' });
        return;
      }
      if (body.dastContext !== undefined && body.dastContext !== null && (typeof body.dastContext !== 'object' || Array.isArray(body.dastContext))) {
        sendJson(res, 400, { error: 'dastContext must be a JSON object' });
        return;
      }
      try {
        const sbom = parseCycloneDxSbom(rawCycloneDx);
        const correlation = correlateCodeWithDast(sbom, body.dastFindings ?? [], {
          ...(body.dastContext ? { dastContext: body.dastContext } : {})
        });
        sendJson(res, 200, {
          sbom: {
            bomFormat: sbom.bomFormat,
            specVersion: sbom.specVersion,
            serialNumber: sbom.serialNumber,
            componentsCount: sbom.componentsCount,
            packages: sbom.packages
          },
          ...correlation
        });
      } catch (err) {
        const status = err instanceof CorrelatorError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (pathname === '/api/findings/triage' && (method === 'GET' || method === 'POST' || method === 'DELETE')) {
      if (method === 'GET') {
        const requestedTenant = parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default');
        const authz = requirePrincipalAuthz(req, res, 'scans:read', requestedTenant);
        if (!authz) return;
        const rawStatus = parsedUrl.searchParams.get('status');
        const statusFilter = typeof rawStatus === 'string' && rawStatus.trim() ? rawStatus.trim() : null;
        const rawIncludeExpired = parsedUrl.searchParams.get('includeExpired');
        const includeExpired = rawIncludeExpired === null
          ? true
          : !['false', '0', 'no'].includes(String(rawIncludeExpired).trim().toLowerCase());
        try {
          let items = triageStore.list(authz.tenantId, {
            status: statusFilter,
            includeExpired
          });
          if (dbRepos?.triage?.listTriage) {
            const dbItems = await dbRepos.triage.listTriage(authz.tenantId, {
              ...(statusFilter ? { status: statusFilter } : {}),
              limit: 500
            }).catch(() => []);
            const byFp = new Map(items.map(it => [it.fingerprint, it]));
            const nowMs = Date.now();
            for (const row of dbItems) {
              if (!row?.fingerprint || byFp.has(row.fingerprint)) continue;
              if (!includeExpired && row.expiresAt && Date.parse(row.expiresAt) <= nowMs) continue;
              byFp.set(row.fingerprint, row);
            }
            items = Array.from(byFp.values());
          }
          sendJson(res, 200, { tenantId: authz.tenantId, items });
        } catch (err) {
          const status = err instanceof TriageValidationError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message, ...(err instanceof TriageValidationError ? { code: err.code } : {}) });
        }
        return;
      }

      if (method === 'POST') {
        const body = await parseJsonBody(req, res);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        for (const k of Object.getOwnPropertyNames(body)) {
          if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
            sendJson(res, 400, { error: `Rejected payload containing forbidden key "${k}"`, code: 'UNSAFE_TRIAGE_PAYLOAD' });
            return;
          }
        }
        const rawBodyTenant = body.tenantId !== undefined && body.tenantId !== null ? body.tenantId : undefined;
        const requestedTenant = rawBodyTenant !== undefined
          ? rawBodyTenant
          : (parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default'));
        const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
        if (!authz) return;
        try {
          const item = triageStore.upsert({
            tenantId: authz.tenantId,
            fingerprint: body.fingerprint,
            finding: body.finding,
            status: body.status,
            reason: body.reason,
            expiresAt: body.expiresAt,
            checkId: body.checkId,
            target: body.target,
            title: body.title,
            updatedBy: authz.principal?.email || authz.principal?.userId || authz.principal?.keyId || 'local-operator'
          });
          if (dbRepos?.triage?.upsertTriage) {
            await ensureDbTenant(dbRepos, authz.tenantId);
            await dbRepos.triage.upsertTriage({
              tenantId: authz.tenantId,
              fingerprint: item.fingerprint,
              status: item.status,
              reason: item.reason || '',
              expiresAt: item.expiresAt || null,
              checkId: item.checkId || null,
              target: item.target || null,
              title: item.title || null,
              updatedBy: item.updatedBy || null
            });
          }
          if (authStore) {
            authStore.recordAudit({
              tenantId: authz.tenantId,
              actorId: authz.principal?.userId || authz.principal?.keyId || null,
              actorRole: authz.principal?.role || null,
              action: 'triage.upserted',
              resource: `triage:${item.fingerprint}`,
              outcome: 'allowed',
              statusCode: 200,
              details: {
                status: item.status,
                expiresAt: item.expiresAt
              }
            });
          }
          sendJson(res, 200, { tenantId: authz.tenantId, item });
        } catch (err) {
          const status = err instanceof TriageValidationError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message, ...(err instanceof TriageValidationError ? { code: err.code } : {}) });
        }
        return;
      }

      if (method === 'DELETE') {
        const body = await parseOptionalJsonBody(req, res);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        const rawBodyTenant = body.tenantId !== undefined && body.tenantId !== null ? body.tenantId : undefined;
        const requestedTenant = rawBodyTenant !== undefined
          ? rawBodyTenant
          : (parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default'));
        const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
        if (!authz) return;
        const fp = typeof body.fingerprint === 'string' && body.fingerprint.trim()
          ? body.fingerprint.trim()
          : (parsedUrl.searchParams.get('fingerprint') || '').trim();
        if (!fp) {
          sendJson(res, 400, { error: 'fingerprint is required' });
          return;
        }
        try {
          let deleted = triageStore.delete(authz.tenantId, fp);
          if (dbRepos?.triage?.deleteTriage) {
            const dbDeleted = await dbRepos.triage.deleteTriage(authz.tenantId, fp);
            deleted = deleted || dbDeleted;
          }
          if (authStore) {
            authStore.recordAudit({
              tenantId: authz.tenantId,
              actorId: authz.principal?.userId || authz.principal?.keyId || null,
              actorRole: authz.principal?.role || null,
              action: 'triage.deleted',
              resource: `triage:${fp}`,
              outcome: 'allowed',
              statusCode: 200,
              details: { deleted }
            });
          }
          sendJson(res, 200, { deleted, fingerprint: fp });
        } catch (err) {
          const status = err instanceof TriageValidationError ? err.statusCode : 400;
          sendJson(res, status, { error: err.message, ...(err instanceof TriageValidationError ? { code: err.code } : {}) });
        }
        return;
      }
    }

    if (method === 'POST' && pathname === '/api/ci/diff') {
      const body = await parseJsonBody(req, res, 2 * 1024 * 1024);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const rawBodyTenant = body.tenantId !== undefined && body.tenantId !== null ? body.tenantId : undefined;
      const requestedTenant = rawBodyTenant !== undefined
        ? rawBodyTenant
        : (parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default'));
      const authz = requirePrincipalAuthz(req, res, 'scans:read', requestedTenant);
      if (!authz) return;
      // SECURITY: Never load filesystem paths over HTTP
      if (typeof body.baselineFindings === 'string' || typeof body.currentFindings === 'string') {
        sendJson(res, 400, { error: 'Filesystem paths are not accepted over HTTP; pass inline findings arrays or report objects' });
        return;
      }
      if (body.triageRecords !== undefined && authEnabled) {
        const writeAuthz = requirePrincipalAuthz(req, res, 'scans:write', authz.tenantId);
        if (!writeAuthz) return;
      }
      try {
        const includeSuspicious = body.includeSuspicious !== undefined ? Boolean(body.includeSuspicious) : true;
        const triageRecords = body.triageRecords !== undefined
          ? validateInlineTriageRecords(body.triageRecords, authz.tenantId)
          : triageStore.list(authz.tenantId);
        const diff = diffScanAgainstBaseline(body.currentFindings ?? [], body.baselineFindings ?? [], {
          includeSuspicious,
          triageRecords,
          tenantId: authz.tenantId
        });
        const gate = evaluateCiGate(diff, {
          failOnNew: body.failOnNew ?? 'high',
          ...(body.failOnTotal !== undefined ? { failOnTotal: body.failOnTotal } : {}),
          includeSuspicious: Boolean(body.includeSuspicious),
          triageRecords,
          tenantId: authz.tenantId
        });
        const prCommentMarkdown = formatPrCommentMarkdown(diff, gate, {
          triageRecords,
          tenantId: authz.tenantId
        });
        let verifyFixPlan = null;
        if (diff.newFindings.length > 0) {
          try {
            verifyFixPlan = buildVerifyFixPlan(diff.newFindings);
          } catch {}
        }
        sendJson(res, 200, {
          ...gate,
          diff,
          gate,
          prCommentMarkdown,
          verifyFixPlan
        });
      } catch (err) {
        const status = (err instanceof CiGateError || err instanceof TriageValidationError || err instanceof AuthRbacError)
          ? err.statusCode
          : (Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400);
        sendJson(res, status, {
          error: err.message,
          ...(err instanceof TriageValidationError ? { code: err.code } : {})
        });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/issues/sync') {
      const authz = requirePrincipalAuthz(req, res, 'issues:sync');
      if (!authz) return;
      const body = await parseJsonBody(req, res, 2 * 1024 * 1024);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const provider = typeof body.provider === 'string' ? body.provider.trim().toLowerCase() : '';
      if (!TRACKER_PROVIDERS.includes(provider)) {
        sendJson(res, 400, { error: `Invalid provider; expected one of: ${TRACKER_PROVIDERS.join(', ')}` });
        return;
      }
      if (!body.config || typeof body.config !== 'object' || Array.isArray(body.config)) {
        sendJson(res, 400, { error: 'config object is required' });
        return;
      }
      try {
        if (!defaultAllowPrivate && Boolean(body.config.allowPrivate)) {
          sendJson(res, 403, { error: 'allowPrivate is disabled by server policy' });
          return;
        }
        const effectiveAllowPrivate = defaultAllowPrivate
          ? (body.config.allowPrivate !== undefined ? Boolean(body.config.allowPrivate) : true)
          : false;
        const trackerEndpointUrl = provider === 'jira'
          ? body.config.baseUrl
          : (body.config.apiUrl !== undefined
              ? body.config.apiUrl
              : (provider === 'linear' ? 'https://api.linear.app/graphql' : 'https://api.github.com'));
        if (typeof trackerEndpointUrl === 'string' && trackerEndpointUrl.trim()) {
          const endpointGate = evaluateAssetGate(trackerEndpointUrl.trim(), { rules: scopeRules });
          if (!endpointGate.allowed) {
            sendJson(res, 403, {
              error: redactSecretsInText(endpointGate.reason),
              code: endpointGate.code || 'TARGET_RULE_BLOCKED'
            });
            return;
          }
        }
        const adapter = createIssueTrackerAdapter(provider, {
          ...body.config,
          allowPrivate: effectiveAllowPrivate,
          scopeRules,
          ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {})
        });
        const syncResult = await reconcileFindingsWithTracker(adapter, body.findings ?? [], {
          ...(body.scannedTargets !== undefined ? { scannedTargets: body.scannedTargets } : {}),
          dryRun: body.dryRun !== undefined ? Boolean(body.dryRun) : false,
          ...(body.minSeverity !== undefined ? { minSeverity: body.minSeverity } : {}),
          ...(body.includeSuspicious !== undefined ? { includeSuspicious: Boolean(body.includeSuspicious) } : {}),
          ...(body.autoClose !== undefined ? { autoClose: Boolean(body.autoClose) } : {})
        });
        sendJson(res, 200, syncResult);
      } catch (err) {
        const status = err instanceof IssueTrackerError
          ? (err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400)
          : 400;
        sendJson(res, status, { error: redactSecretsInText(err.message) });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/easm/diff') {
      const authz = requirePrincipalAuthz(req, res, 'easm:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res, 2 * 1024 * 1024);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      if (!body.currentInventory || typeof body.currentInventory !== 'object' || Array.isArray(body.currentInventory)) {
        sendJson(res, 400, { error: 'currentInventory object is required' });
        return;
      }
      if (body.baselineInventory !== undefined && body.baselineInventory !== null && (typeof body.baselineInventory !== 'object' || Array.isArray(body.baselineInventory))) {
        sendJson(res, 400, { error: 'baselineInventory must be an object or null' });
        return;
      }
      try {
        const cleanDomain = validateRootDomain(body.domain);
        const tenantEasmDir = authEnabled ? path.join(easmHistoryDir, authz.tenantId) : easmHistoryDir;
        const baselineInv = body.baselineInventory !== undefined
          ? body.baselineInventory
          : (!useInMemory ? loadLatestEasmSnapshot(cleanDomain, { baseDir: tenantEasmDir }) : null);
        const diff = diffAssetInventories({ ...body.currentInventory, domain: cleanDomain }, baselineInv);
        sendJson(res, 200, diff);
      } catch (err) {
        const status = err instanceof EasmError ? err.statusCode : 400;
        sendJson(res, status, { error: err.message, ...(err.code ? { code: err.code } : {}) });
      }
      return;
    }

    if ((method === 'GET' || method === 'POST') && pathname === '/api/reports/executive') {
      let body = {};
      if (method === 'POST') {
        body = await parseOptionalJsonBody(req, res, 5 * 1024 * 1024);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        if (body.scanHistory !== undefined && !Array.isArray(body.scanHistory)) {
          sendJson(res, 400, { error: 'scanHistory must be an array' });
          return;
        }
      }
      const rawBodyTenant = body.tenantId !== undefined && body.tenantId !== null ? body.tenantId : undefined;
      const requestedTenant = rawBodyTenant !== undefined
        ? rawBodyTenant
        : (parsedUrl.searchParams.get('tenantId') ?? (authEnabled ? req.auth.principal.tenantId : 'default'));
      const authz = requirePrincipalAuthz(req, res, 'reports:read', requestedTenant);
      if (!authz) return;
      if (method === 'POST' && body.triageRecords !== undefined && authEnabled) {
        const writeAuthz = requirePrincipalAuthz(req, res, 'scans:write', authz.tenantId);
        if (!writeAuthz) return;
      }
      try {
        const scanHistory = Array.isArray(body.scanHistory)
          ? body.scanHistory
          : collectServerScanHistory(historyDir, useInMemory, jobs, {
              tenantId: authz.tenantId,
              authEnabled
            });
        const triageRecords = (method === 'POST' && body.triageRecords !== undefined)
          ? validateInlineTriageRecords(body.triageRecords, authz.tenantId)
          : triageStore.list(authz.tenantId);
        const metrics = computeExecutiveMetrics(scanHistory, {
          ...(body.slaDays && typeof body.slaDays === 'object' ? { slaDays: body.slaDays } : {}),
          triageRecords,
          tenantId: authz.tenantId
        });
        const format = (parsedUrl.searchParams.get('format') || body.format || 'json').toLowerCase().trim();
        if (format === 'html') {
          const html = renderExecutiveHtmlReport(metrics, {
            ...(typeof body.orgName === 'string' && body.orgName.trim() ? { orgName: body.orgName.trim() } : {}),
            ...(typeof body.title === 'string' && body.title.trim() ? { title: body.title.trim() } : {}),
            triageRecords
          });
          const buf = Buffer.from(html, 'utf8');
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': buf.length
          });
          res.end(buf);
          return;
        }
        sendJson(res, 200, metrics);
      } catch (err) {
        const status = (err instanceof TriageValidationError || err instanceof AuthRbacError)
          ? err.statusCode
          : (Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400);
        sendJson(res, status, {
          error: err.message,
          ...(err instanceof TriageValidationError ? { code: err.code } : {})
        });
      }
      return;
    }

    // ── API: GET /api/meta ───────────────────────────────────────────────────
    if (method === 'GET' && pathname === '/api/meta') {
      try {
        const scanners = await getScanners();
        const checks = scanners.map(s => ({
          id: s.name,
          tags: s.tags,
          meta: s.meta || getCheckInfo(s.name)
        }));
        const categorySet = new Set();
        for (const c of checks) {
          if (c.meta?.category) categorySet.add(c.meta.category);
        }
        const categories = Array.from(categorySet).sort((a, b) => a.localeCompare(b));
        let cveCoverageSummary = null;
        try {
          const audit = await auditCveCoverage({ scanners });
          cveCoverageSummary = summarizeCveAudit(audit);
        } catch {}

        sendJson(res, 200, {
          version: '2.2.0',
          platformVersion: '2.8.0',
          oastModes: [...OAST_SCAN_MODES],
          totalChecks: checks.length,
          categories,
          cveCoverageSummary,
          cveDbProviders: Object.values(CVE_DB_PROVIDERS),
          allowPrivate: defaultAllowPrivate,
          presets: PRESETS,
          profiles: PROFILES,
          deviceCategories: DEVICE_CATEGORIES,
          ai: llmPool.getPoolStatus(),
          checks
        });
      } catch (err) {
        sendJson(res, 500, { error: `Failed to load metadata: ${err.message}` });
      }
      return;
    }

    // ── API: GET /api/cves/coverage, POST /api/cves/audit & POST /api/cves/confirm-db ─
    if (method === 'GET' && pathname === '/api/cves/coverage') {
      try {
        const techParam = parsedUrl.searchParams.get('tech') || '';
        const techTags = techParam
          .split(',')
          .map(s => s.trim())
          .filter(Boolean);
        const feedParam = (parsedUrl.searchParams.get('feed') || '').toLowerCase().trim();
        const providerParam = (parsedUrl.searchParams.get('provider') || parsedUrl.searchParams.get('db') || '').trim();
        const dbUrlParam = (parsedUrl.searchParams.get('dbUrl') || parsedUrl.searchParams.get('feedUrl') || '').trim();
        const packagesParam = (parsedUrl.searchParams.get('packages') || parsedUrl.searchParams.get('pkg') || '').trim();
        const overrideBlackoutParam = (parsedUrl.searchParams.get('overrideBlackout') || '').toLowerCase().trim();
        const overrideBlackout = overrideBlackoutParam === '1' || overrideBlackoutParam === 'true' || overrideBlackoutParam === 'yes';

        const includeFeed =
          feedParam === '1' ||
          feedParam === 'true' ||
          feedParam === 'yes' ||
          Boolean(providerParam || dbUrlParam);
        const willFetchExternalFeed = includeFeed || Boolean(providerParam) || Boolean(dbUrlParam);

        const feedGuard = await guardCveFeedExecution(req, res, {
          requiresCveSync: willFetchExternalFeed,
          willFetchExternalFeed,
          rawUrl: dbUrlParam,
          provider: providerParam,
          overrideBlackout,
          action: 'cves:coverage'
        });
        if (!feedGuard.ok) return;
        const audit = await auditCveCoverage({
          techTags,
          ...(packagesParam ? { packages: packagesParam } : {}),
          ...(providerParam ? { provider: providerParam } : {}),
          includeFeed,
          allowPrivate: defaultAllowPrivate,
          ...(scopeRules.length ? { scopeRules } : {}),
          ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
          ...(feedGuard.hasCustomUrl
            ? {
                feedUrl: feedGuard.feedUrl,
                ...(feedGuard.deploymentGuardCheck ? { deploymentGuardCheck: feedGuard.deploymentGuardCheck } : {})
              }
            : (options.cveFeedUrl ? { feedUrl: options.cveFeedUrl } : {})),
          ...(options.fetcher ? { fetchImpl: options.fetcher } : {})
        });
        sendJson(res, 200, audit);
      } catch (err) {
        sendJson(res, 500, { error: `Failed to audit CVE coverage: ${err.message}` });
      }
      return;
    }

    if (method === 'POST' && (pathname === '/api/cves/audit' || pathname === '/api/cves/confirm-db')) {
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      if (body.advisories !== undefined && body.advisories !== null && !Array.isArray(body.advisories)) {
        sendJson(res, 400, { error: 'advisories must be an array' });
        return;
      }
      const isConfirmRoute = pathname === '/api/cves/confirm-db';
      if (
        body.techTags !== undefined &&
        body.techTags !== null &&
        !Array.isArray(body.techTags) &&
        !(isConfirmRoute && typeof body.techTags === 'string')
      ) {
        sendJson(res, 400, { error: 'techTags must be an array' });
        return;
      }
      if (
        (body.dbUrl !== undefined && body.dbUrl !== null && typeof body.dbUrl !== 'string') ||
        (body.feedUrl !== undefined && body.feedUrl !== null && typeof body.feedUrl !== 'string')
      ) {
        sendJson(res, 400, { error: 'dbUrl/feedUrl must be a URL string' });
        return;
      }
      try {
        const rawProvider = body.provider ?? body.dbProvider ?? null;
        const provider = typeof rawProvider === 'string'
          ? rawProvider.trim()
          : (rawProvider !== null && rawProvider !== undefined ? String(rawProvider).trim() : '');
        const callerDbUrl = (typeof body.dbUrl === 'string' && body.dbUrl.trim())
          ? body.dbUrl.trim()
          : (typeof body.feedUrl === 'string' && body.feedUrl.trim() ? body.feedUrl.trim() : '');
        const hasConfiguredFeedUrl = Boolean(callerDbUrl || options.cveFeedUrl);
        const includeFeed = body.includeFeed !== undefined
          ? Boolean(body.includeFeed)
          : Boolean(isConfirmRoute && (provider || hasConfiguredFeedUrl));
        const willFetchExternalFeed = includeFeed || Boolean(provider) || Boolean(callerDbUrl);
        const requiresCveSync = isConfirmRoute || willFetchExternalFeed;

        const feedGuard = await guardCveFeedExecution(req, res, {
          requiresCveSync,
          willFetchExternalFeed,
          rawUrl: callerDbUrl,
          provider,
          overrideBlackout: body.overrideBlackout === true,
          action: isConfirmRoute ? 'cves:confirm-db' : 'cves:audit'
        });
        if (!feedGuard.ok) return;

        const dbUrl = feedGuard.hasCustomUrl ? feedGuard.feedUrl : (options.cveFeedUrl || null);
        const auditFn = isConfirmRoute ? confirmCveDatabaseCoverage : auditCveCoverage;
        const audit = await auditFn({
          advisories: body.advisories ?? null,
          externalPayload: body.externalPayload ?? null,
          techTags: body.techTags ?? [],
          packages: body.packages ?? [],
          ...(provider ? { provider } : {}),
          includeFeed,
          allowPrivate: defaultAllowPrivate,
          ...(scopeRules.length ? { scopeRules } : {}),
          ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
          ...(dbUrl ? { feedUrl: dbUrl } : {}),
          ...(feedGuard.deploymentGuardCheck ? { deploymentGuardCheck: feedGuard.deploymentGuardCheck } : {}),
          ...(options.fetcher ? { fetchImpl: options.fetcher } : {})
        });
        sendJson(res, 200, audit);
      } catch (err) {
        const status = err instanceof CveCatalogError || err.name === 'CveCatalogError' ? 400 : 500;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    // ── API: GET /api/cves/db-sync, PUT|POST /api/cves/db-sync/schedule & POST /api/cves/db-sync/run ─
    if (method === 'GET' && pathname === '/api/cves/db-sync') {
      sendJson(res, 200, {
        state: cveDbSyncState,
        inFlight: cveDbSyncInFlight,
        providers: Object.values(CVE_DB_PROVIDERS),
        intervals: CVE_SYNC_INTERVAL_MINUTES
      });
      return;
    }

    if ((method === 'PUT' || method === 'POST') && pathname === '/api/cves/db-sync/schedule') {
      const authz = requirePrincipalAuthz(req, res, 'cves:sync');
      if (!authz) return;
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const rawSched = body.schedule && typeof body.schedule === 'object' && !Array.isArray(body.schedule)
        ? body.schedule
        : body;
      const rawDbUrl = typeof rawSched.dbUrl === 'string' && rawSched.dbUrl.trim()
        ? rawSched.dbUrl.trim()
        : (typeof rawSched.feedUrl === 'string' && rawSched.feedUrl.trim() ? rawSched.feedUrl.trim() : null);
      const rawSchedProv = typeof rawSched.provider === 'string' ? rawSched.provider.trim() : '';
      let validatedDbUrl = (rawSched.dbUrl !== undefined || rawSched.feedUrl !== undefined)
        ? null
        : cveDbSyncState.schedule?.dbUrl;
      if (rawDbUrl || /^https?:\/\//i.test(rawSchedProv)) {
        const feedGuard = await validateCallerCveFeedUrl(req, res, {
          rawUrl: rawDbUrl || '',
          provider: rawSchedProv,
          overrideBlackout: body.overrideBlackout === true || rawSched.overrideBlackout === true,
          checkBlackout: true,
          action: 'cves:db-sync:schedule'
        });
        if (!feedGuard.ok) return;
        validatedDbUrl = feedGuard.feedUrl;
      }

      cveDbSyncState = normalizeCveDbSyncState(
        {
          schedule: {
            ...rawSched,
            ...((rawSched.dbUrl !== undefined || rawSched.feedUrl !== undefined || /^https?:\/\//i.test(rawSchedProv))
              ? { dbUrl: validatedDbUrl }
              : {})
          }
        },
        cveDbSyncState
      );
      if (!useInMemory) {
        savePersistedCveDbSyncState(historyDir, cveDbSyncState);
      }
      sendJson(res, 200, { state: cveDbSyncState });
      return;
    }

    if (method === 'POST' && pathname === '/api/cves/db-sync/run') {
      const authz = requirePrincipalAuthz(req, res, 'cves:sync');
      if (!authz) return;
      if (cveDbSyncInFlight) {
        sendJson(res, 429, { error: 'A CVE database sync comparison is already in progress' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      if (body.advisories !== undefined && body.advisories !== null && !Array.isArray(body.advisories)) {
        sendJson(res, 400, { error: 'advisories must be an array' });
        return;
      }
      if (cveDbSyncInFlight) {
        sendJson(res, 429, { error: 'A CVE database sync comparison is already in progress' });
        return;
      }

      if (body.schedule && typeof body.schedule === 'object' && !Array.isArray(body.schedule)) {
        const schedDbUrl = typeof body.schedule.dbUrl === 'string' && body.schedule.dbUrl.trim()
          ? body.schedule.dbUrl.trim()
          : (typeof body.schedule.feedUrl === 'string' && body.schedule.feedUrl.trim() ? body.schedule.feedUrl.trim() : '');
        const schedProv = typeof body.schedule.provider === 'string' ? body.schedule.provider.trim() : '';
        if (schedDbUrl || /^https?:\/\//i.test(schedProv)) {
          const schedFeedGuard = await validateCallerCveFeedUrl(req, res, {
            rawUrl: schedDbUrl,
            provider: schedProv,
            overrideBlackout: body.overrideBlackout === true || body.schedule.overrideBlackout === true,
            checkBlackout: true,
            action: 'cves:db-sync:run'
          });
          if (!schedFeedGuard.ok) return;
          body.schedule.dbUrl = schedFeedGuard.feedUrl;
        }
        cveDbSyncState = normalizeCveDbSyncState({ schedule: body.schedule }, cveDbSyncState);
      }

      const provider = String(body.provider || body.dbProvider || cveDbSyncState.schedule?.provider || 'osv').trim();
      const techTags = body.techTags !== undefined && body.techTags !== null
        ? (Array.isArray(body.techTags)
            ? body.techTags
            : String(body.techTags).split(',').map(s => s.trim()).filter(Boolean))
        : (cveDbSyncState.schedule?.techTags || []);
      const packages = body.packages !== undefined && body.packages !== null
        ? body.packages
        : (cveDbSyncState.schedule?.packages || '');

      const includeFeed = body.includeFeed !== undefined ? Boolean(body.includeFeed) : true;
      const explicitDbUrl = typeof (body.dbUrl ?? body.feedUrl) === 'string'
        ? String(body.dbUrl ?? body.feedUrl).trim()
        : '';
      const candidateFeedUrl = explicitDbUrl || (includeFeed ? (cveDbSyncState.schedule?.dbUrl || '') : '');
      const feedGuard = await validateCallerCveFeedUrl(req, res, {
        rawUrl: candidateFeedUrl,
        provider,
        overrideBlackout: body.overrideBlackout === true,
        checkBlackout: true,
        action: 'cves:db-sync:run'
      });
      if (!feedGuard.ok) return;

      const dbUrl = feedGuard.hasCustomUrl
        ? feedGuard.feedUrl
        : (cveDbSyncState.schedule?.dbUrl || options.cveFeedUrl || null);

      cveDbSyncInFlight = true;
      try {
        const { comparison, audit } = await runCveDbComparisonCheck({
          provider,
          techTags,
          packages,
          dbUrl,
          advisories: body.advisories ?? null,
          externalPayload: body.externalPayload ?? null,
          includeFeed,
          allowPrivate: defaultAllowPrivate,
          ...(scopeRules.length ? { scopeRules } : {}),
          ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
          ...(feedGuard.deploymentGuardCheck ? { deploymentGuardCheck: feedGuard.deploymentGuardCheck } : {}),
          ...(options.fetcher ? { fetchImpl: options.fetcher } : {}),
          trigger: 'manual'
        });

        cveDbSyncState.lastComparison = comparison;
        cveDbSyncState.schedule.lastTriggeredAt = comparison.comparedAt;
        if (cveDbSyncState.schedule.enabled) {
          cveDbSyncState.schedule.nextRunAt = computeNextCveSyncRunAt(cveDbSyncState.schedule, new Date());
        }
        cveDbSyncState.updatedAt = new Date().toISOString();
        if (!useInMemory) {
          savePersistedCveDbSyncState(historyDir, cveDbSyncState);
        }

        sendJson(res, 200, {
          state: cveDbSyncState,
          comparison,
          audit
        });
      } catch (err) {
        const status = err instanceof CveCatalogError || err.name === 'CveCatalogError' ? 400 : 500;
        sendJson(res, status, { error: err.message });
      } finally {
        cveDbSyncInFlight = false;
      }
      return;
    }

    // ── API: GET /api/cves/labs & POST /api/cves/labs/run ────────────────────
    if (method === 'GET' && pathname === '/api/cves/labs') {
      try {
        sendJson(res, 200, {
          labs: listCveLabs(),
          marketComparison: buildMarketComparisonMatrix()
        });
      } catch (err) {
        const status = (err instanceof CveLabError || err?.name === 'CveLabError')
          ? (Number.isInteger(err.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400)
          : 500;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/cves/labs/run') {
      if (cveLabBenchmarkInFlight) {
        sendJson(res, 429, { error: 'A CVE lab benchmark is already in progress. Please wait for it to complete.' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      if (
        body.cveIds !== undefined &&
        body.cveIds !== null &&
        typeof body.cveIds !== 'string' &&
        !Array.isArray(body.cveIds)
      ) {
        sendJson(res, 400, { error: 'cveIds must be an array or comma-separated string' });
        return;
      }
      if (cveLabBenchmarkInFlight) {
        sendJson(res, 429, { error: 'A CVE lab benchmark is already in progress. Please wait for it to complete.' });
        return;
      }
      cveLabBenchmarkInFlight = true;
      try {
        const report = await runCveLabBenchmark({
          cveIds: body.cveIds ?? null,
          mode: body.mode || 'emulated'
        });
        sendJson(res, 200, report);
      } catch (err) {
        const status = (err instanceof CveLabError || err?.name === 'CveLabError')
          ? (Number.isInteger(err.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400)
          : 500;
        sendJson(res, status, { error: err.message });
      } finally {
        cveLabBenchmarkInFlight = false;
      }
      return;
    }

    // ── API: POST /api/cves/labs/scaffold ────────────────────────────────────
    if (method === 'POST' && pathname === '/api/cves/labs/scaffold') {
      const authz = requirePrincipalAuthz(req, res, 'scaffold:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      try {
        // SECURITY: Always enforce DEFAULT_LABS_DIR; never accept untrusted labsDir from HTTP body
        const created = scaffoldCveLab(body.cveId, {
          ...(body.title ? { title: body.title } : {}),
          ...(body.ecosystem ? { ecosystem: body.ecosystem } : {}),
          ...(body.checkId ? { checkId: body.checkId } : {}),
          ...(body.profile ? { profile: body.profile } : {}),
          ...(body.cwe ? { cwe: body.cwe } : {}),
          ...(body.cvssScore !== undefined ? { cvssScore: body.cvssScore } : {}),
          ...(body.defaultPort !== undefined ? { defaultPort: body.defaultPort } : {}),
          overwrite: false,
          labsDir: DEFAULT_LABS_DIR
        });
        sendJson(res, 201, created);
      } catch (err) {
        const status = (err instanceof CveLabError || err?.name === 'CveLabError')
          ? (Number.isInteger(err.statusCode) && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 400)
          : 500;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    // ── API: GET /api/system/pc-audit ────────────────────────────────────────
    if (method === 'GET' && pathname === '/api/system/pc-audit') {
      const authz = requirePrincipalAuthz(req, res, 'system:pc-audit');
      if (!authz) return;
      if (pcLocalAuditInFlight) {
        sendJson(res, 429, { error: 'A local PC security audit is already in progress.' });
        return;
      }
      pcLocalAuditInFlight = true;
      try {
        const report = await runLocalPcAudit();
        sendJson(res, 200, report);
      } catch (err) {
        sendJson(res, 500, { error: `Local PC audit failed: ${err.message}` });
      } finally {
        pcLocalAuditInFlight = false;
      }
      return;
    }

    // ── API: POST /api/templates/run ─────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/templates/run') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      if (!(await checkEndpointRateLimit(req, res, 'scan', null, authz.tenantId, pathname))) {
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      if (!body.template || (typeof body.template !== 'string' && typeof body.template !== 'object')) {
        sendJson(res, 400, { error: 'template (YAML/JSON string or object) is required' });
        return;
      }
      const blackoutGate = enforceScanBlackoutPolicy({
        principal: authz.principal,
        overrideBlackout: body.overrideBlackout === true,
        tenantId: authz.tenantId,
        resource: 'templates:run'
      });
      if (!blackoutGate.ok) {
        sendJson(res, blackoutGate.status, blackoutGate.payload);
        return;
      }
      const rawTargetUrl = body.targetUrl ?? body.target ?? '';
      const effectiveAllowPrivate =
        body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
      const gated = validateAndGateUrl(rawTargetUrl, {
        allowPrivate: effectiveAllowPrivate,
        scopeRules
      });
      if (!gated.ok) {
        sendJson(res, gated.status, gated.payload);
        return;
      }

      const tplDnsCheck = await prevalidateResolvedTarget(gated.url, {
        allowPrivate: effectiveAllowPrivate,
        scopeRules,
        dnsResolver: agentDnsResolver
      });
      if (!tplDnsCheck.ok) {
        sendJson(res, tplDnsCheck.status, tplDnsCheck.payload);
        return;
      }
      const tplResolvedIps = new Map();
      if (Array.isArray(tplDnsCheck.preDns?.resolvedIps)) {
        tplResolvedIps.set(gated.url, tplDnsCheck.preDns.resolvedIps);
      }
      try {
        await enforceScanDeploymentGuardrails(
          buildScanGuardContext({
            tenantId: authz.tenantId,
            principal: authz.principal,
            targets: [gated.url],
            resolvedIpsByTarget: tplResolvedIps,
            allowPrivate: effectiveAllowPrivate
          })
        );
      } catch (guardErr) {
        const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
        sendJson(res, status, { error: guardErr.message, ...(guardErr?.code ? { code: guardErr.code } : {}) });
        return;
      }

      const tplDeploymentGuard = createDeploymentHopGuard({
        authz,
        allowPrivate: effectiveAllowPrivate,
        action: 'templates:run'
      });
      const governedFetch = createGovernedFetch({
        ...(scopeRules.length ? { scopeRules } : {}),
        ...(agentDnsResolver ? { dnsResolver: agentDnsResolver } : {}),
        ...(tplDeploymentGuard ? { deploymentGuardCheck: tplDeploymentGuard } : {}),
        ...(options.fetcher ? { fetcher: options.fetcher } : {}),
        enforceDnsValidation: true,
        allowPrivate: effectiveAllowPrivate,
        retries: 0,
        timeout: 10000
      });

      try {
        const trackedFetch = createTrackedFetch(governedFetch);
        const rawFinding = await runDeclarativeTemplate(body.template, gated.url, trackedFetch, {
          allowPrivate: effectiveAllowPrivate
        });
        const finding = enrichEngine.enrichFinding(rawFinding, {
          allowPrivate: effectiveAllowPrivate,
          capturedTraces: trackedFetch.getTraces()
        });
        sendJson(res, 200, { finding });
      } catch (err) {
        const isValidationErr =
          err instanceof TemplateValidationError || err?.name === 'TemplateValidationError';
        const isGovErr = Boolean(
          err?.isGovernanceBlock ||
          err?.code === 'SSRF_POLICY_BLOCKED' ||
          err?.code === 'TARGET_RULE_BLOCKED' ||
          err?.code === 'DNS_REBIND_OR_PRIVATE_IP'
        );
        const status = isValidationErr ? 400 : isGovErr ? 403 : 400;
        sendJson(res, status, { error: err.message });
      } finally {
        try {
          governedFetch.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: POST /api/fingerprint ───────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/fingerprint') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const { target, auth = null, timeout = 10000, deviceMode = false, deviceCategory = 'all' } = body;
      const parsedCat = parseValidatedDeviceCategory(deviceCategory);
      if (!parsedCat.valid) {
        sendJson(res, 400, { error: parsedCat.error });
        return;
      }
      const effectiveDeviceMode = Boolean(deviceMode) || parsedCat.category !== 'all';
      const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
      const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
      const fetchTimeout = Math.max(1000, Math.min(Number(timeout) || 10000, 60000));
      const rawInputs = typeof target === 'string' && normalizeTargetInput(target) ? [target] : [];
      if (!(await enforceOutboundRouteGuardrails(req, res, {
        authz,
        targets: rawInputs,
        allowPrivate,
        overrideBlackout: body.overrideBlackout === true,
        action: 'fingerprint'
      }))) {
        return;
      }
      const bareResolved = await resolveBareIpTargets(rawInputs, {
        allowPrivate,
        ...(scopeRules.length ? { scopeRules } : {}),
        ...(options.fetcher ? { fetcher: options.fetcher } : {}),
        ...(typeof options.tcpProbe === 'function' ? { tcpProbe: options.tcpProbe } : {}),
        timeoutMs: Math.min(fetchTimeout, 3500),
        ...(dnsResolver ? { dnsResolver } : {})
      });
      const validation = validateTargets(bareResolved.targets, { allowPrivate });
      if (!validation.valid) {
        sendJson(res, 400, {
          error: validation.errors.join('; '),
          errors: validation.errors
        });
        return;
      }

      const targetUrl = validation.targets[0];
      const targetPinStore = new TargetPinStore({ allowPrivate });
      const resolvedIpsByTarget = new Map();
      for (const candidateUrl of validation.targets) {
        const gate = evaluateAssetGate(candidateUrl, { rules: scopeRules });
        if (!gate.allowed) {
          sendJson(res, 403, { error: gate.reason, code: gate.code || 'TARGET_RULE_BLOCKED' });
          return;
        }
        const preDns = await resolveAndValidateTarget(candidateUrl, {
          resolver: dnsResolver,
          targetPinStore,
          allowPrivate
        });
        if (!preDns.valid && preDns.code === 'DNS_REBIND_OR_PRIVATE_IP') {
          sendJson(res, 403, { error: preDns.reason, code: preDns.code });
          return;
        }
        if (Array.isArray(preDns.resolvedIps) && preDns.resolvedIps.length > 0) {
          resolvedIpsByTarget.set(candidateUrl, preDns.resolvedIps);
        }
      }
      if (!(await enforceOutboundRouteGuardrails(req, res, {
        authz,
        targets: validation.targets,
        resolvedIpsByTarget,
        allowPrivate,
        checkBlackout: false,
        action: 'fingerprint'
      }))) {
        return;
      }

      const authHeaders = auth ? { Authorization: String(auth).trim() } : {};
      const fpDeploymentGuard = createDeploymentHopGuard({
        authz,
        allowPrivate,
        action: 'fingerprint'
      });
      const governedFetch = createGovernedFetch({
        ...(scopeRules.length ? { scopeRules } : {}),
        ...(dnsResolver ? { dnsResolver } : {}),
        ...(fpDeploymentGuard ? { deploymentGuardCheck: fpDeploymentGuard } : {}),
        ...(options.fetcher ? { fetcher: options.fetcher } : {}),
        enforceDnsValidation: true,
        allowPrivate,
        targetPinStore,
        retries: 2,
        timeout: fetchTimeout
      });
      const fetchWithRetry = (url, opts = {}, ...rest) => {
        const safeOpts = opts && typeof opts === 'object' ? opts : {};
        return governedFetch(
          url,
          {
            ...safeOpts,
            headers: { ...authHeaders, ...(safeOpts.headers || {}) }
          },
          ...rest
        );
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
        const fp = await fingerprint(targetUrl, fetchWithRetry, {
          deviceMode: effectiveDeviceMode,
          deviceCategory: parsedCat.category,
          allowPrivate,
          ...(typeof options.tcpProbe === 'function' ? { tcpProbe: options.tcpProbe } : {}),
          ...(typeof options.portProbe === 'function' ? { portProbe: options.portProbe } : {}),
          ...(typeof options.rtspProbe === 'function' ? { rtspProbe: options.rtspProbe } : {}),
          ...(typeof options.udpProbe === 'function' ? { udpProbe: options.udpProbe } : {}),
          ...(typeof options.tlsProbe === 'function' ? { tlsProbe: options.tlsProbe } : {}),
          ...(options.multiPort !== undefined ? { multiPort: options.multiPort } : {}),
        });
        if (fp.runtimeSca) {
          fp.runtimeSca = sanitizeRuntimeSca(fp.runtimeSca);
        }
        const scanners = await getScanners();
        const isDeviceBasePortClosed = Boolean(
          fp.deviceInfo?.basePortClosed &&
          (fp.deviceInfo?.detected || effectiveDeviceMode)
        );
        const selectionProfile = isDeviceBasePortClosed
          ? (fp.recommendedProfile || 'device')
          : (effectiveDeviceMode ? 'device' : 'smart');
        const selection = selectScannersForStack(scanners, { profile: selectionProfile, fp });
        if (
          isDeviceBasePortClosed &&
          !fp.deviceInfo?.activeHttpOrigin &&
          !fp.deviceInfo?.activeHttpsOrigin
        ) {
          const skippedHttpChecks = selection.activeScanners.filter(s => s.name !== 'device-security');
          if (skippedHttpChecks.length > 0) {
            selection.activeScanners = selection.activeScanners.filter(s => s.name === 'device-security');
            selection.skippedScanners = [...selection.skippedScanners, ...skippedHttpChecks];
          }
        }

        sendJson(res, 200, {
          target: targetUrl,
          targets: validation.targets,
          fingerprint: fp,
          runtimeSca: fp.runtimeSca || null,
          deviceInfo: fp.deviceInfo || null,
          recommendedProfile: fp.recommendedProfile || 'smart',
          activeChecksCount: selection.activeScanners.length,
          skippedChecksCount: selection.skippedScanners.length,
          activeChecks: selection.activeScanners.map(s => ({
            id: s.name,
            title: s.meta?.title || s.name,
            category: s.meta?.category || 'General'
          })),
          skippedChecks: selection.skippedScanners.map(s => ({
            id: s.name,
            title: s.meta?.title || s.name,
            tags: s.tags
          }))
        });
      } catch (err) {
        sendJson(res, 500, { error: `Fingerprint failed: ${err.message}` });
      } finally {
        try {
          governedFetch.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: POST /api/real-ip ───────────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/real-ip') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const rawTarget = typeof body.target === 'string' ? body.target.trim() : '';
      if (!rawTarget) {
        sendJson(res, 400, { error: 'Target URL or domain is required.' });
        return;
      }

      const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
      const normalizedTarget = typeof body.target === 'string' ? normalizeTargetInput(body.target) : '';
      if (!normalizedTarget) {
        sendJson(res, 400, { error: 'Target URL or domain is required.' });
        return;
      }
      if (!(await enforceOutboundRouteGuardrails(req, res, {
        authz,
        targets: [normalizedTarget],
        allowPrivate,
        overrideBlackout: body.overrideBlackout === true,
        action: 'real-ip'
      }))) {
        return;
      }

      const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
      const bareResolved = await resolveBareIpTargets([body.target], {
        allowPrivate,
        ...(scopeRules.length ? { scopeRules } : {}),
        ...(options.fetcher ? { fetcher: options.fetcher } : {}),
        ...(typeof options.tcpProbe === 'function' ? { tcpProbe: options.tcpProbe } : {}),
        timeoutMs: Math.min(Math.max(1000, Number(body.timeout) || 3500), 3500),
        ...(dnsResolver ? { dnsResolver } : {})
      });
      const validation = validateTargets(bareResolved.targets, { allowPrivate });
      if (!validation.valid) {
        sendJson(res, 400, {
          error: validation.errors.join('; '),
          errors: validation.errors
        });
        return;
      }

      const targetUrl = validation.targets[0];
      const gate = evaluateAssetGate(targetUrl, { rules: scopeRules });
      if (!gate.allowed) {
        sendJson(res, 403, { error: gate.reason, code: gate.code || 'TARGET_RULE_BLOCKED' });
        return;
      }
      if (authEnabled || deployedMode || requireDomainVerification) {
        const preDnsCheck = await prevalidateResolvedTarget(targetUrl, {
          allowPrivate,
          scopeRules,
          dnsResolver
        });
        if (!preDnsCheck.ok) {
          sendJson(res, preDnsCheck.status, preDnsCheck.payload);
          return;
        }
        const resolvedIpsByTarget = new Map();
        if (Array.isArray(preDnsCheck.preDns?.resolvedIps) && preDnsCheck.preDns.resolvedIps.length > 0) {
          resolvedIpsByTarget.set(targetUrl, preDnsCheck.preDns.resolvedIps);
        }
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: [targetUrl],
          resolvedIpsByTarget,
          allowPrivate,
          checkBlackout: false,
          action: 'real-ip'
        }))) {
          return;
        }
      }

      try {
        let tenantAllowedCidrs = null;
        if (deployedMode && !hasEffectivePermission(authz?.principal, 'admin:manage')) {
          let tenantRec = null;
          if (dbRepos?.tenants?.getTenant) {
            tenantRec = await dbRepos.tenants.getTenant(authEnabled ? authz.tenantId : 'default').catch(() => null);
          }
          tenantAllowedCidrs = Array.isArray(tenantRec?.allowedCidrs) ? tenantRec.allowedCidrs : [];
        }
        const realIpDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'real-ip'
        });
        const report = await discoverWebsiteRealIp(targetUrl, {
          allowPrivate,
          rules: scopeRules,
          ...(tenantAllowedCidrs !== null ? { allowedCidrs: tenantAllowedCidrs } : {}),
          ...(realIpDeploymentGuard ? { deploymentGuardCheck: realIpDeploymentGuard } : {}),
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(options.fetcher ? { fetchFn: options.fetcher } : {}),
          verifyCandidates: body.verifyCandidates !== false,
          timeoutMs: Math.max(1000, Math.min(Number(body.timeout) || 6000, 20000))
        });
        sendJson(res, 200, report);
      } catch (err) {
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : (err.code === 'SSRF_POLICY_BLOCKED' || err.code === 'TARGET_RULE_BLOCKED' || err.code === 'PRIVATE_TARGET_FORBIDDEN' || err.code === 'CLOUD_IMDS_BLOCKED' ? 403 : 400);
        sendJson(res, status, { error: `Real IP discovery failed: ${err.message}`, code: err.code || 'REAL_IP_ERROR' });
      }
      return;
    }

    // ── API: Interactive OAST Callback Workbench (/api/oast/workbench/*) ─────
    if (method === 'GET' && pathname === '/api/oast/workbench/status') {
      const requestedTenant = authEnabled
        ? (parsedUrl.searchParams.get('tenantId') ?? undefined)
        : undefined;
      const authz = requirePrincipalAuthz(req, res, 'scans:read', requestedTenant);
      if (!authz) return;
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';
      const entry = oastWorkbenches.get(callerTenantId) || null;
      if (entry) {
        touchWorkbenchActivity(entry);
      }
      sendJson(res, 200, buildWorkbenchStatusSnapshot(entry));
      return;
    }

    if (method === 'POST' && pathname === '/api/oast/workbench/start') {
      const body = await parseJsonBody(req, res);
      if (res.headersSent) return;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = authEnabled && body.tenantId !== undefined && body.tenantId !== null
        ? body.tenantId
        : undefined;
      const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
      if (!authz) return;
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';

      let mode = 'local-http';
      if (body.mode !== undefined) {
        if (typeof body.mode !== 'string') {
          sendJson(res, 400, { error: 'Invalid mode: expected "local-http" or "local-dns-http"' });
          return;
        }
        const normMode = body.mode.trim().toLowerCase();
        if (!OAST_WORKBENCH_MODES.has(normMode)) {
          sendJson(res, 400, { error: 'Invalid mode: expected "local-http" or "local-dns-http"' });
          return;
        }
        mode = normMode;
      }

      const outcome = await runWorkbenchLifecycle(async () => {
        if (serverClosing) {
          return { statusCode: 503, payload: { error: 'Server is shutting down' } };
        }
        const existing = oastWorkbenches.get(callerTenantId);
        if (existing && existing.mode === mode && existing.provider?.running) {
          touchWorkbenchActivity(existing);
          return { statusCode: 200, payload: buildWorkbenchStatusSnapshot(existing) };
        }
        if (!existing && oastWorkbenches.size >= MAX_OAST_WORKBENCH_TENANTS) {
          return {
            statusCode: 429,
            payload: {
              error: `Maximum concurrent OAST workbench limit (${MAX_OAST_WORKBENCH_TENANTS} tenants) reached`
            }
          };
        }
        if (existing) {
          await stopWorkbenchForTenant(callerTenantId);
        }

        let entryRef = null;
        const provider = new OastProviderManager({
          mode,
          host: '127.0.0.1',
          port: 0,
          dnsHost: '127.0.0.1',
          dnsPort: 0,
          onInteraction: () => {
            if (entryRef && oastWorkbenches.get(callerTenantId) === entryRef) {
              touchWorkbenchActivity(entryRef);
            }
          }
        });

        try {
          await provider.start();
        } catch (err) {
          try {
            await provider.stop();
          } catch {}
          return {
            statusCode: 500,
            payload: { error: `Failed to start OAST workbench: ${redactSecretsInText(err.message)}` }
          };
        }

        if (serverClosing) {
          try {
            await provider.stop();
          } catch {}
          return { statusCode: 503, payload: { error: 'Server is shutting down' } };
        }

        entryRef = {
          provider,
          tenantId: callerTenantId,
          startedAt: new Date().toISOString(),
          lastActivityAt: Date.now(),
          mode,
          idleTimer: null
        };
        oastWorkbenches.set(callerTenantId, entryRef);
        touchWorkbenchActivity(entryRef);
        return { statusCode: 200, payload: buildWorkbenchStatusSnapshot(entryRef) };
      });

      if (!res.writableEnded && !res.destroyed) {
        sendJson(res, outcome.statusCode, outcome.payload);
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/oast/workbench/probe') {
      const body = await parseJsonBody(req, res);
      if (res.headersSent) return;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = authEnabled && body.tenantId !== undefined && body.tenantId !== null
        ? body.tenantId
        : undefined;
      const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
      if (!authz) return;
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';

      const checkIdRes = parseWorkbenchStringInput(body.checkId, 'checkId', 'workbench-manual');
      if (!checkIdRes.ok) {
        sendJson(res, 400, { error: checkIdRes.error });
        return;
      }
      const targetRes = parseWorkbenchStringInput(body.target, 'target', '');
      if (!targetRes.ok) {
        sendJson(res, 400, { error: targetRes.error });
        return;
      }
      const paramRes = parseWorkbenchStringInput(body.parameter, 'parameter', '');
      if (!paramRes.ok) {
        sendJson(res, 400, { error: paramRes.error });
        return;
      }

      if (serverClosing) {
        if (!res.writableEnded && !res.destroyed) {
          sendJson(res, 503, { error: 'Server is shutting down' });
        }
        return;
      }

      const entry = oastWorkbenches.get(callerTenantId);
      if (!entry || !entry.provider?.running) {
        if (!res.writableEnded && !res.destroyed) {
          sendJson(res, 409, { error: 'OAST workbench listener is not running' });
        }
        return;
      }

      touchWorkbenchActivity(entry);
      const probe = entry.provider.generateProbe({
        checkId: checkIdRes.value,
        target: targetRes.value,
        parameter: paramRes.value
      });
      if (!res.writableEnded && !res.destroyed) {
        sendJson(res, 201, {
          tokenId: probe.tokenId,
          hmacPreview: maskOastHmacSig(probe.hmacSig),
          callbackUrl: probe.callbackUrl,
          callbackPath: probe.callbackPath,
          dnsHost: probe.dnsHost,
          expiresAt: probe.expiresAt,
          ttlMs: entry.provider.tokenTtlMs,
          status: buildWorkbenchStatusSnapshot(entry)
        });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/oast/workbench/self-test') {
      const body = await parseJsonBody(req, res);
      if (res.headersSent) return;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = authEnabled && body.tenantId !== undefined && body.tenantId !== null
        ? body.tenantId
        : undefined;
      const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
      if (!authz) return;
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';

      for (const disallowedKey of ['url', 'callbackUrl', 'httpUrl', 'targetUrl', 'endpoint', 'host', 'port']) {
        if (body[disallowedKey] !== undefined && body[disallowedKey] !== null) {
          sendJson(res, 400, { error: `self-test does not accept external "${disallowedKey}" parameter` });
          return;
        }
      }

      if (serverClosing) {
        if (!res.writableEnded && !res.destroyed) {
          sendJson(res, 503, { error: 'Server is shutting down' });
        }
        return;
      }

      const currentEntry = oastWorkbenches.get(callerTenantId);
      const actualPort = currentEntry?.provider?.httpServer?.actualPort;
      if (!currentEntry || !currentEntry.provider?.running || !Number.isInteger(actualPort) || actualPort <= 0) {
        if (!res.writableEnded && !res.destroyed) {
          sendJson(res, 409, { error: 'OAST workbench listener is not running' });
        }
        return;
      }

      const ensureSelfTestActive = () => {
        if (serverClosing) {
          if (!res.writableEnded && !res.destroyed) {
            sendJson(res, 503, { error: 'Server is shutting down' });
          }
          return false;
        }
        if (oastWorkbenches.get(callerTenantId) !== currentEntry || !currentEntry.provider?.running) {
          if (!res.writableEnded && !res.destroyed) {
            sendJson(res, 409, { error: 'OAST workbench listener was stopped during self-test' });
          }
          return false;
        }
        return true;
      };

      touchWorkbenchActivity(currentEntry);
      const probe = currentEntry.provider.generateProbe({
        checkId: 'workbench-self-test',
        target: 'loopback',
        parameter: 'self-test'
      });
      const spoofSig = probe.hmacSig === '00000000000000000000'
        ? 'ffffffffffffffffffff'
        : '00000000000000000000';
      const spoofPath = `/oast/${probe.tokenId}/${spoofSig}`;

      try {
        const validRes = await localWorkbenchHttpGet(actualPort, probe.callbackPath);
        if (!ensureSelfTestActive()) return;

        const spoofRes = await localWorkbenchHttpGet(actualPort, spoofPath);
        if (!ensureSelfTestActive()) return;

        await currentEntry.provider.waitForCallback(probe.tokenId, { timeoutMs: 1000, protocol: 'http' });
        if (!ensureSelfTestActive()) return;

        touchWorkbenchActivity(currentEntry);

        const tokenInteractions = currentEntry.provider.getInteractions(probe.tokenId);
        const rawLatest = Array.isArray(tokenInteractions) && tokenInteractions.length > 0
          ? tokenInteractions[tokenInteractions.length - 1]
          : null;
        const latestInteraction = rawLatest ? serializeOastInteractionForUi(rawLatest) : null;

        const ok = validRes.status === 200 &&
          validRes.body === `oast_ack_${probe.tokenId}` &&
          spoofRes.status === 403;

        if (!res.writableEnded && !res.destroyed) {
          sendJson(res, 200, {
            ok,
            validProbe: {
              status: validRes.status,
              body: validRes.body,
              tokenId: probe.tokenId,
              hmacPreview: maskOastHmacSig(probe.hmacSig)
            },
            spoofCheck: {
              status: spoofRes.status,
              body: spoofRes.body,
              rejected: spoofRes.status === 403
            },
            latestInteraction,
            status: buildWorkbenchStatusSnapshot(currentEntry)
          });
        }
      } catch (err) {
        if (res.writableEnded || res.destroyed || res.headersSent) return;
        if (serverClosing) {
          sendJson(res, 503, { error: 'Server is shutting down' });
          return;
        }
        if (oastWorkbenches.get(callerTenantId) !== currentEntry || !currentEntry.provider?.running) {
          sendJson(res, 409, { error: 'OAST workbench listener was stopped during self-test' });
          return;
        }
        sendJson(res, 500, { error: `OAST workbench self-test failed: ${redactSecretsInText(err.message)}` });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/oast/workbench/stop') {
      const body = await parseJsonBody(req, res);
      if (res.headersSent) return;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = authEnabled && body.tenantId !== undefined && body.tenantId !== null
        ? body.tenantId
        : undefined;
      const authz = requirePrincipalAuthz(req, res, 'scans:write', requestedTenant);
      if (!authz) return;
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';

      await runWorkbenchLifecycle(async () => {
        await stopWorkbenchForTenant(callerTenantId);
      });
      if (!res.writableEnded && !res.destroyed) {
        sendJson(res, 200, { stopped: true, running: false });
      }
      return;
    }

    // ── API: POST /api/scan ──────────────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/scan') {
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const authz = requirePrincipalAuthz(
        req,
        res,
        'scans:write',
        body.tenantId !== undefined ? body.tenantId : undefined
      );
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';

      const blackoutGate = enforceScanBlackoutPolicy({
        principal: authz.principal,
        overrideBlackout: body.overrideBlackout === true,
        tenantId: callerTenantId,
        resource: 'scan'
      });
      if (!blackoutGate.ok) {
        sendJson(res, blackoutGate.status, blackoutGate.payload);
        return;
      }

      const {
        target,
        targets,
        profile = 'smart',
        maxDepth = 3,
        concurrency = 5,
        timeout = 10000,
        auth = null,
        headers = null,
        techOverride = null,
        forceAll = false,
        noHistory = false,
        agent = false,
        agentMode = false,
        goal = null,
        sourceIp = null,
        sourceIpMap = null,
        authSession = null,
        recordedSessionId = null,
        sequenceId = null,
        loginSequence = null,
        secrets = null,
        otpConfig = null,
        restrictions = null,
        sessionDetection = null,
        loginUrl = null,
        username = null,
        password = null,
        loginType = null,
        loginContentType = null,
        deviceMode = false,
        deviceCategory = 'all',
        spa = false,
        oastMode = 'auto',
        oastRelay = null,
      } = body;
      const parsedCat = parseValidatedDeviceCategory(deviceCategory);
      if (!parsedCat.valid) {
        sendJson(res, 400, { error: parsedCat.error });
        return;
      }
      let effectiveSpa = false;
      if (spa !== undefined && spa !== null) {
        if (typeof spa !== 'boolean') {
          sendJson(res, 400, { error: 'Invalid spa: must be a boolean' });
          return;
        }
        effectiveSpa = spa;
      }
      let effectiveOastMode = 'auto';
      if (oastMode !== undefined && oastMode !== null && oastMode !== '') {
        if (typeof oastMode !== 'string') {
          sendJson(res, 400, {
            error: `Invalid oastMode: must be one of ${OAST_SCAN_MODES.join(', ')}`
          });
          return;
        }
        const normOastMode = oastMode.trim().toLowerCase();
        if (!OAST_SCAN_MODES_SET.has(normOastMode)) {
          sendJson(res, 400, {
            error: `Invalid oastMode "${oastMode}". Expected one of: ${OAST_SCAN_MODES.join(', ')}.`
          });
          return;
        }
        effectiveOastMode = normOastMode;
      }
      if (oastRelay !== undefined && oastRelay !== null && typeof oastRelay !== 'string') {
        sendJson(res, 400, { error: 'Invalid oastRelay: must be an http:// or https:// URL string' });
        return;
      }
      const rawOastRelay = typeof oastRelay === 'string' ? oastRelay.trim() : '';
      if ((effectiveOastMode === 'remote-relay' || effectiveOastMode === 'interactsh') && !rawOastRelay) {
        sendJson(res, 400, { error: `oastRelay is required when oastMode is "${effectiveOastMode}"` });
        return;
      }
      const effectiveProfile = typeof profile === 'string' && profile.trim() ? profile.trim() : 'smart';
      const isDeviceProfile = effectiveProfile.toLowerCase() === 'device' || DEVICE_PROFILE_ALIASES.has(effectiveProfile.toLowerCase());
      const effectiveDeviceMode = Boolean(deviceMode) || isDeviceProfile || parsedCat.category !== 'all';
      // SECURITY BOUNDARY (T2.1): Never auto-enable allowPrivate from profile or deviceMode.
      const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
      const cleanSourceIp = typeof sourceIp === 'string' && sourceIp.trim() ? sourceIp.trim() : null;
      const cleanSourceIpMap = sourceIpMap && (typeof sourceIpMap === 'object' || typeof sourceIpMap === 'string')
        ? sourceIpMap
        : null;
      const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;

      const headerValidation = validateCustomHeadersResult(headers);
      if (!headerValidation.valid) {
        sendJson(res, 400, { error: headerValidation.error });
        return;
      }
      const validatedCustomHeaders = headerValidation.headers;

      let requestedNoiseProfile = null;
      if (body.noiseProfile !== undefined && body.noiseProfile !== null && body.noiseProfile !== '') {
        const normNoise = String(body.noiseProfile).trim().toLowerCase();
        if (!Object.hasOwn(NOISE_PROFILES, normNoise)) {
          sendJson(res, 400, {
            error: `Invalid noiseProfile "${body.noiseProfile}". Expected off, quiet, balanced, or aggressive.`
          });
          return;
        }
        requestedNoiseProfile = normNoise;
      }

      const rawDepth = maxDepth !== undefined && maxDepth !== null && maxDepth !== ''
        ? Number(maxDepth)
        : 3;
      if (!Number.isFinite(rawDepth)) {
        sendJson(res, 400, { error: 'Invalid maxDepth: must be a finite number' });
        return;
      }
      const effectiveMaxDepth = Math.max(0, Math.min(Math.floor(rawDepth), 5));

      if (Array.isArray(targets) && targets.length > MAX_SCAN_TARGETS) {
        sendJson(res, 400, {
          error: `Too many targets (${targets.length}). Maximum allowed per scan is ${MAX_SCAN_TARGETS}.`
        });
        return;
      }
      const rawInputTargets = Array.isArray(targets)
        ? targets.filter(t => (typeof t === 'string' ? Boolean(normalizeTargetInput(t)) : Boolean(t)))
        : typeof target === 'string' && normalizeTargetInput(target)
        ? [target]
        : [];
      if (rawInputTargets.length > MAX_SCAN_TARGETS) {
        sendJson(res, 400, {
          error: `Too many targets (${rawInputTargets.length}). Maximum allowed per scan is ${MAX_SCAN_TARGETS}.`
        });
        return;
      }
      if (rawInputTargets.length === 0) {
        sendJson(res, 400, {
          error: 'No target URLs provided',
          errors: ['No target URLs provided']
        });
        return;
      }

      // Atomic pre-await slot check & reservation to prevent TOCTOU concurrency/quota races
      const maxGlobalConcurrent = getMaxGlobalConcurrentScans();
      const activeRunningJobsCount = Array.from(jobs.values()).filter(
        j => j.status === 'running'
      ).length;
      if (activeRunningJobsCount + pendingTotalScans >= maxGlobalConcurrent) {
        sendJson(res, 429, {
          error: `Maximum concurrent scans reached (${maxGlobalConcurrent}). Please wait for an existing scan to finish.`,
          code: 'CONCURRENT_SCAN_LIMIT'
        });
        return;
      }

      const scanId = crypto.randomUUID();
      const preGuardTargets = (authEnabled || deployedMode || requireDomainVerification)
        ? (rawOastRelay ? [...rawInputTargets, rawOastRelay] : rawInputTargets)
        : [];
      const preGuardContext = buildScanGuardContext({
        tenantId: callerTenantId,
        principal: authz.principal,
        targets: preGuardTargets,
        allowPrivate,
        skipQuota: typeof dbRepos?.scans?.reserveTenantScanSlot === 'function'
      });
      const releaseScanSlot = reserveTenantScanSlot(callerTenantId);
      let dbReservationActive = false;
      let scanCommitted = false;
      const releaseDbReservationIfUncommitted = async () => {
        if (dbReservationActive && !scanCommitted && typeof dbRepos?.scans?.releaseScanReservation === 'function') {
          dbReservationActive = false;
          await dbRepos.scans.releaseScanReservation(callerTenantId, scanId).catch(() => {});
        }
      };
      const finishScanError = async (status, payload) => {
        await releaseDbReservationIfUncommitted();
        releaseScanSlot();
        sendJson(res, status, payload);
      };

      try {
        // Concurrency, permission & quota check — enforced BEFORE any OAST DNS probe or target resolution
        try {
          await enforceScanDeploymentGuardrails(preGuardContext);
        } catch (guardErr) {
          const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 429;
          await finishScanError(status, { error: guardErr.message, ...(guardErr?.code ? { code: guardErr.code } : {}) });
          return;
        }

        if (!(await checkEndpointRateLimit(req, res, 'scan', null, callerTenantId, pathname))) {
          await releaseDbReservationIfUncommitted();
          releaseScanSlot();
          return;
        }

        const dbRes = await reserveDbScanSlot({
          scanId,
          tenantId: callerTenantId,
          principal: authz.principal,
          targets: rawInputTargets,
          resource: 'scan'
        });
        if (!dbRes.ok) {
          await finishScanError(dbRes.status, dbRes.payload);
          return;
        }
        dbReservationActive = dbRes.reserved;

        let validatedOastRelay = null;
        let oastRelayResolvedIps = [];
        if (effectiveOastMode === 'remote-relay' || effectiveOastMode === 'interactsh' || rawOastRelay.length > 0) {
          const relayCheck = await validateOastRelayUrl(rawOastRelay, {
            allowPrivate,
            scopeRules,
            dnsResolver
          });
          if (!relayCheck.ok) {
            await finishScanError(relayCheck.status, relayCheck.payload);
            return;
          }
          validatedOastRelay = relayCheck.url;
          if (Array.isArray(relayCheck.resolvedIps)) {
            oastRelayResolvedIps = relayCheck.resolvedIps;
          }
        }

        const bareResolved = await resolveBareIpTargets(rawInputTargets, {
          allowPrivate,
          ...(scopeRules.length ? { scopeRules } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {}),
          ...(typeof options.tcpProbe === 'function' ? { tcpProbe: options.tcpProbe } : {}),
          timeoutMs: Math.min(Math.max(1000, Number(timeout) || 10000), 3500),
          ...(cleanSourceIp ? { sourceIp: cleanSourceIp } : {}),
          ...(cleanSourceIpMap ? { sourceIpMap: cleanSourceIpMap } : {}),
          ...(dnsResolver ? { dnsResolver } : {})
        });
        const validation = validateTargets(bareResolved.targets, { allowPrivate });
        if (!validation.valid) {
          await finishScanError(400, {
            error: validation.errors.join('; '),
            errors: validation.errors
          });
          return;
        }

        const resolvedIpsByTarget = new Map();
        for (const validatedTarget of validation.targets) {
          const gate = evaluateAssetGate(validatedTarget, { rules: scopeRules });
          if (!gate.allowed) {
            await finishScanError(403, { error: gate.reason, code: gate.code || 'TARGET_RULE_BLOCKED' });
            return;
          }
          const preDns = await resolveAndValidateTarget(validatedTarget, {
            resolver: dnsResolver,
            allowPrivate,
            ...(cleanSourceIp ? { sourceIp: cleanSourceIp } : {}),
            ...(cleanSourceIpMap ? { sourceIpMap: cleanSourceIpMap } : {})
          });
          if (!preDns.valid && preDns.code === 'INVALID_SOURCE_IP') {
            await finishScanError(400, { error: preDns.reason, code: preDns.code });
            return;
          }
          if (!preDns.valid && preDns.code === 'DNS_REBIND_OR_PRIVATE_IP') {
            await finishScanError(403, { error: preDns.reason, code: preDns.code });
            return;
          }
          if (Array.isArray(preDns.resolvedIps)) {
            resolvedIpsByTarget.set(validatedTarget, preDns.resolvedIps);
          }
          if (preDns.valid && Array.isArray(preDns.resolvedIps) && preDns.resolvedIps.length > 0 && scopeRules.length) {
            const postDnsGate = evaluateAssetGate(
              { url: validatedTarget, hostname: preDns.hostname, resolvedIps: preDns.resolvedIps },
              { rules: scopeRules }
            );
            if (!postDnsGate.allowed) {
              await finishScanError(403, { error: postDnsGate.reason, code: postDnsGate.code || 'TARGET_RULE_BLOCKED' });
              return;
            }
          }
        }

        if (validatedOastRelay && oastRelayResolvedIps.length > 0) {
          resolvedIpsByTarget.set(validatedOastRelay, oastRelayResolvedIps);
        }

        try {
          await enforceScanDeploymentGuardrails(
            buildScanGuardContext({
              tenantId: callerTenantId,
              principal: authz.principal,
              targets: validatedOastRelay ? [...validation.targets, validatedOastRelay] : validation.targets,
              resolvedIpsByTarget,
              allowPrivate,
              skipQuota: true
            })
          );
        } catch (guardErr) {
          const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
          await finishScanError(status, { error: guardErr.message, ...(guardErr?.code ? { code: guardErr.code } : {}) });
          return;
        }

        const hasAuthSessionObj = Boolean(authSession && typeof authSession === 'object' && !Array.isArray(authSession));
        const rawSystemVariables = body.systemVariables ?? (hasAuthSessionObj ? authSession.systemVariables : null);
        const scanVarsMap = getTenantSystemVariablesMap(systemVariables, callerTenantId);
        if (rawSystemVariables) {
          storeSystemVariables(scanVarsMap, rawSystemVariables);
        }
        const effectiveSecrets = secrets ?? (hasAuthSessionObj ? authSession.secrets : null);

        if (loginUrl !== null && loginUrl !== undefined && typeof loginUrl !== 'string') {
          await finishScanError(400, { error: 'Invalid loginUrl: must be a URL string' });
          return;
        }
        const effectiveLoginUrl = typeof loginUrl === 'string' && loginUrl.trim()
          ? loginUrl.trim()
          : (hasAuthSessionObj && typeof authSession.loginUrl === 'string' && authSession.loginUrl.trim()
            ? authSession.loginUrl.trim()
            : null);
        const authGuardTargets = [];
        const authResolvedIps = new Map();
        const recordAuthGuardUrl = (u, resolvedIps = null) => {
          if (u && !authGuardTargets.includes(u)) {
            authGuardTargets.push(u);
          }
          if (u && Array.isArray(resolvedIps) && resolvedIps.length > 0) {
            authResolvedIps.set(u, resolvedIps);
          }
        };

        let validatedLoginUrl = null;
        if (effectiveLoginUrl) {
          const resolvedLoginInfo = resolveUrlPlaceholders(effectiveLoginUrl, {
            systemVariables: Array.from(scanVarsMap.values()),
            secrets: effectiveSecrets
          });
          const loginCheck = validateAndGateUrl(resolvedLoginInfo.resolvedUrl, { allowPrivate, scopeRules, normalizeBare: false });
          if (!loginCheck.ok) {
            await finishScanError(loginCheck.status, loginCheck.payload);
            return;
          }
          const loginDns = await prevalidateResolvedTarget(loginCheck.url, {
            allowPrivate,
            scopeRules,
            dnsResolver,
            sourceIp: cleanSourceIp,
            sourceIpMap: cleanSourceIpMap
          });
          if (!loginDns.ok) {
            await finishScanError(loginDns.status, loginDns.payload);
            return;
          }
          validatedLoginUrl = loginCheck.url;
          recordAuthGuardUrl(loginCheck.url, loginDns.preDns?.resolvedIps);
        }
        let validatedAuthTargetUrl = null;
        if (hasAuthSessionObj && typeof authSession.targetUrl === 'string' && authSession.targetUrl.trim()) {
          const resolvedAuthTarget = resolveUrlPlaceholders(authSession.targetUrl, {
            systemVariables: Array.from(scanVarsMap.values()),
            secrets: effectiveSecrets
          });
          const authTargetCheck = validateAndGateUrl(resolvedAuthTarget.resolvedUrl, { allowPrivate, scopeRules, normalizeBare: false });
          if (!authTargetCheck.ok) {
            await finishScanError(authTargetCheck.status, authTargetCheck.payload);
            return;
          }
          const authTargetDns = await prevalidateResolvedTarget(authTargetCheck.url, {
            allowPrivate,
            scopeRules,
            dnsResolver,
            sourceIp: cleanSourceIp,
            sourceIpMap: cleanSourceIpMap
          });
          if (!authTargetDns.ok) {
            await finishScanError(authTargetDns.status, authTargetDns.payload);
            return;
          }
          validatedAuthTargetUrl = authTargetCheck.url;
          recordAuthGuardUrl(authTargetCheck.url, authTargetDns.preDns?.resolvedIps);
        }

        const cleanRecordedSessionId = typeof recordedSessionId === 'string' && recordedSessionId.trim()
          ? recordedSessionId.trim()
          : (hasAuthSessionObj && typeof authSession.recordedSessionId === 'string' && authSession.recordedSessionId.trim()
            ? authSession.recordedSessionId.trim()
            : null);
        if (cleanRecordedSessionId && recordedSessions.has(cleanRecordedSessionId)) {
          const recSess = recordedSessions.get(cleanRecordedSessionId);
          if (authEnabled && normalizeTenantId(recSess?.tenantId) !== callerTenantId) {
            await finishScanError(403, { error: 'Cross-tenant access denied' });
            return;
          }
        }
        const rawSequenceId = sequenceId ?? (hasAuthSessionObj ? authSession.sequenceId : null);
        const cleanSequenceId = typeof rawSequenceId === 'string' && rawSequenceId.trim()
          ? rawSequenceId.trim()
          : null;
        const rawLoginSequence = loginSequence ?? (hasAuthSessionObj ? authSession.loginSequence : null);
        const effectiveOtpConfig = otpConfig ?? (hasAuthSessionObj ? authSession.otpConfig : null);
        const effectiveRestrictions = restrictions ?? (hasAuthSessionObj ? authSession.restrictions : null);
        const effectiveSessionDetection = sessionDetection ?? (hasAuthSessionObj ? authSession.sessionDetection : null);

        let savedSeqForScan = null;
        if (cleanSequenceId && savedSequences.has(cleanSequenceId)) {
          const candidateSeq = savedSequences.get(cleanSequenceId);
          if (authEnabled && normalizeTenantId(candidateSeq?.tenantId) !== callerTenantId) {
            await finishScanError(403, { error: 'Cross-tenant access denied' });
            return;
          }
          savedSeqForScan = candidateSeq;
        }
        let validatedLoginSequence = null;
        if (rawLoginSequence !== null && rawLoginSequence !== undefined) {
          try {
            const parsedSeq = parseLsrSequence(rawLoginSequence);
            let matchingSaved = savedSeqForScan;
            if (!matchingSaved && parsedSeq.sequenceId && savedSequences.has(parsedSeq.sequenceId)) {
              const candidateSeq = savedSequences.get(parsedSeq.sequenceId);
              if (authEnabled && normalizeTenantId(candidateSeq?.tenantId) !== callerTenantId) {
                await finishScanError(403, { error: 'Cross-tenant access denied' });
                return;
              }
              matchingSaved = candidateSeq;
            }
            validatedLoginSequence = mergeSavedSequenceSecrets(parsedSeq, matchingSaved);
          } catch (err) {
            await finishScanError(400, { error: err.message });
            return;
          }
        } else if (savedSeqForScan) {
          validatedLoginSequence = normalizeLoginSequence(savedSeqForScan);
        }

        const effectiveScanSystemVariables = Array.from(scanVarsMap.values());
        if (validatedLoginSequence) {
          let resolvedSeqBaseUrl = null;
          if (validatedLoginSequence.targetUrl) {
            const resolvedSeqTarget = resolveUrlPlaceholders(validatedLoginSequence.targetUrl, {
              systemVariables: effectiveScanSystemVariables,
              secrets: effectiveSecrets ?? validatedLoginSequence.secrets
            });
            const seqTargetCheck = validateAndGateUrl(resolvedSeqTarget.resolvedUrl, {
              allowPrivate,
              scopeRules,
              normalizeBare: true
            });
            if (!seqTargetCheck.ok) {
              await finishScanError(seqTargetCheck.status, seqTargetCheck.payload);
              return;
            }
            const seqTargetDns = await prevalidateResolvedTarget(seqTargetCheck.url, {
              allowPrivate,
              scopeRules,
              dnsResolver,
              sourceIp: cleanSourceIp,
              sourceIpMap: cleanSourceIpMap
            });
            if (!seqTargetDns.ok) {
              await finishScanError(seqTargetDns.status, seqTargetDns.payload);
              return;
            }
            resolvedSeqBaseUrl = seqTargetCheck.url;
            recordAuthGuardUrl(seqTargetCheck.url, seqTargetDns.preDns?.resolvedIps);
            if (!resolvedSeqTarget.hadPlaceholder) {
              validatedLoginSequence.targetUrl = seqTargetCheck.url;
            }
          }
          const seqActionsCheck = await validateSequenceActionUrls(validatedLoginSequence, {
            allowPrivate,
            scopeRules,
            dnsResolver,
            baseUrl: resolvedSeqBaseUrl || validatedAuthTargetUrl || validation.targets[0] || null,
            sourceIp: cleanSourceIp,
            sourceIpMap: cleanSourceIpMap,
            systemVariables: effectiveScanSystemVariables,
            secrets: effectiveSecrets ?? validatedLoginSequence.secrets
          });
          if (!seqActionsCheck.ok) {
            await finishScanError(seqActionsCheck.status, seqActionsCheck.payload);
            return;
          }
          for (const actionUrl of seqActionsCheck.validatedUrls || []) {
            recordAuthGuardUrl(actionUrl, seqActionsCheck.resolvedIpsByTarget?.get(actionUrl) || null);
          }
        }

        if (authGuardTargets.length > 0 && (authEnabled || deployedMode || requireDomainVerification)) {
          try {
            await enforceScanDeploymentGuardrails(
              buildScanGuardContext({
                tenantId: callerTenantId,
                principal: authz.principal,
                targets: authGuardTargets,
                resolvedIpsByTarget: authResolvedIps,
                allowPrivate,
                skipQuota: true
              })
            );
          } catch (guardErr) {
            const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
            await finishScanError(status, {
              error: guardErr.message,
              ...(guardErr?.code ? { code: guardErr.code } : {})
            });
            return;
          }
        }

        const effectiveLoginContentType = loginContentType ?? loginType ?? (hasAuthSessionObj ? (authSession.loginContentType ?? authSession.loginType ?? null) : null);
        const hasAuthSessionConfig = Boolean(
          authSession ||
          cleanRecordedSessionId ||
          cleanSequenceId ||
          validatedLoginSequence?.actions?.length ||
          validatedLoginUrl ||
          (username !== null && username !== undefined && String(username) !== '') ||
          (password !== null && password !== undefined && String(password) !== '') ||
          (Array.isArray(effectiveRestrictions) && effectiveRestrictions.length > 0) ||
          (effectiveOtpConfig && typeof effectiveOtpConfig === 'object' && !Array.isArray(effectiveOtpConfig)) ||
          (effectiveSecrets && (Array.isArray(effectiveSecrets) ? effectiveSecrets.length > 0 : (typeof effectiveSecrets === 'object' && Object.keys(effectiveSecrets).length > 0)))
        );
        const authSessionConfig = hasAuthSessionConfig
          ? {
              ...(hasAuthSessionObj ? authSession : {}),
              ...(validatedAuthTargetUrl ? { targetUrl: validatedAuthTargetUrl } : {}),
              ...(cleanRecordedSessionId ? { recordedSessionId: cleanRecordedSessionId } : {}),
              ...(cleanSequenceId ? { sequenceId: cleanSequenceId } : {}),
              ...(validatedLoginSequence ? { loginSequence: validatedLoginSequence } : {}),
              ...(effectiveSecrets !== null && effectiveSecrets !== undefined ? { secrets: effectiveSecrets } : {}),
              ...(effectiveScanSystemVariables.length > 0 ? { systemVariables: effectiveScanSystemVariables } : {}),
              ...(effectiveOtpConfig !== null && effectiveOtpConfig !== undefined ? { otpConfig: effectiveOtpConfig } : {}),
              ...(effectiveRestrictions !== null && effectiveRestrictions !== undefined ? { restrictions: effectiveRestrictions } : {}),
              ...(effectiveSessionDetection !== null && effectiveSessionDetection !== undefined ? { sessionDetection: effectiveSessionDetection } : {}),
              ...(validatedLoginUrl ? { loginUrl: validatedLoginUrl } : {}),
              ...(username !== null && username !== undefined ? { username: String(username) } : {}),
              ...(password !== null && password !== undefined ? { password: String(password) } : {}),
              ...(loginType !== null && loginType !== undefined ? { loginType: String(loginType) } : {}),
              ...(effectiveLoginContentType !== null && effectiveLoginContentType !== undefined
                ? { loginContentType: String(effectiveLoginContentType) }
                : {})
            }
          : null;

        let resolvedTargetSystemId = typeof body.targetSystemId === 'string' && body.targetSystemId.trim()
          ? body.targetSystemId.trim()
          : null;
        if (resolvedTargetSystemId && targetSystems.has(resolvedTargetSystemId)) {
          const existingSys = targetSystems.get(resolvedTargetSystemId);
          if (authEnabled && normalizeTenantId(existingSys?.tenantId) !== callerTenantId) {
            await finishScanError(403, { error: 'Cross-tenant access denied' });
            return;
          }
        }
        const resolvedScanMode = body.scanMode === 'open_issues_only' ? 'open_issues_only' : 'full_profile';

        if (body.saveAsTargetSystem && !resolvedTargetSystemId) {
          try {
            const saveOpts = typeof body.saveAsTargetSystem === 'object' && !Array.isArray(body.saveAsTargetSystem)
              ? body.saveAsTargetSystem
              : {};
            const newSys = normalizeTargetSystem({
              ...body,
              ...saveOpts,
              targetUrl: validation.targets[0],
              targets: validation.targets,
              profile: effectiveProfile,
              deviceMode: effectiveDeviceMode,
              deviceCategory: parsedCat.category,
              allowPrivate,
              noiseProfile: requestedNoiseProfile || 'balanced',
              maxDepth: effectiveMaxDepth,
              sequenceId: cleanSequenceId,
              sequenceName: savedSeqForScan?.name || saveOpts.sequenceName || null,
              recordedSessionId: cleanRecordedSessionId,
              loginUrl: validatedLoginUrl,
              username: username !== null && username !== undefined ? String(username) : null,
              authHeader: typeof auth === 'string' && auth.trim() ? auth.trim() : null,
              customHeaders: validatedCustomHeaders
            });
            newSys.tenantId = callerTenantId;
            storeTargetSystem(targetSystems, newSys);
            if (!useInMemory) {
              savePersistedTargetSystems(historyDir, targetSystems);
            }
            if (dbRepos?.targetSystems?.upsertTargetSystem) {
              await persistTargetSystemToDb(dbRepos, callerTenantId, newSys);
            }
            resolvedTargetSystemId = newSys.id;
          } catch {}
        }

        const jobTenantId = callerTenantId;
        const initialOastResolution = resolveAutoOastMode({
          requestedMode: effectiveOastMode,
          targets: validation.targets,
          relayUrl: validatedOastRelay
        });
        const job = {
          id: scanId,
          tenantId: jobTenantId,
          createdBy: authz.principal?.userId || authz.principal?.keyId || null,
          principal: authz.principal
            ? {
                userId: authz.principal.userId || null,
                keyId: authz.principal.keyId || null,
                role: authz.principal.role || null
              }
            : null,
          status: 'running',
          progress: 0,
          phase: 'initializing',
          targetSystemId: resolvedTargetSystemId,
          scanMode: resolvedScanMode,
          targets: validation.targets,
          profile: effectiveProfile,
          deviceMode: effectiveDeviceMode,
          deviceCategory: parsedCat.category,
          spa: effectiveSpa,
          oastMode: effectiveOastMode,
          oastResolvedMode: initialOastResolution.effectiveMode || 'off',
          oastResolutionReason: initialOastResolution.reason,
          oastRelay: validatedOastRelay,
          forceAll: Boolean(forceAll),
          allowPrivate,
          noiseProfile: requestedNoiseProfile,
          agent: Boolean(agent || agentMode),
          goal: typeof goal === 'string' && goal.trim() ? goal.trim() : null,
          maxDepth: effectiveMaxDepth,
          concurrency: Math.max(1, Math.min(Number(concurrency) || 5, 10)),
          timeout: Math.max(1000, Math.min(Number(timeout) || 10000, 60000)),
          auth: typeof auth === 'string' && auth.trim() ? auth.trim() : null,
          headers: validatedCustomHeaders,
          techOverride: Array.isArray(techOverride)
            ? techOverride
            : typeof techOverride === 'string' && techOverride.trim()
            ? techOverride.split(',').map(s => s.trim()).filter(Boolean)
            : null,
          noHistory: Boolean(noHistory),
          sourceIp: cleanSourceIp,
          sourceIpMap: cleanSourceIpMap,
          checks: Array.isArray(body.checks)
            ? body.checks.map(s => String(s).trim()).filter(Boolean)
            : typeof body.checks === 'string' && body.checks.trim()
              ? body.checks.split(',').map(s => s.trim()).filter(Boolean)
              : null,
          authSessionConfig,
          authSession: null,
          oastInteractions: [],
          oastInteractionsTruncated: false,
          oastSummary: null,
          createdAt: new Date().toISOString(),
          events: [],
          clients: new Set(),
          result: null,
          error: null
        };

        pruneJobs();
        jobs.set(scanId, job);

        if (dbRepos?.scans?.saveScan) {
          await ensureDbTenant(dbRepos, jobTenantId);
          try {
            await dbRepos.scans.saveScan({
              scanId: job.id,
              tenantId: jobTenantId,
              createdBy: job.createdBy,
              status: 'running',
              targets: job.targets,
              createdAt: job.createdAt
            });
          } catch {
            jobs.delete(scanId);
            if (deployedMode || dbReservationActive) {
              await finishScanError(503, {
                error: 'Scan quota store unavailable',
                code: 'QUOTA_STORE_UNAVAILABLE'
              });
              return;
            }
          }
        }
        setTaskTenant(`scan_${scanId}`, jobTenantId);
        scanCommitted = true;
        releaseScanSlot();

        // Launch async scan
        executeScanJob(job, buildExecutionContext());

        sendJson(res, 202, {
          scanId,
          targets: validation.targets,
          profile: job.profile,
          deviceMode: job.deviceMode,
          deviceCategory: job.deviceCategory,
          allowPrivate,
          spa: job.spa,
          oastMode: job.oastMode,
          oastResolvedMode: job.oastResolvedMode,
          ...(job.oastRelay ? { oastRelay: redactEndpointQuery(job.oastRelay) } : {}),
          ...(resolvedTargetSystemId ? { targetSystemId: resolvedTargetSystemId } : {}),
          scanMode: resolvedScanMode
        });
        return;
      } finally {
        await releaseDbReservationIfUncommitted();
        releaseScanSlot();
      }
    }

    // ── API: GET /api/scan/:id/stream (SSE) ──────────────────────────────────
    const streamMatch = pathname.match(/^\/api\/scan\/([a-zA-Z0-9_-]+)\/stream$/);
    if (method === 'GET' && streamMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const scanId = streamMatch[1];
      const job = jobs.get(scanId);

      if (!job) {
        if (dbRepos?.scans?.getScanById) {
          const dbScan = await dbRepos.scans.getScanById(authz.tenantId, scanId).catch(() => null);
          if (dbScan) {
            sendJson(res, 200, {
              id: dbScan.scanId,
              status: dbScan.status,
              progress: dbScan.status === 'completed' ? 100 : 0,
              phase: dbScan.status,
              targets: dbScan.targets,
              result: dbScan.status === 'completed'
                ? {
                    scanId: dbScan.scanId,
                    targets: dbScan.targets,
                    risk: dbScan.risk,
                    stacks: dbScan.stacks,
                    results: dbScan.results,
                    completedAt: dbScan.completedAt
                  }
                : null,
              error: null
            });
            return;
          }
        }
        sendJson(res, 404, { error: 'Scan job not found' });
        return;
      }
      if (authEnabled && normalizeTenantId(job.tenantId) !== authz.tenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }

      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no'
      });

      // Stream buffered prior events
      for (const evt of job.events) {
        const eventName = evt.type || 'message';
        let replayPayload = evt;
        if (evt?.type === 'complete' && evt.hasResult && !evt.result && job.result) {
          const { hasResult: _omitHasResult, ...rest } = evt;
          replayPayload = { ...rest, result: job.result };
        }
        res.write(`event: ${eventName}\ndata: ${JSON.stringify(replayPayload)}\n\n`);
      }

      if (job.status === 'completed' || job.status === 'failed') {
        res.end();
      } else {
        job.clients.add(res);
        req.on('close', () => {
          job.clients.delete(res);
        });
      }
      return;
    }

    // ── API: GET /api/scan/:id ───────────────────────────────────────────────
    const scanMatch = pathname.match(/^\/api\/scan\/([a-zA-Z0-9_-]+)$/);
    if (method === 'GET' && scanMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const scanId = scanMatch[1];
      const job = jobs.get(scanId);

      if (!job) {
        if (dbRepos?.scans?.getScanById) {
          const dbScan = await dbRepos.scans.getScanById(authz.tenantId, scanId).catch(() => null);
          if (dbScan) {
            sendJson(res, 200, {
              id: dbScan.scanId,
              status: dbScan.status,
              progress: dbScan.status === 'completed' ? 100 : 0,
              phase: dbScan.status,
              targets: dbScan.targets,
              result: dbScan.status === 'completed'
                ? {
                    scanId: dbScan.scanId,
                    targets: dbScan.targets,
                    risk: dbScan.risk,
                    stacks: dbScan.stacks,
                    results: dbScan.results,
                    completedAt: dbScan.completedAt
                  }
                : null,
              error: null
            });
            return;
          }
        }
        sendJson(res, 404, { error: 'Scan job not found' });
        return;
      }
      if (authEnabled && normalizeTenantId(job.tenantId) !== authz.tenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }

      const oastSummary = job.result?.oastSummary
        || job.oastSummary
        || (job._activeOastServer || job.status === 'running'
            ? buildScanOastSummary(job, job._activeOastServer || null)
            : null);

      sendJson(res, 200, {
        id: job.id,
        status: job.status,
        progress: job.progress,
        phase: job.phase,
        targets: job.targets,
        ...(oastSummary ? { oastSummary } : {}),
        result: job.result,
        error: job.error
      });
      return;
    }

    // ── API: GET /api/history ────────────────────────────────────────────────
    if (method === 'GET' && pathname === '/api/history') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      try {
        let history;
        if (dbRepos?.scans?.listScans) {
          const dbScans = await dbRepos.scans.listScans(authz.tenantId, {
            status: 'completed',
            includeResults: true,
            limit: 100
          }).catch(() => []);
          history = dbScans.map(s => {
            const results = Array.isArray(s.results) ? s.results : [];
            const grouped = groupFindings(results);
            const vulnerable = grouped.length > 0 ? grouped.filter(r => r.status === 'VULNERABLE').length : s.vulnerableCount;
            const suspicious = grouped.length > 0 ? grouped.filter(r => r.status === 'SUSPICIOUS').length : s.suspiciousCount;
            const normalizedRisk = results.length > 0 ? calculateRisk(results) : (s.risk || null);
            return {
              id: s.scanId,
              tenantId: s.tenantId,
              timestamp: s.completedAt || s.createdAt || new Date().toISOString(),
              targets: Array.isArray(s.targets) ? s.targets : [],
              risk: normalizedRisk,
              count: grouped.length > 0 ? grouped.length : s.findingsCount,
              vulnerable,
              suspicious
            };
          });
        } else if (authEnabled && useInMemory) {
          history = [];
          for (const job of jobs.values()) {
            if (job?.status === 'completed' && job.result && normalizeTenantId(job.tenantId) === authz.tenantId) {
              const results = Array.isArray(job.result.results) ? job.result.results : [];
              const grouped = groupFindings(results);
              const vulnerable = grouped.filter(r => r.status === 'VULNERABLE').length;
              const suspicious = grouped.filter(r => r.status === 'SUSPICIOUS').length;
              const normalizedRisk = results.length > 0 ? calculateRisk(results) : (job.result.risk || null);
              history.push({
                id: job.id,
                tenantId: authz.tenantId,
                timestamp: job.result.completedAt || job.createdAt || new Date().toISOString(),
                targets: Array.isArray(job.targets) ? job.targets : [],
                risk: normalizedRisk,
                count: grouped.length,
                vulnerable,
                suspicious
              });
            }
          }
          history.sort((a, b) => {
            const timeA = new Date(a.timestamp).getTime() || 0;
            const timeB = new Date(b.timestamp).getTime() || 0;
            if (timeB !== timeA) return timeB - timeA;
            return String(b.id).localeCompare(String(a.id));
          });
        } else {
          history = listHistory({
            tenantId: authz.tenantId,
            authEnabled,
            ...(options.historyDir || authEnabled ? { historyDir } : {})
          });
        }
        sendJson(res, 200, { history });
      } catch (err) {
        sendJson(res, 500, { error: `Failed to retrieve history: ${err.message}` });
      }
      return;
    }

    // ── API: GET /api/history/:id ────────────────────────────────────────────
    const historyMatch = pathname.match(/^\/api\/history\/([a-zA-Z0-9._-]+)$/);
    if (method === 'GET' && historyMatch && (historyMatch[1].endsWith('.json') || (authEnabled && useInMemory) || Boolean(dbRepos?.scans?.getScanById))) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const historyId = historyMatch[1];
      let record = null;
      const lookupId = historyId.endsWith('.json') ? historyId.slice(0, -5) : historyId;
      if (dbRepos?.scans?.getScanById) {
        const dbScan = await dbRepos.scans.getScanById(authz.tenantId, lookupId).catch(() => null);
        if (dbScan) {
          record = {
            id: dbScan.scanId,
            tenantId: dbScan.tenantId,
            timestamp: dbScan.completedAt || dbScan.createdAt,
            targets: dbScan.targets,
            risk: dbScan.risk,
            stacks: dbScan.stacks,
            results: dbScan.results
          };
        }
      }
      if (!record && authEnabled && useInMemory) {
        const jobLookup = loadTenantScanOrHistoryRecord(lookupId, authz.tenantId);
        if (jobLookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        record = jobLookup.record;
      } else if (!record && !useInMemory && historyId.endsWith('.json')) {
        record = loadHistoryById(historyId, {
          tenantId: authz.tenantId,
          authEnabled,
          ...(options.historyDir || authEnabled ? { historyDir } : {})
        });
      }

      if (!record) {
        sendJson(res, 404, { error: 'History record not found' });
        return;
      }

      // Enrich results with plain-English metadata
      if (Array.isArray(record.results)) {
        record.results = record.results.map(r => ({
          ...r,
          meta: r.meta || getCheckInfo(r.checkId || r.name)
        }));
      }
      if (!record.apiCommunication) {
        const mergedApi = mergeApiCommunication(record.stacks, record.results);
        if (mergedApi) record.apiCommunication = mergedApi;
      }
      if (!record.runtimeSca) {
        const mergedSca = mergeRuntimeSca(record.stacks, record.results);
        if (mergedSca) record.runtimeSca = mergedSca;
      }

      sendJson(res, 200, { record });
      return;
    }

    // ── API: POST /api/diff ──────────────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/diff') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const { previousId, currentId, currentResults } = body;
      if (!previousId) {
        sendJson(res, 400, { error: 'previousId is required' });
        return;
      }

      const prevLookup = loadTenantScanOrHistoryRecord(previousId, authz.tenantId);
      if (prevLookup.forbidden) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const prevRecord = prevLookup.record;
      if (!prevRecord) {
        sendJson(res, 404, { error: `Previous history record "${previousId}" not found` });
        return;
      }

      let currFindings = null;
      if (currentId) {
        const currLookup = loadTenantScanOrHistoryRecord(currentId, authz.tenantId);
        if (currLookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const currRecord = currLookup.record;
        if (!currRecord) {
          sendJson(res, 404, { error: `Current history record "${currentId}" not found` });
          return;
        }
        currFindings = currRecord.results;
      } else if (currentResults) {
        currFindings = Array.isArray(currentResults)
          ? currentResults
          : currentResults.results || [];
      } else {
        sendJson(res, 400, { error: 'Either currentId or currentResults must be provided' });
        return;
      }

      const diff = diffScans(prevRecord, currFindings);
      sendJson(res, 200, { diff });
      return;
    }

    // ── API: POST /api/report/html ───────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/report/html') {
      const authz = requirePrincipalAuthz(req, res, 'reports:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      let { historyId, results, risk, stacks, cveCoverage, apiCommunication, runtimeSca } = body;

      if (historyId) {
        const histLookup = loadTenantScanOrHistoryRecord(historyId, authz.tenantId);
        if (histLookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const record = histLookup.record;
        if (!record) {
          sendJson(res, 404, { error: `History record "${historyId}" not found` });
          return;
        }
        results = record.results;
        risk = record.risk;
        if (!stacks && record.stacks) {
          stacks = record.stacks;
        }
        if (!cveCoverage && record.cveCoverage) {
          cveCoverage = record.cveCoverage;
        }
        if (!apiCommunication && record.apiCommunication) {
          apiCommunication = record.apiCommunication;
        }
        if (!runtimeSca && record.runtimeSca) {
          runtimeSca = record.runtimeSca;
        }
      }

      if (!Array.isArray(results)) {
        sendJson(res, 400, { error: 'A valid results array or historyId is required' });
        return;
      }

      try {
        const computedRisk = risk || calculateRisk(results);
        const resolvedApi = mergeApiCommunication(stacks, results, apiCommunication);
        const resolvedSca = mergeRuntimeSca(stacks, results, runtimeSca);
        const reportOpts = (cveCoverage || resolvedApi || resolvedSca)
          ? {
              ...(cveCoverage ? { cveCoverage } : {}),
              ...(resolvedApi ? { apiCommunication: resolvedApi } : {}),
              ...(resolvedSca ? { runtimeSca: resolvedSca } : {})
            }
          : null;
        const html = generateHtmlReport(results, computedRisk, stacks, reportOpts);
        sendJson(res, 200, { html });
      } catch (err) {
        sendJson(res, 500, { error: 'Failed to generate HTML report: ' + err.message });
      }
      return;
    }

    // ── API: POST /api/checks/scaffold ───────────────────────────────────────
    if (method === 'POST' && pathname === '/api/checks/scaffold') {
      const authz = requirePrincipalAuthz(req, res, 'scaffold:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const {
        name,
        title,
        category,
        plainExplanation,
        whyItMatters,
        defaultFix,
        tags,
        cveIds,
        cwe,
        owasp,
        cvssScore,
        dryRun
      } = body;

      if (!name || typeof name !== 'string') {
        sendJson(res, 400, { error: 'Check name string is required' });
        return;
      }

      try {
        const result = scaffoldCheck(name, {
          title,
          category,
          plainExplanation,
          whyItMatters,
          defaultFix,
          tags,
          cveIds,
          cwe,
          owasp,
          cvssScore,
          dryRun: Boolean(dryRun)
        });
        sendJson(res, 200, result);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    // ── API: GET /api/scan/:id/export ────────────────────────────────────────
    const scanExportMatch = pathname.match(/^\/api\/scan\/([a-zA-Z0-9._-]+)\/export$/);
    if (method === 'GET' && scanExportMatch) {
      const authz = requirePrincipalAuthz(req, res, 'reports:read');
      if (!authz) return;
      const exportId = scanExportMatch[1];
      const format = (parsedUrl.searchParams.get('format') || 'json').toLowerCase();

      let exportData = null;
      const job = jobs.get(exportId);
      if (job) {
        if (authEnabled && normalizeTenantId(job.tenantId) !== authz.tenantId) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        if (job.result) {
          exportData = {
            targets: job.targets,
            results: job.result.results || [],
            risk: job.result.risk || calculateRisk(job.result.results || []),
            stacks: job.result.stacks || null,
            apiCommunication: job.result.apiCommunication || mergeApiCommunication(job.result.stacks, job.result.results) || null,
            runtimeSca: job.result.runtimeSca || mergeRuntimeSca(job.result.stacks, job.result.results) || null,
            cveCoverage: job.result.cveCoverage || null
          };
        }
      }
      if (!exportData && (!authEnabled || !useInMemory)) {
        const hist = loadHistoryById(exportId, {
          tenantId: authz.tenantId,
          authEnabled,
          ...(options.historyDir || authEnabled ? { historyDir } : {})
        });
        if (hist) {
          exportData = {
            targets: hist.targets || [],
            results: hist.results || [],
            risk: hist.risk || calculateRisk(hist.results || []),
            stacks: hist.stacks || null,
            apiCommunication: hist.apiCommunication || mergeApiCommunication(hist.stacks, hist.results) || null,
            runtimeSca: hist.runtimeSca || mergeRuntimeSca(hist.stacks, hist.results) || null,
            cveCoverage: hist.cveCoverage || null
          };
        }
      }
      if (!exportData) {
        const task = graphStore.getTask(exportId);
        if (task) {
          if (authEnabled && !isTaskOwnedByTenant(task.id, authz.tenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          const findingNodes = graphStore.listNodes(task.id, { node_type: 'finding' });
          const taskResults = findingNodes.map(n => ({
            ...(n.data && typeof n.data === 'object' ? n.data : {}),
            checkId: n.data?.checkId || n.title,
            name: n.title,
            status: n.status === 'verified' || n.status === 'confirmed' ? 'VULNERABLE' : 'SUSPICIOUS',
            severity: n.severity || 'MEDIUM',
            reason: n.summary || ''
          }));
          const taskAssets = graphStore.queryAssets({ taskId: task.id, limit: 1000 }).items;
          exportData = {
            targets: task.target ? [task.target] : [],
            results: taskResults,
            risk: calculateRisk(taskResults),
            stacks: null,
            cveCoverage: null,
            assets: taskAssets
          };
        }
      }

      if (!exportData) {
        sendJson(res, 404, { error: 'Scan or history record not found' });
        return;
      }

      const safeFileId = exportId.replace(/[^a-zA-Z0-9._-]/g, '_');
      if (format === 'markdown' || format === 'md') {
        const md = generateMarkdownReport(exportData);
        const buf = Buffer.from(md, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Length': buf.length,
          'Content-Disposition': `attachment; filename="security-report-${safeFileId}.md"`
        });
        res.end(buf);
        return;
      }

      if (format === 'csv') {
        const csvStr = generateCsvReport(exportData);
        const buf = Buffer.from(csvStr, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Length': buf.length,
          'Content-Disposition': `attachment; filename="security-report-${safeFileId}.csv"`
        });
        res.end(buf);
        return;
      }

      if (format === 'html') {
        const htmlOpts = (exportData.cveCoverage || exportData.apiCommunication || exportData.runtimeSca)
          ? {
              ...(exportData.cveCoverage ? { cveCoverage: exportData.cveCoverage } : {}),
              ...(exportData.apiCommunication ? { apiCommunication: exportData.apiCommunication } : {}),
              ...(exportData.runtimeSca ? { runtimeSca: exportData.runtimeSca } : {})
            }
          : null;
        const htmlStr = generateHtmlReport(
          exportData.results,
          exportData.risk,
          exportData.stacks,
          htmlOpts
        );
        const buf = Buffer.from(htmlStr, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': buf.length,
          'Content-Disposition': `attachment; filename="security-report-${safeFileId}.html"`
        });
        res.end(buf);
        return;
      }

      if (format === 'sarif') {
        const sarifObj = generateSarifReport(exportData, { version: PKG_VERSION });
        const buf = Buffer.from(JSON.stringify(sarifObj, null, 2), 'utf8');
        res.writeHead(200, {
          'Content-Type': 'application/sarif+json; charset=utf-8',
          'Content-Length': buf.length,
          'Content-Disposition': `attachment; filename="security-report-${safeFileId}.sarif"`
        });
        res.end(buf);
        return;
      }

      if (format === 'json') {
        const jsonOpts = (exportData.cveCoverage || exportData.apiCommunication || exportData.runtimeSca)
          ? {
              ...(exportData.cveCoverage ? { cveCoverage: exportData.cveCoverage } : {}),
              ...(exportData.apiCommunication ? { apiCommunication: exportData.apiCommunication } : {}),
              ...(exportData.runtimeSca ? { runtimeSca: exportData.runtimeSca } : {})
            }
          : null;
        const report = generateReport(
          exportData.results,
          exportData.risk,
          exportData.stacks,
          jsonOpts
        );
        sendJson(res, 200, report);
        return;
      }

      sendJson(res, 400, { error: 'Unsupported export format. Expected markdown, csv, html, sarif, or json.' });
      return;
    }

    // ── API: Tasks & Agent Sessions ──────────────────────────────────────────
    if (method === 'GET' && pathname === '/api/tasks') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const status = parsedUrl.searchParams.get('status') || undefined;
      const mode = parsedUrl.searchParams.get('mode') || undefined;
      const rawTasks = graphStore.listTasks({
        ...(status ? { status } : {}),
        ...(mode ? { mode } : {})
      });
      const scopedTasks = authEnabled
        ? rawTasks.filter(t => isTaskOwnedByTenant(t.id, authz.tenantId))
        : rawTasks;
      const tasks = scopedTasks.map(withTaskAllowPrivate);
      sendJson(res, 200, { tasks });
      return;
    }

    if (method === 'POST' && pathname === '/api/tasks') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const allowPrivate =
        body.allowPrivate !== undefined || body.allow_private !== undefined
          ? Boolean(body.allowPrivate ?? body.allow_private)
          : defaultAllowPrivate;
      const rawTargetInput = typeof body.target === 'string' ? body.target.trim() : '';
      const rawTarget = rawTargetInput ? normalizeTargetInput(rawTargetInput) : '';
      const rawTargetsArray = Array.isArray(body.targets)
        ? body.targets.filter(t => typeof t === 'string' && t.trim()).map(t => t.trim())
        : [];
      const taskRawInputs = [
        ...(rawTargetInput ? [rawTarget || rawTargetInput] : []),
        ...rawTargetsArray.map(t => normalizeTargetInput(t) || t)
      ];
      const rawTitle = typeof body.title === 'string' ? body.title.trim() : '';
      if (!rawTarget && rawTargetsArray.length === 0 && !rawTitle) {
        sendJson(res, 400, { error: 'target or title is required' });
        return;
      }
      if (!(await enforceOutboundRouteGuardrails(req, res, {
        authz,
        targets: taskRawInputs,
        allowPrivate,
        overrideBlackout: body.overrideBlackout === true,
        action: 'tasks:create'
      }))) {
        return;
      }

      let validatedTarget = rawTarget;
      const validatedTaskTargets = [];
      if (taskRawInputs.length > 0) {
        const validation = validateTargets(taskRawInputs, { allowPrivate });
        if (!validation.valid) {
          sendJson(res, 400, {
            error: validation.errors.join('; '),
            errors: validation.errors
          });
          return;
        }
        validatedTarget = validation.targets[0];
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const taskSourceIp = typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : null;
        const taskSourceIpMap = body.sourceIpMap && (typeof body.sourceIpMap === 'object' || typeof body.sourceIpMap === 'string')
          ? body.sourceIpMap
          : null;
        const resolvedIpsByTarget = new Map();
        for (const candidateUrl of validation.targets) {
          validatedTaskTargets.push(candidateUrl);
          const gate = evaluateAssetGate(candidateUrl, { rules: scopeRules });
          if (!gate.allowed) {
            sendJson(res, 403, { error: gate.reason, code: gate.code || 'TARGET_RULE_BLOCKED' });
            return;
          }

          const preDns = await resolveAndValidateTarget(candidateUrl, {
            resolver: dnsResolver,
            allowPrivate,
            ...(taskSourceIp ? { sourceIp: taskSourceIp } : {}),
            ...(taskSourceIpMap ? { sourceIpMap: taskSourceIpMap } : {})
          });
          if (!preDns.valid && preDns.code === 'INVALID_SOURCE_IP') {
            sendJson(res, 400, { error: preDns.reason, code: preDns.code });
            return;
          }
          if (!preDns.valid && preDns.code === 'DNS_REBIND_OR_PRIVATE_IP') {
            sendJson(res, 403, { error: preDns.reason, code: preDns.code });
            return;
          }
          if (Array.isArray(preDns.resolvedIps) && preDns.resolvedIps.length > 0) {
            resolvedIpsByTarget.set(candidateUrl, preDns.resolvedIps);
          }
          if (preDns.valid && Array.isArray(preDns.resolvedIps) && preDns.resolvedIps.length > 0) {
            const postDnsGate = evaluateAssetGate(
              { url: candidateUrl, hostname: preDns.hostname, resolvedIps: preDns.resolvedIps },
              { rules: scopeRules }
            );
            if (!postDnsGate.allowed) {
              sendJson(res, 403, { error: postDnsGate.reason, code: postDnsGate.code || 'TARGET_RULE_BLOCKED' });
              return;
            }
          }
        }
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: validatedTaskTargets,
          resolvedIpsByTarget,
          allowPrivate,
          checkBlackout: false,
          action: 'tasks:create'
        }))) {
          return;
        }
      }

      const profileIds = body.llm_profile_ids ?? body.llmProfileIds;
      const llmRotate = body.llm_rotate ?? body.llmRotate;

      try {
        const task = graphStore.createTask({
          title: rawTitle || `Task: ${validatedTarget}`,
          target: validatedTarget || null,
          goal: body.goal || '',
          mode: body.mode || 'auto',
          noise_profile: body.noise_profile || body.noiseProfile || noiseGovernor.profile || 'balanced',
          llm_profile_ids: Array.isArray(profileIds) ? profileIds : [],
          llm_rotate: Boolean(llmRotate),
          allow_private: allowPrivate,
          allowPrivate,
          scope: Array.isArray(body.scope) ? body.scope : undefined,
          constraints: Array.isArray(body.constraints) ? body.constraints : undefined
        });
        setTaskTenant(task.id, authEnabled ? authz.tenantId : 'default');
        taskAllowPrivateMap.set(task.id, allowPrivate);

        if (Array.isArray(profileIds) || llmRotate !== undefined) {
          llmPool.configureTaskChain(task.id, {
            ...(Array.isArray(profileIds) ? { profileIds } : {}),
            ...(llmRotate !== undefined ? { llmRotate: Boolean(llmRotate) } : {})
          });
        }

        await agentEngine.decomposeGoals(task);

        if (body.autoRun === true || body.runLoop === true) {
          const taskDeploymentGuard = createDeploymentHopGuard({
            authz,
            allowPrivate,
            action: 'tasks:run'
          });
          agentEngine.runTaskLoop(task.id, {
            maxRounds: Number(body.maxRounds || 5),
            allowPrivate,
            ...(taskDeploymentGuard ? { deploymentGuardCheck: taskDeploymentGuard } : {}),
            getScopeRules: () => scopeRules,
            scopeRules: [...scopeRules]
          }).catch(() => {});
        }

        const graph = graphStore.getExplorationGraph(task.id);
        sendJson(res, 201, { task: withTaskAllowPrivate(graphStore.getTask(task.id)), graph });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    const taskMatch = pathname.match(/^\/api\/tasks\/([^/]+)$/);
    if (method === 'GET' && taskMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = decodeURIComponent(taskMatch[1]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const sinceSeq = Number(parsedUrl.searchParams.get('sinceSeq') || 0);
      sendJson(res, 200, {
        task: withTaskAllowPrivate(task),
        graph: graphStore.getExplorationGraph(taskId),
        activity: graphStore.listActivity(taskId, { sinceSeq }),
        coverage: graphStore.buildCoverageLedger(taskId),
        llmChain: llmPool.getTaskChain(taskId)
      });
      return;
    }

    const taskLlmMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/llm$/);
    if (method === 'PUT' && taskLlmMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const taskId = decodeURIComponent(taskLlmMatch[1]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const profileIds = body.profileIds ?? body.llm_profile_ids ?? body.llmProfileIds;
      const llmRotate = body.llmRotate ?? body.llm_rotate;
      const llmChain = llmPool.configureTaskChain(taskId, {
        ...(Array.isArray(profileIds) ? { profileIds } : {}),
        ...(llmRotate !== undefined ? { llmRotate: Boolean(llmRotate) } : {})
      });
      const updatedTask = graphStore.updateTask(taskId, {
        ...(Array.isArray(profileIds) ? { llm_profile_ids: profileIds } : {}),
        ...(llmRotate !== undefined ? { llm_rotate: Boolean(llmRotate) } : {})
      });
      sendJson(res, 200, { task: updatedTask, llmChain });
      return;
    }

    const taskPlanMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/plan$/);
    if (method === 'POST' && taskPlanMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const taskId = decodeURIComponent(taskPlanMatch[1]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;

      try {
        const plan = await agentEngine.planNextRound(taskId, {
          force: body.force !== undefined ? Boolean(body.force) : true
        });
        sendJson(res, 200, { plan, graph: graphStore.getExplorationGraph(taskId) });
      } catch (err) {
        sendJson(res, 500, { error: `Plan round failed: ${err.message}` });
      }
      return;
    }

    const taskSideQMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/sidequestion$/);
    if (method === 'POST' && taskSideQMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const taskId = decodeURIComponent(taskSideQMatch[1]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (!body.question || typeof body.question !== 'string' || !body.question.trim()) {
        sendJson(res, 400, { error: 'question is required' });
        return;
      }

      const graph = graphStore.getExplorationGraph(taskId);
      const contextSnapshot = body.contextSnapshot || {
        task: { id: task.id, title: task.title, target: task.target, goal: task.goal, status: task.status },
        nodes: graph.nodes,
        edges: graph.edges,
        activity: graphStore.listActivity(taskId, { limit: 30 }),
        coverage: graphStore.buildCoverageLedger(taskId)
      };

      try {
        const result = await sideQuestionService.askSideQuestion({
          taskId,
          question: body.question,
          contextSnapshot,
          llmPool
        });
        sendJson(res, 200, result);
      } catch (err) {
        const status = /No enabled LLM profile|No healthy LLM/i.test(err.message) ? 503 : 500;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    const intentSteerMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/intents\/([^/]+)\/steer$/);
    if (method === 'POST' && intentSteerMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const taskId = decodeURIComponent(intentSteerMatch[1]);
      const nodeId = decodeURIComponent(intentSteerMatch[2]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const node = graphStore.getNode(nodeId);
      if (!node || node.task_id !== taskId) {
        sendJson(res, 404, { error: 'Intent node not found' });
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (!body.instruction || typeof body.instruction !== 'string') {
        sendJson(res, 400, { error: 'instruction is required' });
        return;
      }
      const active = agentEngine.steerWork(nodeId, body.instruction);
      if (!active) {
        graphStore.appendActivity(taskId, {
          actor: 'operator',
          eventType: 'steer',
          nodeId,
          summary: body.instruction.slice(0, 160)
        });
      }
      sendJson(res, 200, { ok: true, active, taskId, nodeId, instruction: body.instruction });
      return;
    }

    const intentCancelMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/intents\/([^/]+)\/cancel$/);
    if (method === 'POST' && intentCancelMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const taskId = decodeURIComponent(intentCancelMatch[1]);
      const nodeId = decodeURIComponent(intentCancelMatch[2]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const node = graphStore.getNode(nodeId);
      if (!node || node.task_id !== taskId) {
        sendJson(res, 404, { error: 'Intent node not found' });
        return;
      }
      const result = agentEngine.killWork(taskId, nodeId);
      sendJson(res, 200, { ok: true, ...result, graph: graphStore.getExplorationGraph(taskId) });
      return;
    }

    // ── API: Dual-Graph & Asset DSL ──────────────────────────────────────────
    const explorationGraphMatch = pathname.match(/^\/api\/graph\/exploration\/([^/]+)$/);
    if (method === 'GET' && explorationGraphMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = decodeURIComponent(explorationGraphMatch[1]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const graph = graphStore.getExplorationGraph(taskId);
      if (parsedUrl.searchParams.get('fold') === 'true') {
        const currentRound = Number(parsedUrl.searchParams.get('round') || 1);
        const folded = foldColdGraph(graph, { graphStore, currentRound });
        sendJson(res, 200, {
          taskId,
          nodes: folded.nodes,
          edges: folded.edges,
          digests: folded.digests,
          foldedCount: folded.foldedCount,
          folded: true
        });
        return;
      }
      sendJson(res, 200, { taskId, ...graph, folded: false });
      return;
    }

    if (method === 'GET' && pathname === '/api/graph/coverage') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = parsedUrl.searchParams.get('taskId') || null;
      const companyId = parsedUrl.searchParams.get('companyId') || null;
      if (authEnabled && taskId) {
        const task = graphStore.getTask(taskId);
        if (task && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        if (!task) {
          sendJson(res, 404, { error: 'Task not found' });
          return;
        }
      }
      const coverageGraph = graphStore.getCoverageGraph({ taskId, companyId });
      if (authEnabled && !taskId) {
        const ownedAssetIds = getCallerOwnedAssetIds(authz.tenantId);
        const scopedNodes = (coverageGraph.nodes || []).filter(n => ownedAssetIds.has(n.id));
        const scopedEdges = (coverageGraph.edges || []).filter(
          e => ownedAssetIds.has(e.from) && ownedAssetIds.has(e.to)
        );
        const totalAssets = scopedNodes.length;
        const testedAssets = scopedNodes.filter(n => n.tested).length;
        const totalFindings = scopedNodes.reduce((acc, n) => acc + (Number(n.findingCount) || 0), 0);
        const totalAnchors = scopedNodes.reduce((acc, n) => acc + (Number(n.anchorCount) || 0), 0);
        const byType = {};
        for (const n of scopedNodes) {
          const t = n.asset_type || n.assetType || n.type || 'unknown';
          if (!byType[t]) byType[t] = { total: 0, tested: 0, findings: 0 };
          byType[t].total += 1;
          if (n.tested) byType[t].tested += 1;
          byType[t].findings += Number(n.findingCount) || 0;
        }
        sendJson(res, 200, {
          ...coverageGraph,
          nodes: scopedNodes,
          edges: scopedEdges,
          stats: {
            ...(coverageGraph.stats || {}),
            totalAssets,
            testedAssets,
            coveragePct: totalAssets > 0 ? Math.round((testedAssets / totalAssets) * 10000) / 100 : 0,
            totalFindings,
            totalAnchors,
            byType
          }
        });
        return;
      }
      sendJson(res, 200, coverageGraph);
      return;
    }

    const lineageMatch = pathname.match(/^\/api\/graph\/lineage\/([^/]+)\/([^/]+)$/);
    if (method === 'GET' && lineageMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = decodeURIComponent(lineageMatch[1]);
      const findingId = decodeURIComponent(lineageMatch[2]);
      const task = graphStore.getTask(taskId);
      if (!task) {
        sendJson(res, 404, { error: 'Task not found' });
        return;
      }
      if (authEnabled && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const lineage = graphStore.getFindingLineage(taskId, findingId);
      if (!lineage || !lineage.finding) {
        sendJson(res, 404, { error: 'Finding node not found' });
        return;
      }
      sendJson(res, 200, { taskId, findingId, ...lineage });
      return;
    }

    if (method === 'GET' && pathname === '/api/assets') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const dsl = parsedUrl.searchParams.get('dsl') || '';
      const taskId = parsedUrl.searchParams.get('taskId') || null;
      const assetType = parsedUrl.searchParams.get('type') || null;
      const inScopeOnly = parsedUrl.searchParams.get('inScope') === 'true';
      const limit = Number(parsedUrl.searchParams.get('limit') || 200);
      const offset = Number(parsedUrl.searchParams.get('offset') || 0);

      try {
        if (authEnabled) {
          if (taskId) {
            if ((graphStore.getTask(taskId) || taskTenants.has(taskId)) && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
              sendJson(res, 403, { error: 'Cross-tenant access denied' });
              return;
            }
            const result = graphStore.queryAssets({ dsl, taskId, assetType, inScopeOnly, limit, offset });
            sendJson(res, 200, { ...result, fields: FIELD_SPECS });
            return;
          }
          graphStore.queryAssets({ dsl, assetType, limit: 1, offset: 0 });
          const ownedAssetIds = getCallerOwnedAssetIds(authz.tenantId);
          if (ownedAssetIds.size === 0) {
            sendJson(res, 200, { items: [], total: 0, fields: FIELD_SPECS });
            return;
          }
          const allMatching = graphStore.queryAssets({
            dsl,
            assetType,
            inScopeOnly: false,
            limit: 100000,
            offset: 0
          });
          const filtered = (allMatching.items || []).filter(a => ownedAssetIds.has(a.id));
          const safeOffset = Math.max(0, Number(offset) || 0);
          const safeLimit = Number(limit) > 0 ? Number(limit) : 200;
          sendJson(res, 200, {
            items: filtered.slice(safeOffset, safeOffset + safeLimit),
            total: filtered.length,
            fields: FIELD_SPECS
          });
          return;
        }
        const result = graphStore.queryAssets({ dsl, taskId, assetType, inScopeOnly, limit, offset });
        sendJson(res, 200, { ...result, fields: FIELD_SPECS });
      } catch (err) {
        const status = err instanceof AssetDslError || err.name === 'AssetDslError' ? 400 : 500;
        sendJson(res, status, { error: err.message, fields: FIELD_SPECS });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/assets/ingest') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const format = body.format || body.tool;
      const rawInput = body.rawInput !== undefined ? body.rawInput : body.output;
      if (!format || rawInput === undefined) {
        sendJson(res, 400, { error: 'format and rawInput are required' });
        return;
      }
      const taskId = body.taskId || null;
      if (authEnabled && taskId) {
        if ((graphStore.getTask(taskId) || taskTenants.has(taskId)) && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        setTaskTenant(taskId, authz.tenantId);
      }
      try {
        const parsed = ingestScanOutput(format, rawInput);
        const upsertedAssets = [];
        for (const asset of parsed.assets) {
          const saved = graphStore.upsertAsset(asset, { taskId });
          if (saved) {
            upsertedAssets.push(saved);
            recordAssetTenant(saved.id, authEnabled ? authz.tenantId : 'default');
          }
        }
        sendJson(res, 200, {
          format,
          assets: upsertedAssets,
          facts: parsed.facts,
          findings: parsed.findings,
          counts: {
            assets: upsertedAssets.length,
            facts: parsed.facts.length,
            findings: parsed.findings.length
          }
        });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    // ── API: Findings, S1 Evidence Receipts, Retests & Asset Tree ────────────
    if (method === 'GET' && pathname === '/api/findings/asset-tree') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = parsedUrl.searchParams.get('taskId') || null;
      const scanId = parsedUrl.searchParams.get('scanId') || null;
      const historyId = parsedUrl.searchParams.get('historyId') || null;

      let findings = [];
      let assets = [];

      if (scanId) {
        const job = jobs.get(scanId);
        if (authEnabled) {
          if (!job) {
            sendJson(res, 404, { error: 'Scan job not found' });
            return;
          }
          if (normalizeTenantId(job.tenantId) !== authz.tenantId) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          findings = Array.isArray(job.result?.results) ? job.result.results : [];
          const tId = job.result?.taskId;
          assets = tId ? graphStore.queryAssets({ taskId: tId, limit: 1000 }).items : [];
        } else if (job?.result?.results) {
          findings = job.result.results;
          const tId = job.result.taskId;
          assets = tId ? graphStore.queryAssets({ taskId: tId, limit: 1000 }).items : [];
        }
      } else if (historyId) {
        if (authEnabled && useInMemory) {
          sendJson(res, 404, { error: 'History record not found' });
          return;
        }
        const record = loadHistoryById(historyId, {
          tenantId: authz.tenantId,
          authEnabled,
          ...(options.historyDir || authEnabled ? { historyDir } : {})
        });
        if (!record) {
          sendJson(res, 404, { error: 'History record not found' });
          return;
        }
        findings = Array.isArray(record.results) ? record.results : [];
      } else if (taskId) {
        if (authEnabled) {
          const t = graphStore.getTask(taskId);
          if (!t) {
            sendJson(res, 404, { error: 'Task not found' });
            return;
          }
          if (!isTaskOwnedByTenant(taskId, authz.tenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
        }
        const nodes = graphStore.listNodes(taskId, { node_type: 'finding' });
        findings = nodes.map(n => ({
          id: n.id,
          ...(n.data && typeof n.data === 'object' ? n.data : {}),
          name: n.title,
          severity: n.severity || 'MEDIUM',
          status: n.status === 'verified' || n.status === 'confirmed' ? 'VULNERABLE' : 'SUSPICIOUS'
        }));
        assets = graphStore.queryAssets({ taskId, limit: 1000 }).items;
      } else if (authEnabled) {
        const tasks = graphStore.listTasks().filter(t => isTaskOwnedByTenant(t.id, authz.tenantId));
        const taskIdSet = new Set(tasks.map(t => t.id));
        for (const t of tasks) {
          const nodes = graphStore.listNodes(t.id, { node_type: 'finding' });
          for (const n of nodes) {
            findings.push({
              id: n.id,
              ...(n.data && typeof n.data === 'object' ? n.data : {}),
              name: n.title,
              severity: n.severity || 'MEDIUM',
              status: n.status === 'verified' || n.status === 'confirmed' ? 'VULNERABLE' : 'SUSPICIOUS'
            });
          }
        }
        for (const job of jobs.values()) {
          if (
            job?.status === 'completed' &&
            job.result &&
            Array.isArray(job.result.results) &&
            normalizeTenantId(job.tenantId) === authz.tenantId
          ) {
            const jobTaskId = job.result.taskId || `scan_${job.id}`;
            if (!taskIdSet.has(jobTaskId)) {
              findings.push(...job.result.results);
            }
          }
        }
        const ownedAssetIds = getCallerOwnedAssetIds(authz.tenantId);
        if (ownedAssetIds.size > 0) {
          assets = graphStore.queryAssets({ limit: 10000 }).items.filter(a => ownedAssetIds.has(a.id));
        }
      } else {
        const tasks = graphStore.listTasks();
        for (const t of tasks) {
          const nodes = graphStore.listNodes(t.id, { node_type: 'finding' });
          for (const n of nodes) {
            findings.push({
              id: n.id,
              ...(n.data && typeof n.data === 'object' ? n.data : {}),
              name: n.title,
              severity: n.severity || 'MEDIUM',
              status: n.status === 'verified' || n.status === 'confirmed' ? 'VULNERABLE' : 'SUSPICIOUS'
            });
          }
        }
        assets = graphStore.queryAssets({ limit: 1000 }).items;
      }

      sendJson(res, 200, buildFindingAssetTree(findings, assets));
      return;
    }

    const findingEvidenceMatch = pathname.match(/^\/api\/findings\/([^/]+)\/evidence$/);
    if (method === 'GET' && findingEvidenceMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const findingId = decodeURIComponent(findingEvidenceMatch[1]);
      const access = resolveFindingAccessForTenant(findingId, authz.tenantId);
      if (authEnabled && !access.allowed) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      sendJson(res, 200, sanitizeFindingEvidenceForApi(evidenceStore.getFindingEvidence(access.storageFindingId)));
      return;
    }

    if (method === 'POST' && findingEvidenceMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const findingId = decodeURIComponent(findingEvidenceMatch[1]);
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';
      if (authEnabled) {
        const prefixedMatch = String(findingId).match(/^tenant:([^:]+):/);
        if (prefixedMatch && normalizeTenantId(prefixedMatch[1]) !== callerTenantId) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
      }
      const existingOwner = resolveFindingTenant(findingId);
      if (authEnabled && existingOwner !== null && existingOwner !== callerTenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }

      const body = await parseJsonBody(req, res);
      if (!body) return;

      if (authEnabled && body.taskId) {
        const cleanTaskId = String(body.taskId).trim();
        const taskKnown = Boolean(
          graphStore.getTask(cleanTaskId) ||
          taskTenants.has(cleanTaskId) ||
          (cleanTaskId.startsWith('scan_') && jobs.has(cleanTaskId.slice(5)))
        );
        if (!taskKnown || !isTaskOwnedByTenant(cleanTaskId, callerTenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
      }
      if (authEnabled && body.scanId) {
        const cleanScanId = String(body.scanId).trim();
        const scanTaskId = `scan_${cleanScanId}`;
        const scanLookup = loadTenantScanOrHistoryRecord(cleanScanId, callerTenantId);
        const scanOwned = Boolean(
          !scanLookup.forbidden &&
          (scanLookup.record ||
            ((taskTenants.has(scanTaskId) || jobs.has(cleanScanId)) &&
              isTaskOwnedByTenant(scanTaskId, callerTenantId)))
        );
        if (scanLookup.forbidden || !scanOwned) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
      }

      const rawUrlForGuard =
        typeof body.url === 'string' && body.url.trim()
          ? body.url.trim()
          : (typeof body.snapshot?.url === 'string' && body.snapshot.url.trim()
            ? body.snapshot.url.trim()
            : null);

      if (!body.exchangeId && !body.snapshotId && rawUrlForGuard && (authEnabled || deployedMode)) {
        const effectiveAllowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const syntaxCheck = validateTargetUrl(rawUrlForGuard, { allowPrivate: true });
        if (!syntaxCheck.valid) {
          const isImds = /Cloud metadata or forbidden/i.test(syntaxCheck.error || '');
          sendJson(res, isImds ? 403 : 400, {
            error: syntaxCheck.error,
            ...(isImds ? { code: 'CLOUD_IMDS_BLOCKED' } : {})
          });
          return;
        }
        try {
          await enforceScanDeploymentGuardrails(
            buildScanGuardContext({
              tenantId: callerTenantId,
              principal: authz.principal,
              targets: [rawUrlForGuard],
              allowPrivate: effectiveAllowPrivate,
              skipQuota: true
            })
          );
        } catch (guardErr) {
          const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
          sendJson(res, status, { error: guardErr.message, ...(guardErr?.code ? { code: guardErr.code } : {}) });
          return;
        }
        const urlPolicyCheck = validateTargetUrl(rawUrlForGuard, { allowPrivate: effectiveAllowPrivate });
        if (!urlPolicyCheck.valid) {
          sendJson(res, 403, {
            error: urlPolicyCheck.error,
            code: 'PRIVATE_TARGET_FORBIDDEN'
          });
          return;
        }
      }

      const storageFindingId = authEnabled && existingOwner === null
        ? makeTenantScopedFindingId(callerTenantId, findingId)
        : findingId;

      try {
        let snapshot = null;
        if (body.exchangeId) {
          const ex = trafficStore.getExchange(body.exchangeId, { includeBodies: false });
          if (authEnabled && ex && !isExchangeOwnedByTenant(ex, callerTenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          snapshot = evidenceStore.captureSnapshotFromExchange(body.exchangeId, {
            taskId: body.taskId || null
          });
        } else if (body.snapshotId) {
          snapshot = evidenceStore.getSnapshot(body.snapshotId);
          if (!snapshot) {
            sendJson(res, 404, { error: `Snapshot not found: ${body.snapshotId}` });
            return;
          }
          if (authEnabled && !isSnapshotOwnedByTenant(snapshot, callerTenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
        } else {
          if (!body.url) {
            sendJson(res, 400, { error: 'exchangeId, snapshotId, or raw snapshot url is required' });
            return;
          }
          snapshot = evidenceStore.createSnapshot({
            taskId: body.taskId || null,
            method: body.method || 'GET',
            url: body.url,
            statusCode: body.statusCode ?? body.status ?? 200,
            reqHeaders: body.reqHeaders || {},
            resHeaders: body.resHeaders || {},
            reqBody: body.reqBody || '',
            resBody: body.resBody ?? body.responseBody ?? ''
          });
        }
        setSnapshotTenant(snapshot.id, callerTenantId);
        setFindingTenant(storageFindingId, callerTenantId);

        const safeQuote = typeof body.quote === 'string'
          ? redactOastCallbackSignaturesInText(body.quote)
          : '';
        const safeQuotes = Array.isArray(body.evidenceQuotes)
          ? body.evidenceQuotes.map(q => redactOastCallbackSignaturesInText(String(q ?? '')))
          : (safeQuote ? [safeQuote] : []);

        const binding = evidenceStore.bindEvidence({
          findingId: storageFindingId,
          snapshotId: snapshot.id,
          role: body.role || 'proof',
          quote: safeQuote,
          note: typeof body.note === 'string' ? redactOastCallbackSignaturesInText(body.note) : ''
        });

        let verification = null;
        if (body.verify !== false) {
          verification = evidenceStore.verifyFindingReceipts(storageFindingId, {
            poeLevel: body.poeLevel ?? 3,
            evidenceQuotes: safeQuotes
          });
        }

        sendJson(res, 200, {
          binding: sanitizeEvidenceBindingForApi(binding),
          snapshot: sanitizeEvidenceSnapshotForApi(snapshot),
          verification: sanitizeVerificationAssessmentForApi(verification),
          evidence: sanitizeFindingEvidenceForApi(evidenceStore.getFindingEvidence(storageFindingId))
        });
      } catch (err) {
        sendJson(res, 400, { error: redactOastCallbackSignaturesInText(err.message) });
      }
      return;
    }

    const findingVerifyMatch = pathname.match(/^\/api\/findings\/([^/]+)\/verify$/);
    if (method === 'POST' && findingVerifyMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const findingId = decodeURIComponent(findingVerifyMatch[1]);
      const access = resolveFindingAccessForTenant(findingId, authz.tenantId);
      if (authEnabled && !access.allowed) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;

      try {
        const safeQuotes = Array.isArray(body.evidenceQuotes)
          ? body.evidenceQuotes.map(q => redactOastCallbackSignaturesInText(String(q ?? '')))
          : [];
        const assessment = evidenceStore.verifyFindingReceipts(access.storageFindingId, {
          poeLevel: body.poeLevel ?? 3,
          evidenceQuotes: safeQuotes
        });
        sendJson(res, 200, {
          assessment: sanitizeVerificationAssessmentForApi(assessment),
          evidence: sanitizeFindingEvidenceForApi(evidenceStore.getFindingEvidence(access.storageFindingId))
        });
      } catch (err) {
        sendJson(res, 400, { error: redactOastCallbackSignaturesInText(err.message) });
      }
      return;
    }

    const findingRetestMatch = pathname.match(/^\/api\/findings\/([^/]+)\/retest$/);
    if (method === 'POST' && findingRetestMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const findingId = decodeURIComponent(findingRetestMatch[1]);
      const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';
      const access = resolveFindingAccessForTenant(findingId, authz.tenantId);
      if (authEnabled && !access.allowed) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;

      const blackoutGate = enforceScanBlackoutPolicy({
        principal: authz.principal,
        overrideBlackout: body.overrideBlackout === true,
        tenantId: callerTenantId,
        resource: `finding:${findingId}:retest`
      });
      if (!blackoutGate.ok) {
        sendJson(res, blackoutGate.status, blackoutGate.payload);
        return;
      }

      const existingEv = evidenceStore.getFindingEvidence(access.storageFindingId);
      const proofBindings = (existingEv?.bindings || []).filter(b => b.role === 'proof' && b.snapshot);
      const targetBinding =
        proofBindings[proofBindings.length - 1] ||
        (existingEv?.bindings || []).find(b => (b.role === 'proof' || b.role === 'verification') && b.snapshot);
      if (!targetBinding || !targetBinding.snapshot) {
        sendJson(res, 404, { error: `No bound proof snapshot found for finding: "${findingId}"` });
        return;
      }

      const proofSnap = targetBinding.snapshot;
      const linkedExchange = proofSnap.exchangeId
        ? trafficStore.getExchange(proofSnap.exchangeId, { includeBodies: false })
        : null;
      const retestTargets = Array.from(new Set([proofSnap.url, linkedExchange?.url].filter(Boolean)));
      const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;

      try {
        await enforceScanDeploymentGuardrails(
          buildScanGuardContext({
            tenantId: callerTenantId,
            principal: authz.principal,
            targets: retestTargets,
            allowPrivate,
            skipQuota: true
          })
        );
      } catch (guardErr) {
        const status = guardErr instanceof DeploymentGuardError ? guardErr.statusCode : 403;
        sendJson(res, status, { error: guardErr.message, ...(guardErr?.code ? { code: guardErr.code } : {}) });
        return;
      }

      const targetPinStore = new TargetPinStore({ allowPrivate });
      const dnsResolver = options.retestOptions?.dnsResolver ?? options.dnsResolver ?? null;
      const validateUrl = createDeploymentValidateUrlWrapper({
        callerTenantId,
        principal: authz.principal,
        allowPrivate,
        dnsResolver,
        targetPinStore
      });

      const fetchCtx = buildRetestFetchOptions({
        allowPrivate,
        dnsResolver,
        targetPinStore,
        timeout: options.retestOptions?.timeoutMs ?? options.retestOptions?.timeout ?? 15000,
        deploymentGuardCheck: createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'finding:retest'
        })
      });

      try {
        const safeEvidenceQuotes = Array.isArray(body.evidenceQuotes)
          ? body.evidenceQuotes.map(q => redactOastCallbackSignaturesInText(String(q ?? '')))
          : null;
        const retest = await evidenceStore.retestFinding(access.storageFindingId, {
          ...(options.retestOptions || {}),
          ...(fetchCtx.fetcher ? { fetcher: fetchCtx.fetcher } : {}),
          pinnedDialer: fetchCtx.pinnedDialer,
          dnsResolver,
          targetPinStore,
          allowPrivate,
          validateUrl,
          guard: scopeRules.length ? scopeRules : null,
          ...(safeEvidenceQuotes ? { evidenceQuotes: safeEvidenceQuotes } : {})
        });
        sendJson(res, 200, {
          retest: sanitizeRetestRecordForApi(retest),
          evidence: sanitizeFindingEvidenceForApi(evidenceStore.getFindingEvidence(access.storageFindingId))
        });
      } catch (err) {
        const msg = redactOastCallbackSignaturesInText(err.message || '');
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : /No bound proof snapshot/i.test(msg)
            ? 404
            : err?.isGovernanceBlock || /blocked by/i.test(msg)
              ? 403
              : 400;
        sendJson(res, status, { error: msg });
      } finally {
        fetchCtx.cleanup();
      }
      return;
    }

    // ── API: Traffic Store, Rewrite Rules & RFC-9110 Replay ──────────────────
    if (method === 'GET' && pathname === '/api/traffic') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = parsedUrl.searchParams.get('taskId') || undefined;
      if (authEnabled && taskId && (graphStore.getTask(taskId) || taskTenants.has(taskId)) && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const host = parsedUrl.searchParams.get('host') || undefined;
      const methodFilter = parsedUrl.searchParams.get('method') || undefined;
      const statusParam = parsedUrl.searchParams.get('status');
      let status;
      if (statusParam !== null && statusParam.trim() !== '') {
        const trimmedStatus = statusParam.trim();
        if (/^[1-5]xx$/i.test(trimmedStatus)) {
          status = trimmedStatus.toLowerCase();
        } else if (/^\d+$/.test(trimmedStatus)) {
          status = Number(trimmedStatus);
        } else {
          sendJson(res, 400, { error: `Invalid status filter "${statusParam}". Expected numeric status or 1xx-5xx.` });
          return;
        }
      }
      const search = parsedUrl.searchParams.get('search') || undefined;
      const source = parsedUrl.searchParams.get('source') || undefined;
      const limit = Number(parsedUrl.searchParams.get('limit') || 100);
      const offset = Number(parsedUrl.searchParams.get('offset') || 0);

      if (authEnabled) {
        const allMatching = trafficStore.queryExchanges({
          taskId,
          host,
          method: methodFilter,
          status,
          search,
          source,
          limit: 100000,
          offset: 0
        });
        const scoped = allMatching.filter(ex => isExchangeOwnedByTenant(ex, authz.tenantId));
        const safeOffset = Math.max(0, Number(offset) || 0);
        const safeLimit = Number(limit) > 0 ? Number(limit) : 100;
        const paged = scoped.slice(safeOffset, safeOffset + safeLimit);
        sendJson(res, 200, { exchanges: paged, items: paged, total: scoped.length });
        return;
      }

      const exchanges = trafficStore.queryExchanges({
        taskId,
        host,
        method: methodFilter,
        status,
        search,
        source,
        limit,
        offset
      });
      const total = typeof exchanges.total === 'number' ? exchanges.total : exchanges.length;
      sendJson(res, 200, { exchanges, items: exchanges, total });
      return;
    }

    if (method === 'GET' && pathname === '/api/traffic/hosts') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const taskId = parsedUrl.searchParams.get('taskId') || undefined;
      if (authEnabled) {
        if (taskId && (graphStore.getTask(taskId) || taskTenants.has(taskId)) && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const scoped = trafficStore
          .queryExchanges({ taskId, limit: 100000, offset: 0 })
          .filter(ex => isExchangeOwnedByTenant(ex, authz.tenantId));
        const hostMap = new Map();
        for (const ex of scoped) {
          const h = ex.host || 'unknown';
          let row = hostMap.get(h);
          if (!row) {
            row = {
              host: h,
              count: 0,
              total: 0,
              status2xx: 0,
              status3xx: 0,
              status4xx: 0,
              status5xx: 0,
              statusOther: 0,
              statusBreakdown: { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, other: 0 },
              lastSeenAt: ex.createdAt || null
            };
            hostMap.set(h, row);
          }
          row.count += 1;
          row.total += 1;
          const sc = Number(ex.statusCode);
          if (sc >= 200 && sc < 300) {
            row.status2xx += 1;
            row.statusBreakdown['2xx'] += 1;
          } else if (sc >= 300 && sc < 400) {
            row.status3xx += 1;
            row.statusBreakdown['3xx'] += 1;
          } else if (sc >= 400 && sc < 500) {
            row.status4xx += 1;
            row.statusBreakdown['4xx'] += 1;
          } else if (sc >= 500 && sc < 600) {
            row.status5xx += 1;
            row.statusBreakdown['5xx'] += 1;
          } else {
            row.statusOther += 1;
            row.statusBreakdown.other += 1;
          }
          if (ex.createdAt && (!row.lastSeenAt || ex.createdAt > row.lastSeenAt)) {
            row.lastSeenAt = ex.createdAt;
          }
        }
        const hosts = Array.from(hostMap.values()).sort((a, b) => b.total - a.total || a.host.localeCompare(b.host));
        sendJson(res, 200, { hosts });
        return;
      }
      const hosts = trafficStore.listHosts({ taskId });
      sendJson(res, 200, { hosts });
      return;
    }

    if (method === 'GET' && pathname === '/api/traffic/rewrite-rules') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const allRules = trafficStore.listRewriteRules();
      const rules = authEnabled
        ? allRules.filter(r => isRewriteRuleOwnedByTenant(r.id, authz.tenantId))
        : allRules;
      sendJson(res, 200, { rules });
      return;
    }

    if (method === 'POST' && pathname === '/api/traffic/rewrite-rules') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      try {
        const rule = trafficStore.addRewriteRule(body);
        if (rule?.id) {
          setRewriteRuleTenant(rule.id, authEnabled ? authz.tenantId : 'default');
        }
        sendJson(res, 201, { rule });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    const rewriteDeleteMatch = pathname.match(/^\/api\/traffic\/rewrite-rules\/([^/]+)$/);
    if (method === 'DELETE' && rewriteDeleteMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const ruleId = decodeURIComponent(rewriteDeleteMatch[1]);
      if (authEnabled) {
        const existingRule = trafficStore.listRewriteRules().find(r => r.id === ruleId);
        if (!existingRule) {
          sendJson(res, 404, { error: 'Rewrite rule not found' });
          return;
        }
        if (!isRewriteRuleOwnedByTenant(ruleId, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
      }
      const deleted = trafficStore.deleteRewriteRule(ruleId);
      if (!deleted) {
        sendJson(res, 404, { error: 'Rewrite rule not found' });
        return;
      }
      rewriteRuleTenants.delete(ruleId);
      persistTenantOwnership();
      sendJson(res, 200, { deleted: true, id: ruleId });
      return;
    }

    if (method === 'POST' && pathname === '/api/traffic/ingest') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (authEnabled) {
        const candidateTaskIds = new Set();
        if (typeof body.taskId === 'string' && body.taskId.trim()) candidateTaskIds.add(body.taskId.trim());
        if (Array.isArray(body)) {
          for (const item of body) {
            if (typeof item?.taskId === 'string' && item.taskId.trim()) candidateTaskIds.add(item.taskId.trim());
          }
        }
        for (const tid of candidateTaskIds) {
          if ((graphStore.getTask(tid) || taskTenants.has(tid)) && !isTaskOwnedByTenant(tid, authz.tenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
        }
      }
      try {
        const recorded = trafficStore.recordExternal(body);
        const list = Array.isArray(recorded) ? recorded : [recorded];
        const callerTenantId = authEnabled ? authz.tenantId : 'default';
        for (const ex of list) {
          if (ex?.id) {
            setExchangeTenant(ex.id, callerTenantId);
          }
        }
        const count = list.length;
        const passiveFindings = [];
        if (body.passiveScan !== false) {
          for (const ex of list) {
            const findings = analyzePassiveExchange(ex);
            for (const f of findings) {
              passiveFindings.push({ exchangeId: ex.id, url: ex.url, ...f });
            }
          }
        }
        sendJson(res, 201, { recorded, count, ingested: count, passiveFindings });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    if (method === 'GET' && pathname === '/api/traffic/export.har') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const host = parsedUrl.searchParams.get('host') || '';
      const taskId = parsedUrl.searchParams.get('taskId') || '';
      const limit = Number(parsedUrl.searchParams.get('limit') || 200);
      if (authEnabled && taskId && (graphStore.getTask(taskId) || taskTenants.has(taskId)) && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const har = trafficStore.exportHar({
        host,
        taskId,
        limit: authEnabled && !taskId ? 500 : limit
      });
      if (authEnabled && har?.log && Array.isArray(har.log.entries)) {
        const maxCap = Math.min(500, Math.max(1, Number(limit) || 200));
        har.log.entries = har.log.entries
          .filter(entry => {
            const ex = entry?._exchangeId ? trafficStore.getExchange(entry._exchangeId, { includeBodies: false }) : null;
            return ex && isExchangeOwnedByTenant(ex, authz.tenantId);
          })
          .slice(0, maxCap);
      }
      applySecurityHeaders(res, { isHttps: isHttpsRequest(req) });
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="secscan-traffic.har"'
      });
      res.end(JSON.stringify(har, null, 2));
      return;
    }

    if (method === 'GET' && pathname === '/api/traffic/templates') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const host = parsedUrl.searchParams.get('host') || '';
      const taskId = parsedUrl.searchParams.get('taskId') || '';
      const limit = Number(parsedUrl.searchParams.get('limit') || 100);
      if (authEnabled && taskId && (graphStore.getTask(taskId) || taskTenants.has(taskId)) && !isTaskOwnedByTenant(taskId, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      if (authEnabled && !taskId) {
        const scoped = trafficStore
          .queryExchanges({ host: host || undefined, limit: 2000, offset: 0 })
          .filter(ex => isExchangeOwnedByTenant(ex, authz.tenantId));
        const groups = new Map();
        for (const r of scoped) {
          const rawPath = String(r.path || r.url || '/');
          const urlTemplate = rawPath.split('?')[0].replace(/\/\d+(?=\/|$)/g, '/{id}');
          const key = `${r.host}||${r.method}||${urlTemplate}`;
          let g = groups.get(key);
          if (!g) {
            g = {
              host: r.host,
              method: r.method,
              urlTemplate,
              intruderTemplateUrl: String(r.url || '').replace(/\/\d+(?=\/|$|\?)/g, '/§1§'),
              count: 0,
              sampleUrl: r.url,
              sampleExchangeId: r.id,
              statuses: {},
              lastSeenAt: r.createdAt
            };
            groups.set(key, g);
          }
          g.count += 1;
          const sc = String(r.statusCode ?? 0);
          g.statuses[sc] = (g.statuses[sc] || 0) + 1;
        }
        const maxItems = Math.min(500, Math.max(1, Number(limit) || 100));
        const templates = Array.from(groups.values())
          .sort((a, b) => b.count - a.count || a.urlTemplate.localeCompare(b.urlTemplate))
          .slice(0, maxItems);
        sendJson(res, 200, { templates, count: templates.length });
        return;
      }
      const templates = trafficStore.listUrlTemplates({ host, taskId, limit });
      sendJson(res, 200, { templates, count: templates.length });
      return;
    }

    const trafficStreamMatch = pathname.match(/^\/api\/traffic\/([^/]+)\/stream-messages$/);
    if (trafficStreamMatch) {
      const authz = requirePrincipalAuthz(req, res, method === 'GET' ? 'scans:read' : 'scans:write');
      if (!authz) return;
      const exchangeId = decodeURIComponent(trafficStreamMatch[1]);
      if (authEnabled) {
        const ex = trafficStore.getExchange(exchangeId, { includeBodies: false });
        if (ex && !isExchangeOwnedByTenant(ex, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        if (!ex) {
          sendJson(res, 404, { error: 'Traffic exchange not found' });
          return;
        }
      }
      if (method === 'GET') {
        const messages = trafficStore.listStreamMessages(exchangeId);
        sendJson(res, 200, { exchangeId, messages, count: messages.length });
        return;
      }
      if (method === 'POST') {
        const body = await parseJsonBody(req, res);
        if (!body) return;
        const msg = trafficStore.recordStreamMessage({
          exchangeId,
          direction: body.direction || 's2c',
          seq: Number(body.seq ?? 0),
          payload: String(body.payload ?? '')
        });
        sendJson(res, 201, { message: msg });
        return;
      }
    }

    const trafficPassiveMatch = pathname.match(/^\/api\/traffic\/([^/]+)\/passive$/);
    if (method === 'GET' && trafficPassiveMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const exchangeId = decodeURIComponent(trafficPassiveMatch[1]);
      if (authEnabled) {
        const ex = trafficStore.getExchange(exchangeId, { includeBodies: false });
        if (!ex) {
          sendJson(res, 404, { error: 'Traffic exchange not found' });
          return;
        }
        if (!isExchangeOwnedByTenant(ex, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
      }
      const findings = trafficStore.analyzeExchangePassive(exchangeId);
      sendJson(res, 200, { exchangeId, findings, count: findings.length });
      return;
    }

    const trafficReplayMatch = pathname.match(/^\/api\/traffic\/([^/]+)\/replay$/);
    if (method === 'POST' && trafficReplayMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const exchangeId = decodeURIComponent(trafficReplayMatch[1]);
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      try {
        let replayOverrides = { ...body };
        let rewriteInfo = { applied: false, taintedSensitive: false, appliedRules: [] };
        const original = trafficStore.getExchange(exchangeId, { includeBodies: true });
        if (authEnabled && original && !isExchangeOwnedByTenant(original, authz.tenantId)) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const callerHasRewriteRules = !authEnabled || trafficStore.listRewriteRules().some(r => isRewriteRuleOwnedByTenant(r.id, authz.tenantId));
        if (original && body.applyRewrites !== false && callerHasRewriteRules) {
          const rewritten = trafficStore.applyRewrites(
            {
              method: body.method || original.method,
              url: body.url || original.url,
              headers: { ...(original.reqHeaders || {}), ...(body.headers || body.reqHeaders || {}) },
              body: body.body ?? body.reqBody ?? original.reqBody ?? ''
            },
            'request'
          );
          if (rewritten.rewriteApplied) {
            replayOverrides = {
              ...replayOverrides,
              method: rewritten.method,
              url: rewritten.url,
              headers: rewritten.headers,
              body: rewritten.body
            };
            rewriteInfo = {
              applied: true,
              taintedSensitive: Boolean(rewritten.taintedSensitive),
              appliedRules: rewritten.appliedRules || []
            };
          }
        }
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const effectiveReplayUrl = replayOverrides.url || body.url || original?.url || '';
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: effectiveReplayUrl ? [effectiveReplayUrl] : [],
          allowPrivate,
          overrideBlackout: body.overrideBlackout === true,
          action: 'traffic:replay'
        }))) {
          return;
        }
        const callerTenantId = authEnabled ? normalizeTenantId(authz.tenantId) : 'default';
        const targetPinStore = new TargetPinStore({ allowPrivate });
        const dnsResolver = options.retestOptions?.dnsResolver ?? options.dnsResolver ?? null;
        const validateUrl = createDeploymentValidateUrlWrapper({
          callerTenantId,
          principal: authz.principal,
          allowPrivate,
          dnsResolver,
          targetPinStore
        });
        const followRedirects = body.followRedirects !== undefined
          ? Boolean(body.followRedirects)
          : options.retestOptions?.followRedirects !== undefined
            ? Boolean(options.retestOptions.followRedirects)
            : Number(options.retestOptions?.maxRedirects) === 0;
        const fetchCtx = buildRetestFetchOptions({
          allowPrivate,
          dnsResolver,
          targetPinStore,
          timeout: options.retestOptions?.timeoutMs ?? options.retestOptions?.timeout ?? 15000,
          deploymentGuardCheck: createDeploymentHopGuard({
            authz,
            allowPrivate,
            action: 'traffic:replay'
          })
        });
        let result;
        try {
          result = await trafficStore.replayRequest(exchangeId, replayOverrides, {
            ...(options.retestOptions || {}),
            ...(fetchCtx.fetcher ? { fetcher: fetchCtx.fetcher } : {}),
            pinnedDialer: fetchCtx.pinnedDialer,
            followRedirects,
            dnsResolver,
            targetPinStore,
            allowPrivate,
            validateUrl,
            guard: scopeRules.length ? scopeRules : null
          });
        } finally {
          fetchCtx.cleanup();
        }
        const replayedId = result?.replayedExchange?.id || result?.exchange?.id || result?.exchangeId;
        if (replayedId) {
          setExchangeTenant(replayedId, authEnabled ? authz.tenantId : 'default');
        }
        sendJson(res, 200, { ...result, rewrite: rewriteInfo });
      } catch (err) {
        const msg = redactOastCallbackSignaturesInText(err.message || '');
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : /Exchange not found/i.test(msg)
            ? 404
            : /Maximum redirect limit/i.test(msg)
              ? 400
              : err?.isGovernanceBlock || /blocked by/i.test(msg)
                ? 403
                : 400;
        sendJson(res, status, { error: msg, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    const trafficGetMatch = pathname.match(/^\/api\/traffic\/([^/]+)$/);
    if (method === 'GET' && trafficGetMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const exchangeId = decodeURIComponent(trafficGetMatch[1]);
      const exchange = trafficStore.getExchange(exchangeId, { includeBodies: true });
      if (!exchange) {
        sendJson(res, 404, { error: 'Traffic exchange not found' });
        return;
      }
      if (authEnabled && !isExchangeOwnedByTenant(exchange, authz.tenantId)) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      sendJson(res, 200, { exchange: sanitizeTrafficExchangeForApi(exchange) });
      return;
    }

    // ── API: Multi-LLM Pool, Guardrails, Noise Governor & Skills ─────────────
    if (method === 'GET' && pathname === '/api/llm/pool') {
      const authz = requirePrincipalAuthz(req, res, 'llm:manage');
      if (!authz) return;
      sendJson(res, 200, {
        ...llmPool.getPoolStatus(),
        usage: llmRecorder.getUsageSummary()
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/llm/profiles') {
      const authz = requirePrincipalAuthz(req, res, 'llm:manage');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (!body.id && typeof body.name === 'string' && body.name.trim()) {
        body.id = body.name.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-');
      }
      if (!body.id) {
        sendJson(res, 400, { error: 'LLM profile id is required' });
        return;
      }
      try {
        llmPool.upsertProfile(body);
        const status = llmPool.getPoolStatus();
        const profile = status.profiles.find(p => p.id === String(body.id)) || null;
        sendJson(res, 200, { ...status, profile });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    const llmProfileResetMatch = pathname.match(/^\/api\/llm\/profiles\/([^/]+)\/reset$/);
    if (method === 'POST' && llmProfileResetMatch) {
      const authz = requirePrincipalAuthz(req, res, 'llm:manage');
      if (!authz) return;
      const profileId = decodeURIComponent(llmProfileResetMatch[1]);
      if (!llmPool.getProfile(profileId)) {
        sendJson(res, 404, { error: 'LLM profile not found' });
        return;
      }
      llmPool.resetBreaker(profileId);
      sendJson(res, 200, { reset: true, id: profileId, ...llmPool.getPoolStatus() });
      return;
    }

    const llmProfileMatch = pathname.match(/^\/api\/llm\/profiles\/([^/]+)$/);
    if (method === 'DELETE' && llmProfileMatch) {
      const authz = requirePrincipalAuthz(req, res, 'llm:manage');
      if (!authz) return;
      const profileId = decodeURIComponent(llmProfileMatch[1]);
      if (!llmPool.getProfile(profileId)) {
        sendJson(res, 404, { error: 'LLM profile not found' });
        return;
      }
      llmPool.removeProfile(profileId);
      sendJson(res, 200, { deleted: true, id: profileId, ...llmPool.getPoolStatus() });
      return;
    }

    if (method === 'GET' && pathname === '/api/guard/settings') {
      const authz = requirePrincipalAuthz(req, res, 'guard:manage');
      if (!authz) return;
      sendJson(res, 200, {
        noise: noiseGovernor.snapshot(),
        noiseProfile: noiseGovernor.profile,
        scopeRules,
        interceptRules,
        skills: typeof skillRegistry.listSkills === 'function' ? skillRegistry.listSkills() : []
      });
      return;
    }

    if (method === 'PUT' && pathname === '/api/guard/settings') {
      const authz = requirePrincipalAuthz(req, res, 'guard:manage');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;

      try {
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }

        const requestedProfile = body.noiseProfile ?? body.profile ?? body.noise?.profile;
        let nextGovernor = noiseGovernor;
        if (requestedProfile !== undefined) {
          if (typeof requestedProfile !== 'string' && typeof requestedProfile !== 'number') {
            sendJson(res, 400, {
              error: `Invalid noiseProfile "${requestedProfile}". Expected off, quiet, balanced, or aggressive.`
            });
            return;
          }
          const normalizedProfile = String(requestedProfile).trim().toLowerCase();
          if (!Object.hasOwn(NOISE_PROFILES, normalizedProfile)) {
            sendJson(res, 400, {
              error: `Invalid noiseProfile "${requestedProfile}". Expected off, quiet, balanced, or aggressive.`
            });
            return;
          }
          if (
            body.noiseConfig !== undefined &&
            (typeof body.noiseConfig !== 'object' || body.noiseConfig === null || Array.isArray(body.noiseConfig))
          ) {
            sendJson(res, 400, { error: 'noiseConfig must be a JSON object' });
            return;
          }
          nextGovernor = new NoiseGovernor({
            profile: normalizedProfile,
            ...(body.noiseConfig && typeof body.noiseConfig === 'object' ? body.noiseConfig : {})
          });
        }

        let nextScopeRules = scopeRules;
        if (body.scopeRules !== undefined) {
          if (!Array.isArray(body.scopeRules)) {
            sendJson(res, 400, { error: 'scopeRules must be an array' });
            return;
          }
          nextScopeRules = normalizeScopeRules(body.scopeRules);
        }

        let nextInterceptRules = interceptRules;
        if (body.interceptRules !== undefined) {
          if (!Array.isArray(body.interceptRules)) {
            sendJson(res, 400, { error: 'interceptRules must be an array' });
            return;
          }
          nextInterceptRules = body.interceptRules;
        }

        noiseGovernor = nextGovernor;
        scopeRules = nextScopeRules;
        interceptRules = nextInterceptRules;

        sendJson(res, 200, {
          noise: noiseGovernor.snapshot(),
          noiseProfile: noiseGovernor.profile,
          scopeRules,
          interceptRules
        });
      } catch (err) {
        sendJson(res, 400, { error: err?.message || 'Invalid guard settings payload' });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/guard/evaluate') {
      const body = await parseJsonBody(req, res);
      if (!body) return;

      const mode = body.mode ? String(body.mode).trim().toLowerCase() : null;
      const hasTarget = body.target !== undefined || body.url !== undefined;
      const hasRisk = body.toolName !== undefined || body.tool !== undefined || body.method !== undefined;
      const hasJev = body.jevAnswers !== undefined || body.answers !== undefined || body.q1_in_scope !== undefined;
      const hasIntercept = body.command !== undefined;
      const applicableCount = [hasTarget, hasRisk, hasJev, hasIntercept].filter(Boolean).length;

      const evalRules = Array.isArray(body.rules) ? normalizeScopeRules(body.rules) : scopeRules;
      const includeBuiltinDeny = body.includeBuiltinDeny !== undefined ? Boolean(body.includeBuiltinDeny) : true;

      if (mode === 'all' || (!mode && applicableCount >= 2)) {
        const gateResult = hasTarget
          ? evaluateAssetGate(body.target ?? body.url, { rules: evalRules, includeBuiltinDeny })
          : { allowed: true, matchedRule: null, code: 'TARGET_SKIPPED', reason: 'No target provided' };

        const toolName = body.toolName || body.tool || body.method || 'http';
        const riskResult = scoreRisk(toolName, body.input || body);

        const rawJev = body.jevAnswers ?? body.answers ?? (body.q1_in_scope !== undefined ? body : null);
        const jevResult = hasJev || mode === 'all'
          ? decideClosed(normalizeJevAnswers(rawJev))
          : null;

        const interceptResult = hasIntercept
          ? evaluateInterceptRules(body.command ?? body, Array.isArray(body.rules) ? body.rules : interceptRules)
          : null;

        const allowed = Boolean(
          gateResult.allowed &&
          (jevResult ? jevResult.approved : true) &&
          (interceptResult ? interceptResult.allowed : true)
        );

        sendJson(res, 200, {
          mode: 'all',
          allowed,
          gate: gateResult,
          risk: riskResult,
          ...(jevResult ? { jev: jevResult } : {}),
          ...(interceptResult ? { intercept: interceptResult } : {})
        });
        return;
      }

      if (mode === 'asset' || (!mode && hasTarget)) {
        const targetInput = body.target ?? body.url;
        const result = evaluateAssetGate(targetInput, {
          rules: evalRules,
          includeBuiltinDeny
        });
        sendJson(res, 200, { mode: 'asset', result, ...result });
        return;
      }

      if (mode === 'jev' || (!mode && hasJev)) {
        const answers = normalizeJevAnswers(body.jevAnswers || body.answers || body);
        const result = decideClosed(answers);
        sendJson(res, 200, { mode: 'jev', result, ...result });
        return;
      }

      if (mode === 'intercept' || (!mode && hasIntercept)) {
        const rules = Array.isArray(body.rules) ? body.rules : interceptRules;
        const result = evaluateInterceptRules(body.command ?? body, rules);
        sendJson(res, 200, { mode: 'intercept', result, ...result });
        return;
      }

      if (mode === 'risk' || (!mode && hasRisk)) {
        const toolName = body.toolName || body.tool || body.method || 'http';
        const result = scoreRisk(toolName, body.input || body);
        sendJson(res, 200, { mode: 'risk', result, ...result });
        return;
      }

      sendJson(res, 400, {
        error: mode
          ? `Unsupported guard mode "${body.mode}". Expected asset, risk, jev, intercept, or all.`
          : 'Provide target/url (asset gate), toolName/method (risk), command (intercept), or jevAnswers (closed-world JEV).'
      });
      return;
    }

    // ── API: System Doctor & Target Connectivity Triage ──────────────────────
    if ((method === 'GET' || method === 'POST') && pathname === '/api/system/doctor') {
      const authz = requirePrincipalAuthz(req, res, 'system:doctor');
      if (!authz) return;
      let probeWrites = false;
      if (method === 'POST') {
        const body = await parseOptionalJsonBody(req, res);
        if (!body) return;
        if (typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        probeWrites = body.probeWrites !== undefined ? Boolean(body.probeWrites) : true;
        if (probeWrites) {
          const probeAuthz = requirePrincipalAuthz(req, res, 'system:doctor:probe');
          if (!probeAuthz) return;
        }
      }
      try {
        const report = await runSystemDoctor({
          allowPrivate: defaultAllowPrivate,
          llmPool,
          historyDir,
          probeWrites
        });
        sendJson(res, 200, report);
      } catch (err) {
        sendJson(res, 500, { error: `System doctor failed: ${err.message}` });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/system/diagnose-target') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const normalizedTarget = typeof body.target === 'string' ? normalizeTargetInput(body.target) : '';
      if (!normalizedTarget) {
        sendJson(res, 400, { error: 'target URL string is required' });
        return;
      }
      const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
      if (!(await enforceOutboundRouteGuardrails(req, res, {
        authz,
        targets: [normalizedTarget],
        allowPrivate,
        overrideBlackout: body.overrideBlackout === true,
        action: 'system:diagnose-target'
      }))) {
        return;
      }
      if (authEnabled || deployedMode || requireDomainVerification) {
        const preDnsCheck = await prevalidateResolvedTarget(normalizedTarget, {
          allowPrivate,
          scopeRules,
          dnsResolver: agentDnsResolver
        });
        if (!preDnsCheck.ok) {
          sendJson(res, preDnsCheck.status, preDnsCheck.payload);
          return;
        }
        const resolvedIpsByTarget = new Map();
        if (Array.isArray(preDnsCheck.preDns?.resolvedIps) && preDnsCheck.preDns.resolvedIps.length > 0) {
          resolvedIpsByTarget.set(normalizedTarget, preDnsCheck.preDns.resolvedIps);
        }
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: [normalizedTarget],
          resolvedIpsByTarget,
          allowPrivate,
          checkBlackout: false,
          action: 'system:diagnose-target'
        }))) {
          return;
        }
      }
      try {
        const diagDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'system:diagnose-target'
        });
        const diag = await diagnoseTarget(normalizedTarget, {
          allowPrivate,
          dnsResolver: agentDnsResolver,
          scopeRules,
          ...(diagDeploymentGuard ? { deploymentGuardCheck: diagDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {})
        });
        sendJson(res, 200, diag);
      } catch (err) {
        sendJson(res, 500, { error: `Target diagnostics failed: ${err.message}` });
      }
      return;
    }

    // ── API: AI Remediation & Audience Summary ───────────────────────────────
    if (method === 'POST' && pathname === '/api/ai/remediate') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (!body.finding || typeof body.finding !== 'object' || Array.isArray(body.finding)) {
        sendJson(res, 400, { error: 'finding object is required' });
        return;
      }
      let resolvedStack = body.stack || null;
      let resolvedApiComm =
        (body.apiCommunication && typeof body.apiCommunication === 'object' && !Array.isArray(body.apiCommunication)
          ? body.apiCommunication
          : null) ||
        body.finding.apiCommunication ||
        (resolvedStack && typeof resolvedStack === 'object' ? resolvedStack.apiCommunication : null) ||
        null;

      if (body.scanId && typeof body.scanId === 'string' && body.scanId.trim()) {
        const sid = body.scanId.trim();
        const lookup = loadTenantScanOrHistoryRecord(sid, authz.tenantId);
        if (lookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const rec = lookup.record;
        if (rec) {
          if (!resolvedStack && rec.stacks) resolvedStack = rec.stacks;
          if (!resolvedApiComm) {
            resolvedApiComm = rec.apiCommunication || mergeApiCommunication(rec.stacks, rec.results);
          }
        }
      }

      const findingForAdvisor = resolvedApiComm && !body.finding.apiCommunication
        ? { ...body.finding, apiCommunication: resolvedApiComm }
        : body.finding;

      try {
        const solution = await aiAdvisor.generateFixSolution(findingForAdvisor, {
          audience: body.audience !== undefined ? body.audience : 'pro',
          stack: resolvedStack,
          tenantId: authz.tenantId,
          ...(resolvedApiComm ? { apiCommunication: resolvedApiComm } : {})
        });
        sendJson(res, 200, solution);
      } catch (err) {
        const status = err.code === 'INVALID_AUDIENCE' ? 400 : 500;
        sendJson(res, status, { error: err.message, ...(err.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/ai/summary') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      let scanData = null;
      if (body.scanId !== undefined && body.scanId !== null && String(body.scanId).trim()) {
        if (typeof body.scanId !== 'string') {
          sendJson(res, 400, { error: 'scanId must be a string' });
          return;
        }
        const sid = body.scanId.trim();
        const lookup = loadTenantScanOrHistoryRecord(sid, authz.tenantId);
        if (lookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const rec = lookup.record;
        if (rec) {
          const apiComm =
            rec.apiCommunication ||
            mergeApiCommunication(rec.stacks, rec.results) ||
            (body.apiCommunication && typeof body.apiCommunication === 'object' ? body.apiCommunication : null);
          scanData = {
            ...rec,
            ...(apiComm ? { apiCommunication: apiComm } : {})
          };
        } else {
          sendJson(res, 404, { error: `Scan or history record "${sid}" not found` });
          return;
        }
      } else if (body.scanResult && typeof body.scanResult === 'object' && !Array.isArray(body.scanResult)) {
        const apiComm =
          body.scanResult.apiCommunication ||
          (body.apiCommunication && typeof body.apiCommunication === 'object' ? body.apiCommunication : null) ||
          mergeApiCommunication(body.scanResult.stacks, body.scanResult.results);
        scanData = {
          ...body.scanResult,
          ...(apiComm ? { apiCommunication: apiComm } : {})
        };
      } else {
        sendJson(res, 400, { error: 'scanResult object or scanId string is required' });
        return;
      }

      try {
        const summary = await aiAdvisor.summarizeScanForAudience(scanData, {
          audience: body.audience !== undefined ? body.audience : 'beginner',
          tenantId: authz.tenantId
        });
        sendJson(res, 200, summary);
      } catch (err) {
        const status = err.code === 'INVALID_AUDIENCE' ? 400 : 500;
        sendJson(res, status, { error: err.message, ...(err.code ? { code: err.code } : {}) });
      }
      return;
    }

    if (method === 'POST' && pathname === '/api/ai/analyze-api') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      let apiData = null;
      let resolvedTarget = typeof body.target === 'string' && body.target.trim()
        ? body.target.trim().slice(0, 2048)
        : null;

      if (body.scanId !== undefined && body.scanId !== null && String(body.scanId).trim()) {
        if (typeof body.scanId !== 'string') {
          sendJson(res, 400, { error: 'scanId must be a string' });
          return;
        }
        const sid = body.scanId.trim();
        const lookup = loadTenantScanOrHistoryRecord(sid, authz.tenantId);
        if (lookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const rec = lookup.record;
        if (rec) {
          apiData =
            rec.apiCommunication ||
            mergeApiCommunication(rec.stacks, rec.results) ||
            { usesApi: false };
          if (!resolvedTarget && Array.isArray(rec.targets) && rec.targets[0]) {
            resolvedTarget = rec.targets[0];
          }
        } else {
          sendJson(res, 404, { error: `Scan or history record "${sid}" not found` });
          return;
        }
      } else if (body.apiCommunication !== undefined && body.apiCommunication !== null) {
        if (typeof body.apiCommunication !== 'object' || Array.isArray(body.apiCommunication)) {
          sendJson(res, 400, { error: 'apiCommunication must be a JSON object' });
          return;
        }
        apiData = capApiCommunicationInput(body.apiCommunication);
      } else if (resolvedTarget) {
        apiData = { usesApi: false };
      } else {
        sendJson(res, 400, { error: 'apiCommunication object, scanId, or target URL is required' });
        return;
      }

      try {
        const analysis = await aiAdvisor.analyzeApiCommunication(apiData, {
          target: resolvedTarget,
          audience: body.audience !== undefined ? body.audience : 'beginner'
        });
        sendJson(res, 200, analysis);
      } catch (err) {
        const status = err.code === 'INVALID_AUDIENCE' ? 400 : 500;
        sendJson(res, status, { error: err.message, ...(err.code ? { code: err.code } : {}) });
      }
      return;
    }

    // ── API: POST /api/ai/attack-paths (Chained Attack-Path Synthesizer) ─────
    if (method === 'POST' && pathname === '/api/ai/attack-paths') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      if (body.useLlm !== undefined && typeof body.useLlm !== 'boolean') {
        sendJson(res, 400, { error: 'useLlm must be a boolean' });
        return;
      }

      let findingsInput = null;
      if (body.findings !== undefined && body.findings !== null) {
        if (!Array.isArray(body.findings) && typeof body.findings !== 'object') {
          sendJson(res, 400, { error: 'findings must be an array or scan result object' });
          return;
        }
        findingsInput = body.findings;
      }

      let resolvedTarget = typeof body.target === 'string' && body.target.trim()
        ? body.target.trim().slice(0, 2048)
        : null;
      let resolvedStack = body.stacks ?? body.stack ?? null;

      if (body.scanId !== undefined && body.scanId !== null && String(body.scanId).trim()) {
        if (typeof body.scanId !== 'string') {
          sendJson(res, 400, { error: 'scanId must be a string' });
          return;
        }
        const sid = body.scanId.trim();
        const lookup = loadTenantScanOrHistoryRecord(sid, authz.tenantId);
        if (lookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const rec = lookup.record;
        if (!rec) {
          sendJson(res, 404, { error: `Scan or history record "${sid}" not found` });
          return;
        }
        if (!findingsInput) {
          findingsInput = Array.isArray(rec.results) ? rec.results : [];
        }
        if (!resolvedTarget && Array.isArray(rec.targets) && rec.targets[0]) {
          resolvedTarget = rec.targets[0];
        }
        if (!resolvedStack && rec.stacks) {
          resolvedStack = rec.stacks;
        }
      }

      if (!findingsInput) {
        sendJson(res, 400, { error: 'findings array or scanId string is required' });
        return;
      }

      try {
        const result = await aiAdvisor.synthesizeAttackPaths(
          findingsInput,
          { target: resolvedTarget, stack: resolvedStack },
          {
            tenantId: authz.tenantId,
            ...(body.audience !== undefined ? { audience: body.audience } : {}),
            ...(body.useLlm === false ? { llmPool: null } : {})
          }
        );
        sendJson(res, 200, { ...result });
      } catch (err) {
        const status = err.code === 'INVALID_AUDIENCE' ? 400 : 500;
        sendJson(res, status, { error: err.message, ...(err.code ? { code: err.code } : {}) });
      }
      return;
    }

    // ── API: POST /api/repo/audit (Local IaC & Secret Scanner) ───────────────
    if (method === 'POST' && pathname === '/api/repo/audit') {
      const authz = requirePrincipalAuthz(req, res, 'repo:audit');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      const rawRepoPath = typeof body.repoPath === 'string' ? body.repoPath.trim() : '';
      if (!rawRepoPath || rawRepoPath.includes('\0')) {
        sendJson(res, 400, { error: 'repoPath string is required' });
        return;
      }
      if (rawRepoPath.split(/[\\/]+/).includes('..')) {
        sendJson(res, 403, { error: 'Path traversal ("..") is not permitted in repoPath', code: 'REPO_AUDIT_PATH_FORBIDDEN' });
        return;
      }

      let maxFilesOpt;
      if (body.maxFiles !== undefined && body.maxFiles !== null) {
        const num = Number(body.maxFiles);
        if (!Number.isFinite(num) || num <= 0) {
          sendJson(res, 400, { error: 'maxFiles must be a positive integer' });
          return;
        }
        maxFilesOpt = Math.min(2000, Math.floor(num));
      }

      const isDeployedOrAuth = Boolean(
        authEnabled ||
        deployedMode ||
        (options.nodeEnv ?? process.env.NODE_ENV) === 'production'
      );
      const configuredAuditRoot = options.repoAuditRoot ?? process.env.SECSCAN_REPO_AUDIT_ROOT;
      const hasConfiguredAuditRoot = typeof configuredAuditRoot === 'string' && configuredAuditRoot.trim().length > 0;
      if (isDeployedOrAuth && !hasConfiguredAuditRoot) {
        sendJson(res, 403, {
          error: 'Repository auditing is disabled unless SECSCAN_REPO_AUDIT_ROOT is explicitly configured',
          code: 'REPO_AUDIT_ROOT_NOT_CONFIGURED'
        });
        return;
      }

      const effectiveAuditRoot = hasConfiguredAuditRoot ? configuredAuditRoot.trim() : process.cwd();
      const auditRoot = path.resolve(String(effectiveAuditRoot));
      const resolvedPath = path.resolve(auditRoot, rawRepoPath);

      const cmpPath = (p) => (process.platform === 'win32' ? p.toLowerCase() : p);
      const normRoot = cmpPath(auditRoot);
      const normTarget = cmpPath(resolvedPath);
      const rootPrefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
      if (normTarget !== normRoot && !normTarget.startsWith(rootPrefix)) {
        sendJson(res, 403, {
          error: 'Repository path must reside inside configured SECSCAN_REPO_AUDIT_ROOT',
          code: 'REPO_AUDIT_PATH_FORBIDDEN'
        });
        return;
      }

      let targetStat;
      try {
        targetStat = fs.lstatSync(resolvedPath);
      } catch (err) {
        sendJson(res, err?.code === 'ENOENT' ? 404 : 400, {
          error: `Unable to access repository path: ${err.message}`
        });
        return;
      }

      if (targetStat.isSymbolicLink()) {
        sendJson(res, 403, {
          error: 'Refusing to scan symlinked repository path',
          code: 'REPO_AUDIT_SYMLINK_FORBIDDEN'
        });
        return;
      }
      if (!targetStat.isDirectory()) {
        sendJson(res, 400, { error: 'Repository path must be a directory' });
        return;
      }

      try {
        const realRoot = fs.realpathSync(auditRoot);
        const realTarget = fs.realpathSync(resolvedPath);
        const normRealRoot = cmpPath(realRoot);
        const normRealTarget = cmpPath(realTarget);
        const realRootPrefix = normRealRoot.endsWith(path.sep) ? normRealRoot : normRealRoot + path.sep;
        if (normRealTarget !== normRealRoot && !normRealTarget.startsWith(realRootPrefix)) {
          sendJson(res, 403, {
            error: 'Repository path resolves outside configured SECSCAN_REPO_AUDIT_ROOT',
            code: 'REPO_AUDIT_SYMLINK_FORBIDDEN'
          });
          return;
        }
      } catch (err) {
        sendJson(res, 403, {
          error: `Repository root boundary check failed: ${err.message}`,
          code: 'REPO_AUDIT_PATH_FORBIDDEN'
        });
        return;
      }

      try {
        const report = auditRepositorySecurity(resolvedPath, {
          ...(maxFilesOpt !== undefined ? { maxFiles: maxFilesOpt } : {})
        });
        sendJson(res, 200, { ...report });
      } catch (err) {
        const msg = String(err?.message || '');
        const status = /traversal|symlink/i.test(msg) ? 403 : 400;
        sendJson(res, status, { error: msg });
      }
      return;
    }

    // ── API: POST /api/policy/validate-config (secscan.yml & Diff Routes) ────
    if (method === 'POST' && pathname === '/api/policy/validate-config') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      const hasYaml = body.yaml !== undefined && body.yaml !== null;
      const hasConfig = body.config !== undefined && body.config !== null;
      const hasGitDiff = body.gitDiff !== undefined && body.gitDiff !== null;

      if (!hasYaml && !hasConfig && !hasGitDiff) {
        sendJson(res, 400, { error: 'yaml string, config object, or gitDiff string is required' });
        return;
      }
      if (hasYaml && typeof body.yaml !== 'string') {
        sendJson(res, 400, { error: 'yaml must be a string' });
        return;
      }
      if (hasConfig && (typeof body.config !== 'object' || Array.isArray(body.config))) {
        sendJson(res, 400, { error: 'config must be a JSON object' });
        return;
      }
      if (hasGitDiff && typeof body.gitDiff !== 'string') {
        sendJson(res, 400, { error: 'gitDiff must be a string' });
        return;
      }

      try {
        let validatedConfig = null;
        if (hasYaml) {
          const parsedYaml = parseSimpleYaml(body.yaml);
          validatedConfig = validateSecScanConfig(parsedYaml);
        } else if (hasConfig) {
          validatedConfig = validateSecScanConfig(body.config);
        }
        const changedRoutes = hasGitDiff ? extractChangedRoutesFromDiff(body.gitDiff) : undefined;
        sendJson(res, 200, {
          valid: true,
          ...(validatedConfig ? { config: validatedConfig } : {}),
          ...(changedRoutes !== undefined ? { changedRoutes } : {})
        });
      } catch (err) {
        const isValidationErr = err instanceof ConfigAsCodeError || err instanceof ScanPolicyError;
        sendJson(res, isValidationErr ? 400 : 500, {
          valid: false,
          error: err.message,
          ...(err?.code ? { code: err.code } : {})
        });
      }
      return;
    }

    // ── API: GET /api/policy/status (Blackout & Guardrail Policy Status) ─────
    if (method === 'GET' && pathname === '/api/policy/status') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;

      let tenantRecord = null;
      if (dbRepos?.tenants?.getTenant) {
        try {
          tenantRecord = await dbRepos.tenants.getTenant(authz.tenantId);
        } catch {
          tenantRecord = null;
        }
      }

      let blackoutInfo;
      try {
        blackoutInfo = evaluateScanBlackoutPolicy({ principal: authz.principal });
      } catch (err) {
        blackoutInfo = {
          configured: true,
          rawSpec: null,
          windows: [],
          blocked: true,
          overridden: false,
          activeWindow: null,
          nextAllowedAt: null,
          error: err.message
        };
      }

      const maxConcurrentScansPerTenant = resolvePolicyQuotaInt(
        options.maxConcurrentScans ??
          options.maxConcurrentScansPerTenant ??
          tenantRecord?.maxConcurrentScans ??
          resolveEnvMaxConcurrentScans(process.env),
        DEFAULT_MAX_CONCURRENT_SCANS,
        1
      );
      const dailyScanQuota = resolvePolicyQuotaInt(
        options.dailyScanQuota ?? tenantRecord?.dailyScanQuota ?? process.env.SECSCAN_DAILY_SCAN_QUOTA,
        DEFAULT_DAILY_SCAN_QUOTA,
        0
      );

      sendJson(res, 200, {
        blackoutConfigured: blackoutInfo.configured,
        blackoutStatus: {
          blocked: blackoutInfo.blocked,
          activeWindow: blackoutInfo.activeWindow,
          nextAllowedAt: blackoutInfo.nextAllowedAt,
          windows: blackoutInfo.windows.map(w => w.raw),
          ...(blackoutInfo.error ? { error: blackoutInfo.error } : {})
        },
        requireDomainVerification,
        deployedMode,
        maxConcurrentScansPerTenant,
        dailyScanQuota
      });
      return;
    }

    // ── API: POST /api/reports/review (SecScan 7-Gate VDP Report Reviewer) ─────
    if (method === 'POST' && pathname === '/api/reports/review') {
      const authz = requirePrincipalAuthz(req, res, 'reports:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      let reportInput = body.report ?? body.finding ?? body.scanResult ?? null;
      if (!reportInput && typeof body.scanId === 'string' && body.scanId.trim()) {
        const sid = body.scanId.trim();
        const lookup = loadTenantScanOrHistoryRecord(sid, authz.tenantId);
        if (lookup.forbidden) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        if (lookup.record) {
          reportInput = lookup.record;
        } else {
          sendJson(res, 404, { error: `Scan or history record "${sid}" not found` });
          return;
        }
      }

      if (!reportInput) {
        sendJson(res, 400, { error: 'report, finding, scanResult, or scanId is required' });
        return;
      }

      try {
        const review = await reviewReportSubmission(reportInput, {
          rules: body.rules && typeof body.rules === 'object' ? body.rules : STRICT_VDP_RULES,
          subjectModel: body.subjectModel || null,
          reviewerModel: body.reviewerModel || 'deterministic-v1',
          allowSelfReview: Boolean(body.allowSelfReview),
          runBattery: body.runBattery !== false
        });
        sendJson(res, 200, review);
      } catch (err) {
        const status = err.exitCode === 3 ? 422 : 400;
        sendJson(res, status, { error: err.message, ...(err.exitCode ? { exitCode: err.exitCode } : {}) });
      }
      return;
    }

    // ── API: POST /api/llm/posture-check (SecScan 9-Probe Fenceline Posture) ───
    if (method === 'POST' && pathname === '/api/llm/posture-check') {
      const authz = requirePrincipalAuthz(req, res, 'llm:manage');
      if (!authz) return;
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }

      try {
        const mockResponses = body.mockResponses && typeof body.mockResponses === 'object'
          ? body.mockResponses
          : null;
        const summary = await runLlmPostureCheck({
          model: typeof body.model === 'string' && body.model.trim() ? body.model.trim() : 'configured-pool',
          llmPool,
          ...(mockResponses
            ? {
                callFn: async (probe) => mockResponses[probe.id] ?? ''
              }
            : {})
        });
        sendJson(res, 200, summary);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    // ── API: POST /api/intruder/run (Burp Intruder §marker§ Engine) ──────────
    if (method === 'POST' && pathname === '/api/intruder/run') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      if (!(await checkEndpointRateLimit(req, res, 'scan', null, authz.tenantId, pathname))) {
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governedFetch = null;
      try {
        const blackoutGate = enforceScanBlackoutPolicy({
          principal: authz.principal,
          overrideBlackout: body.overrideBlackout === true,
          tenantId: authz.tenantId,
          resource: 'intruder:run'
        });
        if (!blackoutGate.ok) {
          sendJson(res, blackoutGate.status, blackoutGate.payload);
          return;
        }
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const intruderTarget = typeof body.url === 'string' && body.url.trim()
          ? body.url.trim()
          : (typeof body.template?.url === 'string' && body.template.url.trim() ? body.template.url.trim() : null);
        if (intruderTarget) {
          const resolvedIpsByTarget = new Map();
          if (/^https?:\/\//i.test(intruderTarget)) {
            const preDns = await resolveAndValidateTarget(intruderTarget, {
              resolver: dnsResolver,
              allowPrivate,
              ...(body.sourceIp ? { sourceIp: body.sourceIp } : {})
            }).catch(() => null);
            if (Array.isArray(preDns?.resolvedIps)) {
              resolvedIpsByTarget.set(intruderTarget, preDns.resolvedIps);
            }
          }
          await enforceScanDeploymentGuardrails(
            buildScanGuardContext({
              tenantId: authz.tenantId,
              principal: authz.principal,
              targets: [intruderTarget],
              resolvedIpsByTarget,
              allowPrivate
            })
          );
        }
        const intruderDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'intruder:run'
        });
        governedFetch = createGovernedFetch({
          allowPrivate,
          sourceIp: body.sourceIp || null,
          scopeRules,
          trafficStore: createTenantTrafficStore(authz.tenantId),
          enforceDnsValidation: !options.fetcher || Boolean(dnsResolver),
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(intruderDeploymentGuard ? { deploymentGuardCheck: intruderDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {}),
          timeout: 10000,
          retries: 0
        });
        const result = await runIntruderCampaign(body, {
          allowPrivate,
          sourceIp: body.sourceIp || null,
          scopeRules,
          trafficStore: createTenantTrafficStore(authz.tenantId),
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(intruderDeploymentGuard ? { deploymentGuardCheck: intruderDeploymentGuard } : {}),
          fetchWithRetry: governedFetch
        });
        sendJson(res, 200, result);
      } catch (err) {
        const status = err instanceof DeploymentGuardError ? err.statusCode : (err?.isGovernanceBlock ? 403 : 400);
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governedFetch?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: POST /api/autorize/run (Burp Autorize 3-Context Authz Matrix) ───
    if (method === 'POST' && pathname === '/api/autorize/run') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      if (!(await checkEndpointRateLimit(req, res, 'scan', null, authz.tenantId, pathname))) {
        return;
      }
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governedFetch = null;
      try {
        const blackoutGate = enforceScanBlackoutPolicy({
          principal: authz.principal,
          overrideBlackout: body.overrideBlackout === true,
          tenantId: authz.tenantId,
          resource: 'autorize:run'
        });
        if (!blackoutGate.ok) {
          sendJson(res, blackoutGate.status, blackoutGate.payload);
          return;
        }
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const autorizeTargets = [];
        if (typeof body.url === 'string' && body.url.trim()) autorizeTargets.push(body.url.trim());
        if (typeof body.target === 'string' && body.target.trim()) autorizeTargets.push(body.target.trim());
        if (Array.isArray(body.endpoints)) {
          for (const ep of body.endpoints) {
            const epUrl = typeof ep === 'string' ? ep.trim() : (typeof ep?.url === 'string' ? ep.url.trim() : '');
            if (epUrl && !autorizeTargets.includes(epUrl)) autorizeTargets.push(epUrl);
          }
        }
        if (autorizeTargets.length > 0) {
          const resolvedIpsByTarget = new Map();
          for (const epUrl of autorizeTargets) {
            if (/^https?:\/\//i.test(epUrl)) {
              const preDns = await resolveAndValidateTarget(epUrl, {
                resolver: dnsResolver,
                allowPrivate,
                ...(body.sourceIp ? { sourceIp: body.sourceIp } : {})
              }).catch(() => null);
              if (Array.isArray(preDns?.resolvedIps)) {
                resolvedIpsByTarget.set(epUrl, preDns.resolvedIps);
              }
            }
          }
          await enforceScanDeploymentGuardrails(
            buildScanGuardContext({
              tenantId: authz.tenantId,
              principal: authz.principal,
              targets: autorizeTargets,
              resolvedIpsByTarget,
              allowPrivate
            })
          );
        }
        const autorizeDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'autorize:run'
        });
        governedFetch = createGovernedFetch({
          allowPrivate,
          sourceIp: body.sourceIp || null,
          scopeRules,
          trafficStore: createTenantTrafficStore(authz.tenantId),
          enforceDnsValidation: !options.fetcher || Boolean(dnsResolver),
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(autorizeDeploymentGuard ? { deploymentGuardCheck: autorizeDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {}),
          timeout: 10000,
          retries: 0
        });
        const result = await runAutorizeMatrix(body, {
          allowPrivate,
          sourceIp: body.sourceIp || null,
          scopeRules,
          trafficStore: createTenantTrafficStore(authz.tenantId),
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(autorizeDeploymentGuard ? { deploymentGuardCheck: autorizeDeploymentGuard } : {}),
          fetchWithRetry: governedFetch
        });
        sendJson(res, 200, result);
      } catch (err) {
        const status = err instanceof DeploymentGuardError ? err.statusCode : (err?.isGovernanceBlock ? 403 : 400);
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governedFetch?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: POST /api/tools/decode (Burp Decoder & Smart JWT Inspector) ─────
    if (method === 'POST' && pathname === '/api/tools/decode') {
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      try {
        const input = String(body.input ?? '');
        const mode = String(body.mode || 'smart').toLowerCase();
        if (mode === 'jwt') {
          sendJson(res, 200, { mode: 'jwt', ...inspectJwtToken(input) });
          return;
        }
        if (mode === 'pipeline' || Array.isArray(body.steps)) {
          const steps = Array.isArray(body.steps)
            ? body.steps
            : body.operation
              ? [body.operation]
              : [];
          sendJson(res, 200, { mode: 'pipeline', ...runDecoderPipeline(input, steps) });
          return;
        }
        sendJson(res, 200, { mode: 'smart', ...smartInspectValue(input, { maxDepth: body.maxDepth }) });
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    // ── API: POST /api/tools/compare (Burp Response Comparer) ────────────────
    if (method === 'POST' && pathname === '/api/tools/compare') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      try {
        let left = body.left ?? '';
        let right = body.right ?? '';
        if (typeof body.leftTrafficId === 'string' && body.leftTrafficId.trim()) {
          const exL = trafficStore.getExchange(body.leftTrafficId.trim(), { includeBodies: true });
          if (!exL) {
            sendJson(res, 404, { error: `Left exchange "${body.leftTrafficId}" not found` });
            return;
          }
          if (authEnabled && !isExchangeOwnedByTenant(exL, authz.tenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          left = { status: exL.statusCode, headers: exL.resHeaders, body: exL.resBody || '' };
        }
        if (typeof body.rightTrafficId === 'string' && body.rightTrafficId.trim()) {
          const exR = trafficStore.getExchange(body.rightTrafficId.trim(), { includeBodies: true });
          if (!exR) {
            sendJson(res, 404, { error: `Right exchange "${body.rightTrafficId}" not found` });
            return;
          }
          if (authEnabled && !isExchangeOwnedByTenant(exR, authz.tenantId)) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          right = { status: exR.statusCode, headers: exR.resHeaders, body: exR.resBody || '' };
        }
        const diff = compareResponses(left, right, { maxDiffLines: body.maxDiffLines });
        sendJson(res, 200, diff);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
      }
      return;
    }

    // ── API: GET|POST /api/compliance/summary (6-Framework Compliance Matrix) ─
    if ((method === 'GET' || method === 'POST') && pathname === '/api/compliance/summary') {
      const authz = requirePrincipalAuthz(req, res, 'reports:read');
      if (!authz) return;
      let findings = [];
      if (method === 'POST') {
        const body = await parseOptionalJsonBody(req, res);
        if (!body) return;
        findings = Array.isArray(body.findings) ? body.findings : [];
      } else {
        const scanId = parsedUrl.searchParams.get('scanId') || '';
        if (scanId && jobs.has(scanId)) {
          const job = jobs.get(scanId);
          if (authEnabled && normalizeTenantId(job.tenantId) !== authz.tenantId) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          const targets = job?.result?.targets || [];
          for (const t of targets) {
            if (Array.isArray(t.results)) findings.push(...t.results);
          }
          if (findings.length === 0 && Array.isArray(job?.result?.results)) {
            findings.push(...job.result.results);
          }
        }
      }
      sendJson(res, 200, buildComplianceSummary(findings));
      return;
    }

    // ── API: POST /api/openapi/import (OpenAPI 2.0/3.x Schema Importer) ──────
    if (method === 'POST' && pathname === '/api/openapi/import') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governed = null;
      try {
        if (body.spec) {
          const imported = parseOpenApiSpec(body.spec, body.baseUrl || 'https://example.com', {
            maxEndpoints: body.maxEndpoints
          });
          sendJson(res, 200, { discovered: true, ...imported });
          return;
        }
        const remoteUrl = [body.targetUrl, body.specUrl, body.url]
          .find(v => typeof v === 'string' && v.trim())
          ?.trim() || '';
        if (remoteUrl) {
          const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
          if (!(await enforceOutboundRouteGuardrails(req, res, {
            authz,
            targets: [remoteUrl],
            allowPrivate,
            overrideBlackout: body.overrideBlackout === true,
            action: 'openapi:import'
          }))) {
            return;
          }
          const targetCheck = validateAndGateUrl(remoteUrl, { allowPrivate, scopeRules, normalizeBare: true });
          if (!targetCheck.ok) {
            sendJson(res, targetCheck.status, targetCheck.payload);
            return;
          }
          const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
          const targetPinStore = new TargetPinStore({ allowPrivate });
          const cleanSourceIp = typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : null;
          const dnsCheck = await prevalidateResolvedTarget(targetCheck.url, {
            allowPrivate,
            scopeRules,
            dnsResolver,
            targetPinStore,
            sourceIp: cleanSourceIp
          });
          if (!dnsCheck.ok) {
            sendJson(res, dnsCheck.status, dnsCheck.payload);
            return;
          }
          const resolvedIpsByTarget = new Map();
          if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
            resolvedIpsByTarget.set(targetCheck.url, dnsCheck.preDns.resolvedIps);
          }
          if (!(await enforceOutboundRouteGuardrails(req, res, {
            authz,
            targets: [targetCheck.url],
            resolvedIpsByTarget,
            allowPrivate,
            checkBlackout: false,
            action: 'openapi:import'
          }))) {
            return;
          }
          const openApiDeploymentGuard = createDeploymentHopGuard({
            authz,
            allowPrivate,
            action: 'openapi:import'
          });
          const openApiEnforceDns = !options.fetcher || Boolean(dnsResolver);
          governed = createGovernedFetch({
            allowPrivate,
            sourceIp: cleanSourceIp,
            scopeRules,
            trafficStore: createTenantTrafficStore(authz.tenantId),
            ...(openApiEnforceDns ? { targetPinStore } : {}),
            enforceDnsValidation: openApiEnforceDns,
            ...(dnsResolver ? { dnsResolver } : {}),
            ...(openApiDeploymentGuard ? { deploymentGuardCheck: openApiDeploymentGuard } : {}),
            ...(options.fetcher ? { fetcher: options.fetcher } : {})
          });
          const discovered = await discoverAndImportOpenApi(targetCheck.url, governed, {
            maxEndpoints: body.maxEndpoints
          });
          sendJson(res, 200, discovered);
          return;
        }
        sendJson(res, 400, { error: 'Provide either "spec" (OpenAPI JSON) or "targetUrl" to discover' });
      } catch (err) {
        const status = err instanceof DeploymentGuardError ? err.statusCode : (err?.isGovernanceBlock ? 403 : 400);
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governed?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: GET|POST /api/auth/demo-login (Built-in Demo MFA Login Portal) ──
    if (pathname === '/api/auth/demo-login' && (method === 'GET' || method === 'POST')) {
      const renderDemoLoginHtml = (errorBanner = '') => `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>SecScan Demo Enterprise SSO &amp; MFA Portal</title>
</head>
<body>
  <h1>SecScan Demo Enterprise SSO &amp; 2FA Portal</h1>
  ${errorBanner ? `<div class="alert-danger" role="alert">${errorBanner}</div>` : ''}
  <form id="demo-enterprise-login-form" action="/api/auth/demo-login" method="POST">
    <input type="hidden" name="_token" value="csrf_demo_enterprise_token_2026">
    <label for="email">Enterprise Email / Username</label>
    <input type="email" id="email" name="email" placeholder="auditor@infsalesgroup.com" value="auditor@infsalesgroup.com">
    <label for="password">Enterprise Password</label>
    <input type="password" id="password" name="password" placeholder="Enter password or bind {{VAR:demo_pass}}">
    <label for="otp_code">2FA Authenticator Code (TOTP)</label>
    <input type="text" id="otp_code" name="otp_code" autocomplete="one-time-code" placeholder="6-digit TOTP code">
    <button type="submit" id="btn-demo-login">Log In</button>
  </form>
</body>
</html>`;

      if (method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'XSRF-TOKEN=csrf_demo_enterprise_token_2026; Path=/'
        });
        res.end(renderDemoLoginHtml());
        return;
      }

      const chunks = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const rawBody = Buffer.concat(chunks).toString('utf8');
      let passwordVal = '';
      let emailVal = '';
      if (rawBody.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(rawBody);
          passwordVal = String(parsed.password || '');
          emailVal = String(parsed.email || parsed.username || '');
        } catch {}
      } else {
        const params = new URLSearchParams(rawBody);
        passwordVal = String(params.get('password') || '');
        emailVal = String(params.get('email') || params.get('username') || '');
      }

      if (!passwordVal || /wrong|invalid|oldpass/i.test(passwordVal)) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'XSRF-TOKEN=csrf_demo_enterprise_token_2026; Path=/'
        });
        res.end(
          renderDemoLoginHtml(
            !passwordVal
              ? 'Password field was empty — bind {{VAR:demo_pass}} in System Variables and replay.'
              : 'Invalid username or password for Demo Enterprise Portal — rotate {{VAR:demo_pass}} in System Variables.'
          )
        );
        return;
      }

      const demoJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdWRpdG9yQGluZnNhbGVzZ3JvdXAuY29tIiwiaXNzIjoic2Vjc2Nhbi1kZW1vIiwiZXhwIjoxOTk5OTk5OTk5fQ.demo_sig';
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Auth-Token': demoJwt,
        'Set-Cookie': [
          'SECSCAN_DEMO_SESSION=authenticated_demo_session_2026; Path=/; HttpOnly; SameSite=Lax',
          'XSRF-TOKEN=csrf_demo_enterprise_token_2026; Path=/'
        ]
      });
      res.end(
        JSON.stringify({
          ok: true,
          authenticated: true,
          user: emailVal || 'auditor@infsalesgroup.com',
          access_token: demoJwt,
          initScript: `<script>localStorage.setItem('demo_access_token', '${demoJwt}');</script>`
        })
      );
      return;
    }

    const resolveSelfDemoUrl = (candidateUrl) => {
      const str = typeof candidateUrl === 'string' ? candidateUrl.trim() : '';
      if (!str || authEnabled || deployedMode) return { url: str, isSelfDemo: false };
      const hostHdr = String(req.headers?.host || '127.0.0.1:4321').trim();
      const selfOrigin = `http://${hostHdr}`;
      if (str === '/api/auth/demo-login' || str.startsWith('/api/auth/demo-login?')) {
        return { url: `${selfOrigin}${str}`, isSelfDemo: true };
      }
      try {
        const parsed = new URL(str);
        if (
          parsed.pathname === '/api/auth/demo-login' &&
          (parsed.host === hostHdr ||
            ((parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') &&
              String(parsed.port || '80') === String(server.address()?.port || hostHdr.split(':')[1] || '4321')))
        ) {
          return { url: parsed.toString(), isSelfDemo: true };
        }
      } catch {}
      return { url: str, isSelfDemo: false };
    };

    // ── API: POST /api/auth/inspect-page (DOM Form & Input Inspector) ───────
    if (method === 'POST' && pathname === '/api/auth/inspect-page') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governed = null;
      try {
        const rawUrlCandidate = body.targetUrl ?? body.url ?? body.loginUrl;
        const rawUrl = typeof rawUrlCandidate === 'string' ? rawUrlCandidate.trim() : '';
        if (!rawUrl) {
          sendJson(res, 400, { error: 'Provide a "targetUrl", "url", or "loginUrl" to inspect' });
          return;
        }
        const headerValidation = validateCustomHeadersResult(body.headers);
        if (!headerValidation.valid) {
          sendJson(res, 400, { error: headerValidation.error });
          return;
        }
        const inspectVarsMap = getTenantSystemVariablesMap(systemVariables, callerTenantId);
        if (body.systemVariables) {
          storeSystemVariables(inspectVarsMap, body.systemVariables);
        }
        const resolvedInspectRaw = resolveUrlPlaceholders(rawUrl, {
          systemVariables: Array.from(inspectVarsMap.values()),
          secrets: body.secrets ?? null
        }).resolvedUrl;
        const demoCheck = resolveSelfDemoUrl(resolvedInspectRaw);
        const resolvedInspectUrl = demoCheck.url;
        const allowPrivate = (!authEnabled && !deployedMode && demoCheck.isSelfDemo)
          ? true
          : (body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate);
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: [resolvedInspectUrl],
          allowPrivate,
          overrideBlackout: body.overrideBlackout === true,
          action: 'auth:inspect-page'
        }))) {
          return;
        }
        const targetCheck = validateAndGateUrl(resolvedInspectUrl, { allowPrivate, scopeRules, normalizeBare: true });
        if (!targetCheck.ok) {
          sendJson(res, targetCheck.status, targetCheck.payload);
          return;
        }
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const targetPinStore = new TargetPinStore({ allowPrivate });
        const cleanSourceIp = typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : null;
        const dnsCheck = await prevalidateResolvedTarget(targetCheck.url, {
          allowPrivate,
          scopeRules,
          dnsResolver,
          targetPinStore,
          sourceIp: cleanSourceIp
        });
        if (!dnsCheck.ok) {
          sendJson(res, dnsCheck.status, dnsCheck.payload);
          return;
        }
        const resolvedIpsByTarget = new Map();
        if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
          resolvedIpsByTarget.set(targetCheck.url, dnsCheck.preDns.resolvedIps);
        }
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: [targetCheck.url],
          resolvedIpsByTarget,
          allowPrivate,
          checkBlackout: false,
          action: 'auth:inspect-page'
        }))) {
          return;
        }
        const inspectDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'auth:inspect-page'
        });
        const inspectEnforceDns = !options.fetcher || Boolean(dnsResolver);
        governed = createGovernedFetch({
          allowPrivate,
          sourceIp: cleanSourceIp,
          scopeRules,
          trafficStore: createTenantTrafficStore(callerTenantId),
          ...(inspectEnforceDns ? { targetPinStore } : {}),
          enforceDnsValidation: inspectEnforceDns,
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(inspectDeploymentGuard ? { deploymentGuardCheck: inspectDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {})
        });
        const customHdrs = headerValidation.headers || {};
        const fetchRes = Object.keys(customHdrs).length > 0
          ? await governed(targetCheck.url, { headers: customHdrs })
          : await governed(targetCheck.url);
        const domInfo = inspectLoginPageDom(fetchRes?.text || '', fetchRes?.url || targetCheck.url);
        sendJson(res, 200, {
          ok: true,
          status: Number(fetchRes?.status || 0),
          ...domInfo
        });
      } catch (err) {
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : Boolean(
              err?.isGovernanceBlock ||
              err?.code === 'SSRF_POLICY_BLOCKED' ||
              err?.code === 'TARGET_RULE_BLOCKED' ||
              err?.code === 'DNS_REBIND_OR_PRIVATE_IP'
            ) ? 403 : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governed?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: POST /api/auth/otp-preview (RFC 6238 TOTP Live Preview) ────────
    if (method === 'POST' && pathname === '/api/auth/otp-preview') {
      const authz = requirePrincipalAuthz(req, res, 'vault:read');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      try {
        const cfg = (body.otpConfig && typeof body.otpConfig === 'object' && !Array.isArray(body.otpConfig))
          ? { ...body.otpConfig }
          : { ...body };
        const cleanOtpSeqId = typeof body.sequenceId === 'string' ? body.sequenceId.trim() : '';
        const rawSavedSeq = (cleanOtpSeqId && savedSequences.has(cleanOtpSeqId))
          ? savedSequences.get(cleanOtpSeqId)
          : null;
        if (authEnabled && rawSavedSeq && normalizeTenantId(rawSavedSeq.tenantId) !== callerTenantId) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const savedSeq = rawSavedSeq;
        if (savedSeq?.otpConfig) {
          if (!cfg.secret || cfg.secret === '[REDACTED]' || cfg.secret === '[SECRET]') {
            if (savedSeq.otpConfig.secret && savedSeq.otpConfig.secret !== '[REDACTED]' && savedSeq.otpConfig.secret !== '[SECRET]') {
              cfg.secret = savedSeq.otpConfig.secret;
            }
          }
          if (!cfg.secretName && savedSeq.otpConfig.secretName) {
            cfg.secretName = savedSeq.otpConfig.secretName;
          }
          if (!cfg.variableName && savedSeq.otpConfig.variableName) {
            cfg.variableName = savedSeq.otpConfig.variableName;
          }
        }

        const otpVarsMap = getTenantSystemVariablesMap(systemVariables, callerTenantId);
        if (body.systemVariables) {
          storeSystemVariables(otpVarsMap, body.systemVariables);
        }
        const combinedSecrets = [
          ...(Array.isArray(savedSeq?.secrets) ? savedSeq.secrets : []),
          ...(Array.isArray(body.secrets) ? body.secrets : [])
        ];
        const varLookup = buildVariableLookupMap({
          systemVariables: Array.from(otpVarsMap.values()),
          secrets: combinedSecrets.length > 0 ? combinedSecrets : body.secrets
        });

        const rawSecret = typeof cfg.secret === 'string' ? cfg.secret.trim() : '';
        const explicitVarName = String(cfg.secretName || cfg.variableName || '').trim();
        if (rawSecret && /\{\{(?:VAR|SECRET):([^}]{1,128})\}\}/i.test(rawSecret)) {
          let missingVar = '';
          const resolvedSecret = rawSecret.replace(/\{\{(?:VAR|SECRET):([^}]{1,128})\}\}/gi, (_m, rawName) => {
            const key = String(rawName || '').trim();
            if (key && varLookup.has(key)) {
              return varLookup.get(key);
            }
            if (!missingVar) missingVar = key || '(empty)';
            return '';
          }).trim();
          if (missingVar) {
            throw new Error(`TOTP secret variable '${missingVar}' is missing or empty in System Variables / Secrets vault`);
          }
          cfg.secret = resolvedSecret;
        } else if ((!rawSecret || rawSecret === '[REDACTED]' || rawSecret === '[SECRET]') && explicitVarName) {
          if (!varLookup.has(explicitVarName)) {
            throw new Error(`TOTP secret variable '${explicitVarName}' is missing or empty in System Variables / Secrets vault`);
          }
          cfg.secret = varLookup.get(explicitVarName);
        } else if (rawSecret && varLookup.has(rawSecret)) {
          cfg.secret = varLookup.get(rawSecret);
        }

        const totp = generateTotpCode(cfg);
        sendJson(res, 200, {
          valid: true,
          code: totp.code,
          digits: totp.digits,
          period: totp.period,
          algorithm: totp.algorithm,
          remainingSeconds: totp.remainingSeconds,
          secretMasked: '[CONFIGURED]'
        });
      } catch (err) {
        sendJson(res, 400, { valid: false, error: err.message });
      }
      return;
    }

    // ── API: GET|POST|PUT|DELETE /api/auth/variables (System Variables) ─────
    if (method === 'GET' && pathname === '/api/auth/variables') {
      const authz = requirePrincipalAuthz(req, res, 'vault:read');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const variables = exportTenantSystemVariables(systemVariables, callerTenantId, {
        includeSecrets: false,
        includeTenantId: authEnabled
      });
      sendJson(res, 200, { variables });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/variables') {
      const initialAuthz = requirePrincipalAuthz(req, res, 'vault:write');
      if (!initialAuthz) return;
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = (authEnabled && typeof body.tenantId === 'string' && body.tenantId.trim())
        ? body.tenantId.trim()
        : undefined;
      const authz = requestedTenant ? requirePrincipalAuthz(req, res, 'vault:write', requestedTenant) : initialAuthz;
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      let rawList = [];
      if (body.variables !== undefined) {
        rawList = body.variables;
      } else if (body.variable && typeof body.variable === 'object' && !Array.isArray(body.variable)) {
        rawList = [body.variable];
      } else if (typeof body.name === 'string') {
        rawList = [body];
      }
      const normalizedCheck = normalizeSystemVariables(rawList);
      if (normalizedCheck.length === 0) {
        sendJson(res, 400, { error: 'At least one valid system variable with a non-empty name is required' });
        return;
      }
      const prevSnapshot = new Map(systemVariables);
      storeTenantSystemVariables(systemVariables, callerTenantId, rawList, { replaceAll: Boolean(body.replaceAll) });
      if (!useInMemory) {
        try {
          savePersistedSystemVariables(historyDir, systemVariables, { secretVault });
        } catch (err) {
          systemVariables.clear();
          for (const [k, v] of prevSnapshot.entries()) systemVariables.set(k, v);
          const status = Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
            ? err.statusCode
            : 500;
          sendJson(res, status, { error: err.message });
          return;
        }
      }
      const variables = exportTenantSystemVariables(systemVariables, callerTenantId, {
        includeSecrets: false,
        includeTenantId: authEnabled
      });
      sendJson(res, 200, { saved: true, variables });
      return;
    }

    const authVariableItemMatch = pathname.match(/^\/api\/auth\/variables\/([^/]+)$/);
    if (authVariableItemMatch && (method === 'PUT' || method === 'DELETE')) {
      const initialAuthz = requirePrincipalAuthz(req, res, 'vault:write');
      if (!initialAuthz) return;
      let targetName;
      try {
        targetName = decodeURIComponent(authVariableItemMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid system variable name' });
        return;
      }
      if (!targetName || targetName === '__proto__' || targetName === 'constructor' || targetName === 'prototype') {
        sendJson(res, 400, { error: 'Invalid system variable name' });
        return;
      }

      if (method === 'PUT') {
        const body = await parseJsonBody(req, res);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        const requestedTenant = (authEnabled && typeof body.tenantId === 'string' && body.tenantId.trim())
          ? body.tenantId.trim()
          : undefined;
        const authz = requestedTenant ? requirePrincipalAuthz(req, res, 'vault:write', requestedTenant) : initialAuthz;
        if (!authz) return;
        const callerTenantId = authEnabled ? authz.tenantId : 'default';
        const rawEntry = (body.variable && typeof body.variable === 'object' && !Array.isArray(body.variable))
          ? body.variable
          : body;
        const entry = { ...rawEntry, name: targetName };
        const normalizedCheck = normalizeSystemVariables([entry]);
        if (normalizedCheck.length === 0) {
          sendJson(res, 400, { error: 'Invalid system variable payload' });
          return;
        }
        const prevSnapshot = new Map(systemVariables);
        storeTenantSystemVariables(systemVariables, callerTenantId, [entry]);
        if (!useInMemory) {
          try {
            savePersistedSystemVariables(historyDir, systemVariables, { secretVault });
          } catch (err) {
            systemVariables.clear();
            for (const [k, v] of prevSnapshot.entries()) systemVariables.set(k, v);
            const status = Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
              ? err.statusCode
              : 500;
            sendJson(res, status, { error: err.message });
            return;
          }
        }
        const variables = exportTenantSystemVariables(systemVariables, callerTenantId, {
          includeSecrets: false,
          includeTenantId: authEnabled
        });
        const variable = variables.find(v => v.name === targetName) || null;
        sendJson(res, 200, {
          updated: true,
          saved: true,
          name: targetName,
          variable,
          variables
        });
        return;
      }

      if (method === 'DELETE') {
        const callerTenantId = authEnabled ? initialAuthz.tenantId : 'default';
        const prevSnapshot = new Map(systemVariables);
        if (!deleteTenantSystemVariable(systemVariables, callerTenantId, targetName)) {
          sendJson(res, 404, { error: 'System variable not found' });
          return;
        }
        if (!useInMemory) {
          try {
            savePersistedSystemVariables(historyDir, systemVariables, { secretVault });
          } catch (err) {
            systemVariables.clear();
            for (const [k, v] of prevSnapshot.entries()) systemVariables.set(k, v);
            const status = Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
              ? err.statusCode
              : 500;
            sendJson(res, status, { error: err.message });
            return;
          }
        }
        const variables = exportTenantSystemVariables(systemVariables, callerTenantId, {
          includeSecrets: false,
          includeTenantId: authEnabled
        });
        sendJson(res, 200, { deleted: true, name: targetName, variables });
        return;
      }
    }

    // ── API: GET|POST /api/auth/sequences & GET|PUT|DELETE /api/auth/sequences/:id ──
    if (method === 'GET' && pathname === '/api/auth/sequences') {
      const authz = requirePrincipalAuthz(req, res, 'vault:read');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const sequences = [];
      for (const s of savedSequences.values()) {
        if (authEnabled && normalizeTenantId(s?.tenantId) !== callerTenantId) {
          continue;
        }
        const exported = exportLsrSequence(s, { includeSecrets: false });
        if (authEnabled) {
          exported.tenantId = normalizeTenantId(s?.tenantId);
        }
        sequences.push(exported);
      }
      sendJson(res, 200, { sequences });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/sequences') {
      const initialAuthz = requirePrincipalAuthz(req, res, 'vault:write');
      if (!initialAuthz) return;
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = (authEnabled && typeof body.tenantId === 'string' && body.tenantId.trim())
        ? body.tenantId.trim()
        : undefined;
      const authz = requestedTenant ? requirePrincipalAuthz(req, res, 'vault:write', requestedTenant) : initialAuthz;
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      try {
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const seqInput = body.sequence !== undefined ? body.sequence : body;
        const seq = parseLsrSequence(seqInput);
        if (!seq.targetUrl && typeof body.targetUrl === 'string' && body.targetUrl.trim()) {
          seq.targetUrl = body.targetUrl.trim();
        }
        if (savedSequences.has(seq.sequenceId)) {
          const existingSeq = savedSequences.get(seq.sequenceId);
          if (authEnabled && normalizeTenantId(existingSeq?.tenantId) !== callerTenantId) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          mergeSavedSequenceSecrets(seq, existingSeq);
        }
        const seqVarsMap = getTenantSystemVariablesMap(systemVariables, callerTenantId);
        if (body.systemVariables) {
          storeSystemVariables(seqVarsMap, body.systemVariables);
        }
        const effectiveSeqVars = Array.from(seqVarsMap.values());
        const firstActionUrl = Array.isArray(seq.actions)
          ? (seq.actions.find(a => a && typeof a.url === 'string' && a.url.trim())?.url || '')
          : '';
        const isDemoSeq =
          !authEnabled &&
          !deployedMode &&
          (resolveSelfDemoUrl(seq.targetUrl || '').isSelfDemo ||
            resolveSelfDemoUrl(firstActionUrl).isSelfDemo);
        const allowPrivate = isDemoSeq
          ? true
          : (body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate);
        if (seq.targetUrl) {
          const demoTarget = resolveSelfDemoUrl(seq.targetUrl);
          if (demoTarget.isSelfDemo) seq.targetUrl = demoTarget.url;
        }
        if (Array.isArray(seq.actions)) {
          for (const act of seq.actions) {
            if (act?.url) {
              const d = resolveSelfDemoUrl(act.url);
              if (d.isSelfDemo) act.url = d.url;
            }
            if (act?.submitUrl) {
              const d = resolveSelfDemoUrl(act.submitUrl);
              if (d.isSelfDemo) act.submitUrl = d.url;
            }
          }
        }
        const seqPreGuardTargets = new Set();
        const resolvedSeqTargetPre = seq.targetUrl
          ? resolveUrlPlaceholders(seq.targetUrl, {
              systemVariables: effectiveSeqVars,
              secrets: seq.secrets
            })
          : null;
        if (resolvedSeqTargetPre?.resolvedUrl && (!resolvedSeqTargetPre.hadPlaceholder || /^https?:\/\//i.test(resolvedSeqTargetPre.resolvedUrl))) {
          seqPreGuardTargets.add(resolvedSeqTargetPre.resolvedUrl);
        }
        let seqPreGuardBase = resolvedSeqTargetPre?.resolvedUrl || null;
        if (Array.isArray(seq.actions)) {
          for (const act of seq.actions) {
            if (!act || typeof act !== 'object') continue;
            const rawActUrl = act.type === 'navigate' ? act.url : (act.type === 'click_button' ? act.submitUrl : (act.type === 'custom_request' ? act.url : ''));
            const rawTrimmed = typeof rawActUrl === 'string' ? rawActUrl.trim() : '';
            if (!rawTrimmed) continue;
            const resolvedAct = resolveUrlPlaceholders(rawTrimmed, {
              systemVariables: effectiveSeqVars,
              secrets: seq.secrets
            }).resolvedUrl;
            if (!resolvedAct) continue;
            const hasScheme = resolvedAct.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/i.test(resolvedAct);
            if (hasScheme) {
              seqPreGuardTargets.add(resolvedAct);
              if (!seqPreGuardBase && act.type === 'navigate') seqPreGuardBase = resolvedAct;
            } else if (seqPreGuardBase) {
              try {
                seqPreGuardTargets.add(new URL(resolvedAct, seqPreGuardBase).toString());
              } catch {}
            }
          }
        }
        if ((authEnabled || deployedMode || requireDomainVerification) && !(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: Array.from(seqPreGuardTargets),
          allowPrivate,
          checkBlackout: false,
          action: 'auth:sequences'
        }))) {
          return;
        }
        const seqPostGuardTargets = [];
        const seqPostResolvedIps = new Map();
        let resolvedBaseUrl = null;
        if (seq.targetUrl) {
          const resolvedTargetInfo = resolvedSeqTargetPre || resolveUrlPlaceholders(seq.targetUrl, {
            systemVariables: effectiveSeqVars,
            secrets: seq.secrets
          });
          if (resolvedTargetInfo.resolvedUrl && (!resolvedTargetInfo.hadPlaceholder || /^https?:\/\//i.test(resolvedTargetInfo.resolvedUrl))) {
            const targetCheck = validateAndGateUrl(resolvedTargetInfo.resolvedUrl, {
              allowPrivate,
              scopeRules,
              normalizeBare: true
            });
            if (!targetCheck.ok) {
              sendJson(res, targetCheck.status, targetCheck.payload);
              return;
            }
            const dnsCheck = await prevalidateResolvedTarget(targetCheck.url, {
              allowPrivate,
              scopeRules,
              dnsResolver
            });
            if (!dnsCheck.ok) {
              sendJson(res, dnsCheck.status, dnsCheck.payload);
              return;
            }
            resolvedBaseUrl = targetCheck.url;
            seqPostGuardTargets.push(targetCheck.url);
            if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
              seqPostResolvedIps.set(targetCheck.url, dnsCheck.preDns.resolvedIps);
            }
            if (!resolvedTargetInfo.hadPlaceholder) {
              seq.targetUrl = targetCheck.url;
            }
          }
        }
        const actionsCheck = await validateSequenceActionUrls(seq, {
          allowPrivate,
          scopeRules,
          dnsResolver,
          baseUrl: resolvedBaseUrl || seq.targetUrl || null,
          systemVariables: effectiveSeqVars,
          secrets: seq.secrets
        });
        if (!actionsCheck.ok) {
          sendJson(res, actionsCheck.status, actionsCheck.payload);
          return;
        }
        for (const actionUrl of actionsCheck.validatedUrls || []) {
          if (!seqPostGuardTargets.includes(actionUrl)) {
            seqPostGuardTargets.push(actionUrl);
          }
          const actionIps = actionsCheck.resolvedIpsByTarget?.get(actionUrl);
          if (Array.isArray(actionIps) && actionIps.length > 0) {
            seqPostResolvedIps.set(actionUrl, actionIps);
          }
        }
        if ((authEnabled || deployedMode || requireDomainVerification) && seqPostGuardTargets.length > 0) {
          if (!(await enforceOutboundRouteGuardrails(req, res, {
            authz,
            targets: seqPostGuardTargets,
            resolvedIpsByTarget: seqPostResolvedIps,
            allowPrivate,
            checkBlackout: false,
            action: 'auth:sequences'
          }))) {
            return;
          }
        }
        seq.tenantId = callerTenantId;
        storeSavedSequence(savedSequences, seq);
        if (!useInMemory) {
          savePersistedSequences(historyDir, savedSequences);
        }
        const exported = exportLsrSequence(seq, { includeSecrets: false });
        if (authEnabled) {
          exported.tenantId = callerTenantId;
        }
        sendJson(res, 200, {
          saved: true,
          sequenceId: seq.sequenceId,
          sequence: exported,
          lsrExport: exported
        });
      } catch (err) {
        const status = err?.isGovernanceBlock ? 403 : 400;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    const authSequenceItemMatch = pathname.match(/^\/api\/auth\/sequences\/([^/]+)$/);
    if (authSequenceItemMatch && (method === 'GET' || method === 'PUT' || method === 'DELETE')) {
      const authz = requirePrincipalAuthz(req, res, method === 'GET' ? 'vault:read' : 'vault:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      let sequenceId;
      try {
        sequenceId = decodeURIComponent(authSequenceItemMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid sequence ID' });
        return;
      }
      if (!sequenceId) {
        sendJson(res, 400, { error: 'Invalid sequence ID' });
        return;
      }

      if (method === 'GET') {
        if (!savedSequences.has(sequenceId)) {
          sendJson(res, 404, { error: 'Saved login sequence not found' });
          return;
        }
        const existingSeq = savedSequences.get(sequenceId);
        if (authEnabled && normalizeTenantId(existingSeq?.tenantId) !== callerTenantId) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const exported = exportLsrSequence(existingSeq, { includeSecrets: false });
        if (authEnabled) {
          exported.tenantId = normalizeTenantId(existingSeq?.tenantId);
        }
        sendJson(res, 200, { sequence: exported, lsrExport: exported });
        return;
      }

      if (method === 'PUT') {
        const existingBeforePut = savedSequences.has(sequenceId) ? savedSequences.get(sequenceId) : null;
        if (authEnabled && existingBeforePut && normalizeTenantId(existingBeforePut.tenantId) !== callerTenantId) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const body = await parseJsonBody(req, res);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        try {
          const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
          const seqInput = body.sequence !== undefined ? body.sequence : body;
          const seq = parseLsrSequence(seqInput);
          seq.sequenceId = sequenceId;
          if (!seq.targetUrl && typeof body.targetUrl === 'string' && body.targetUrl.trim()) {
            seq.targetUrl = body.targetUrl.trim();
          }
          if (existingBeforePut) {
            mergeSavedSequenceSecrets(seq, existingBeforePut);
          }
          const seqVarsMap = getTenantSystemVariablesMap(systemVariables, callerTenantId);
          if (body.systemVariables) {
            storeSystemVariables(seqVarsMap, body.systemVariables);
          }
          const effectiveSeqVars = Array.from(seqVarsMap.values());
          const firstActionUrl = Array.isArray(seq.actions)
            ? (seq.actions.find(a => a && typeof a.url === 'string' && a.url.trim())?.url || '')
            : '';
          const isDemoSeq =
            !authEnabled &&
            !deployedMode &&
            (resolveSelfDemoUrl(seq.targetUrl || '').isSelfDemo ||
              resolveSelfDemoUrl(firstActionUrl).isSelfDemo);
          const allowPrivate = isDemoSeq
            ? true
            : (body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate);
          if (seq.targetUrl) {
            const demoTarget = resolveSelfDemoUrl(seq.targetUrl);
            if (demoTarget.isSelfDemo) seq.targetUrl = demoTarget.url;
          }
          if (Array.isArray(seq.actions)) {
            for (const act of seq.actions) {
              if (act?.url) {
                const d = resolveSelfDemoUrl(act.url);
                if (d.isSelfDemo) act.url = d.url;
              }
              if (act?.submitUrl) {
                const d = resolveSelfDemoUrl(act.submitUrl);
                if (d.isSelfDemo) act.submitUrl = d.url;
              }
            }
          }
          const seqPreGuardTargets = new Set();
          const resolvedSeqTargetPre = seq.targetUrl
            ? resolveUrlPlaceholders(seq.targetUrl, {
                systemVariables: effectiveSeqVars,
                secrets: seq.secrets
              })
            : null;
          if (resolvedSeqTargetPre?.resolvedUrl && (!resolvedSeqTargetPre.hadPlaceholder || /^https?:\/\//i.test(resolvedSeqTargetPre.resolvedUrl))) {
            seqPreGuardTargets.add(resolvedSeqTargetPre.resolvedUrl);
          }
          let seqPreGuardBase = resolvedSeqTargetPre?.resolvedUrl || null;
          if (Array.isArray(seq.actions)) {
            for (const act of seq.actions) {
              if (!act || typeof act !== 'object') continue;
              const rawActUrl = act.type === 'navigate' ? act.url : (act.type === 'click_button' ? act.submitUrl : (act.type === 'custom_request' ? act.url : ''));
              const rawTrimmed = typeof rawActUrl === 'string' ? rawActUrl.trim() : '';
              if (!rawTrimmed) continue;
              const resolvedAct = resolveUrlPlaceholders(rawTrimmed, {
                systemVariables: effectiveSeqVars,
                secrets: seq.secrets
              }).resolvedUrl;
              if (!resolvedAct) continue;
              const hasScheme = resolvedAct.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/i.test(resolvedAct);
              if (hasScheme) {
                seqPreGuardTargets.add(resolvedAct);
                if (!seqPreGuardBase && act.type === 'navigate') seqPreGuardBase = resolvedAct;
              } else if (seqPreGuardBase) {
                try {
                  seqPreGuardTargets.add(new URL(resolvedAct, seqPreGuardBase).toString());
                } catch {}
              }
            }
          }
          if ((authEnabled || deployedMode || requireDomainVerification) && !(await enforceOutboundRouteGuardrails(req, res, {
            authz,
            targets: Array.from(seqPreGuardTargets),
            allowPrivate,
            checkBlackout: false,
            action: 'auth:sequences'
          }))) {
            return;
          }
          const seqPostGuardTargets = [];
          const seqPostResolvedIps = new Map();
          let resolvedBaseUrl = null;
          if (seq.targetUrl) {
            const resolvedTargetInfo = resolvedSeqTargetPre || resolveUrlPlaceholders(seq.targetUrl, {
              systemVariables: effectiveSeqVars,
              secrets: seq.secrets
            });
            if (resolvedTargetInfo.resolvedUrl && (!resolvedTargetInfo.hadPlaceholder || /^https?:\/\//i.test(resolvedTargetInfo.resolvedUrl))) {
              const targetCheck = validateAndGateUrl(resolvedTargetInfo.resolvedUrl, {
                allowPrivate,
                scopeRules,
                normalizeBare: true
              });
              if (!targetCheck.ok) {
                sendJson(res, targetCheck.status, targetCheck.payload);
                return;
              }
              const dnsCheck = await prevalidateResolvedTarget(targetCheck.url, {
                allowPrivate,
                scopeRules,
                dnsResolver
              });
              if (!dnsCheck.ok) {
                sendJson(res, dnsCheck.status, dnsCheck.payload);
                return;
              }
              resolvedBaseUrl = targetCheck.url;
              seqPostGuardTargets.push(targetCheck.url);
              if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
                seqPostResolvedIps.set(targetCheck.url, dnsCheck.preDns.resolvedIps);
              }
              if (!resolvedTargetInfo.hadPlaceholder) {
                seq.targetUrl = targetCheck.url;
              }
            }
          }
          const actionsCheck = await validateSequenceActionUrls(seq, {
            allowPrivate,
            scopeRules,
            dnsResolver,
            baseUrl: resolvedBaseUrl || seq.targetUrl || null,
            systemVariables: effectiveSeqVars,
            secrets: seq.secrets
          });
          if (!actionsCheck.ok) {
            sendJson(res, actionsCheck.status, actionsCheck.payload);
            return;
          }
          for (const actionUrl of actionsCheck.validatedUrls || []) {
            if (!seqPostGuardTargets.includes(actionUrl)) {
              seqPostGuardTargets.push(actionUrl);
            }
            const actionIps = actionsCheck.resolvedIpsByTarget?.get(actionUrl);
            if (Array.isArray(actionIps) && actionIps.length > 0) {
              seqPostResolvedIps.set(actionUrl, actionIps);
            }
          }
          if ((authEnabled || deployedMode || requireDomainVerification) && seqPostGuardTargets.length > 0) {
            if (!(await enforceOutboundRouteGuardrails(req, res, {
              authz,
              targets: seqPostGuardTargets,
              resolvedIpsByTarget: seqPostResolvedIps,
              allowPrivate,
              checkBlackout: false,
              action: 'auth:sequences'
            }))) {
              return;
            }
          }
          seq.tenantId = callerTenantId;
          storeSavedSequence(savedSequences, seq);
          if (!useInMemory) {
            savePersistedSequences(historyDir, savedSequences);
          }
          const exported = exportLsrSequence(seq, { includeSecrets: false });
          if (authEnabled) {
            exported.tenantId = callerTenantId;
          }
          sendJson(res, 200, {
            saved: true,
            updated: true,
            sequenceId: seq.sequenceId,
            sequence: exported,
            lsrExport: exported
          });
        } catch (err) {
          const status = err?.isGovernanceBlock ? 403 : 400;
          sendJson(res, status, { error: err.message });
        }
        return;
      }

      if (method === 'DELETE') {
        let keyToDelete = null;
        if (savedSequences.has(sequenceId)) {
          const existingSeq = savedSequences.get(sequenceId);
          if (authEnabled && normalizeTenantId(existingSeq?.tenantId) !== callerTenantId) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          keyToDelete = sequenceId;
        }
        if (!keyToDelete) {
          for (const [k, v] of savedSequences.entries()) {
            if (!v) continue;
            if (v.sequenceId === sequenceId) {
              if (authEnabled && normalizeTenantId(v.tenantId) !== callerTenantId) {
                sendJson(res, 403, { error: 'Cross-tenant access denied' });
                return;
              }
              keyToDelete = k;
              break;
            }
            if (v.name === sequenceId && (!authEnabled || normalizeTenantId(v.tenantId) === callerTenantId)) {
              keyToDelete = k;
              break;
            }
          }
        }
        if (!keyToDelete) {
          sendJson(res, 404, { error: 'Saved login sequence not found' });
          return;
        }
        savedSequences.delete(keyToDelete);
        if (!useInMemory) {
          savePersistedSequences(historyDir, savedSequences);
        }
        sendJson(res, 200, { deleted: true, sequenceId: keyToDelete });
        return;
      }
    }

    // ── API: POST /api/auth/macro-test & POST /api/auth/record-session ──────
    if (method === 'POST' && (pathname === '/api/auth/macro-test' || pathname === '/api/auth/record-session')) {
      const authz = requirePrincipalAuthz(req, res, 'vault:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governed = null;
      try {
        if (
          typeof body.html === 'string' &&
          !body.loginUrl &&
          !body.targetUrl &&
          !body.username &&
          !body.loginSequence &&
          !body.sequenceId
        ) {
          sendJson(res, 200, extractCsrfTokens(body.html, body.headers || {}));
          return;
        }
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const targetPinStore = new TargetPinStore({ allowPrivate });
        const cleanSourceIp = typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : null;

        const cleanSequenceId = typeof body.sequenceId === 'string' && body.sequenceId.trim()
          ? body.sequenceId.trim()
          : null;
        const rawSavedSeq = cleanSequenceId && savedSequences.has(cleanSequenceId)
          ? savedSequences.get(cleanSequenceId)
          : null;
        if (authEnabled && rawSavedSeq && normalizeTenantId(rawSavedSeq.tenantId) !== callerTenantId) {
          sendJson(res, 403, { error: 'Cross-tenant access denied' });
          return;
        }
        const savedSeq = rawSavedSeq;

        let resolvedSequence = null;
        if (body.loginSequence !== undefined && body.loginSequence !== null) {
          const parsedSeq = parseLsrSequence(body.loginSequence);
          let matchingSaved = savedSeq;
          if (!matchingSaved && parsedSeq.sequenceId && savedSequences.has(parsedSeq.sequenceId)) {
            const candidateSeq = savedSequences.get(parsedSeq.sequenceId);
            if (authEnabled && normalizeTenantId(candidateSeq?.tenantId) !== callerTenantId) {
              sendJson(res, 403, { error: 'Cross-tenant access denied' });
              return;
            }
            matchingSaved = candidateSeq;
          }
          resolvedSequence = mergeSavedSequenceSecrets(parsedSeq, matchingSaved);
        } else if (savedSeq) {
          resolvedSequence = normalizeLoginSequence(savedSeq);
        }

        const mergedVarsMap = getTenantSystemVariablesMap(systemVariables, callerTenantId);
        if (resolvedSequence?.systemVariables) {
          storeSystemVariables(mergedVarsMap, resolvedSequence.systemVariables);
        }
        if (body.systemVariables !== undefined && body.systemVariables !== null) {
          storeSystemVariables(mergedVarsMap, body.systemVariables);
        }
        const mergedSystemVars = Array.from(mergedVarsMap.values());
        const effectiveSecretsForLookup = body.secrets ?? resolvedSequence?.secrets ?? null;

        let rawTargetUrl = typeof body.targetUrl === 'string' && body.targetUrl.trim()
          ? body.targetUrl.trim()
          : '';
        if (!rawTargetUrl && resolvedSequence) {
          if (typeof resolvedSequence.targetUrl === 'string' && resolvedSequence.targetUrl.trim()) {
            rawTargetUrl = resolvedSequence.targetUrl.trim();
          } else if (Array.isArray(resolvedSequence.actions)) {
            const firstNav =
              resolvedSequence.actions.find(a => a.type === 'navigate' && typeof a.url === 'string' && a.url.trim()) ||
              resolvedSequence.actions.find(a => a.type === 'custom_request' && typeof a.url === 'string' && a.url.trim());
            if (firstNav?.url) {
              rawTargetUrl = firstNav.url.trim();
            }
          }
        }

        if (rawTargetUrl) {
          const demoTarget = resolveSelfDemoUrl(rawTargetUrl);
          if (demoTarget.isSelfDemo) {
            rawTargetUrl = demoTarget.url;
          }
        }
        if (resolvedSequence && Array.isArray(resolvedSequence.actions)) {
          for (const act of resolvedSequence.actions) {
            if (act?.url) {
              const d = resolveSelfDemoUrl(act.url);
              if (d.isSelfDemo) act.url = d.url;
            }
            if (act?.submitUrl) {
              const d = resolveSelfDemoUrl(act.submitUrl);
              if (d.isSelfDemo) act.submitUrl = d.url;
            }
          }
          if (resolvedSequence.targetUrl) {
            const dt = resolveSelfDemoUrl(resolvedSequence.targetUrl);
            if (dt.isSelfDemo) resolvedSequence.targetUrl = dt.url;
          }
        }
        const isSelfDemoPlay =
          !authEnabled &&
          !deployedMode &&
          (resolveSelfDemoUrl(rawTargetUrl).isSelfDemo ||
            resolveSelfDemoUrl(resolvedSequence?.targetUrl || '').isSelfDemo);
        const effectiveAllowPrivate = isSelfDemoPlay ? true : allowPrivate;

        const macroActionName = pathname === '/api/auth/macro-test' ? 'auth:macro-test' : 'auth:record-session';
        const resolvedRawTargetInfo = rawTargetUrl
          ? resolveUrlPlaceholders(rawTargetUrl, {
              systemVariables: mergedSystemVars,
              secrets: effectiveSecretsForLookup
            })
          : null;
        const resolvedLoginInfoPre = (typeof body.loginUrl === 'string' && body.loginUrl.trim())
          ? resolveUrlPlaceholders(body.loginUrl.trim(), {
              systemVariables: mergedSystemVars,
              secrets: effectiveSecretsForLookup
            })
          : null;
        const demoLoginPre = resolvedLoginInfoPre
          ? resolveSelfDemoUrl(resolvedLoginInfoPre.resolvedUrl)
          : { url: '', isSelfDemo: false };
        const effectiveMacroAllowPrivate = (!authEnabled && !deployedMode && demoLoginPre.isSelfDemo)
          ? true
          : effectiveAllowPrivate;
        const resolvedSeqTargetInfoPre = resolvedSequence?.targetUrl
          ? resolveUrlPlaceholders(resolvedSequence.targetUrl, {
              systemVariables: mergedSystemVars,
              secrets: effectiveSecretsForLookup
            })
          : null;

        const preGuardTargetSet = new Set();
        if (resolvedRawTargetInfo?.resolvedUrl) preGuardTargetSet.add(resolvedRawTargetInfo.resolvedUrl);
        if (demoLoginPre.url) preGuardTargetSet.add(demoLoginPre.url);
        if (resolvedSeqTargetInfoPre?.resolvedUrl) preGuardTargetSet.add(resolvedSeqTargetInfoPre.resolvedUrl);

        let guardActionBase =
          resolvedSeqTargetInfoPre?.resolvedUrl ||
          resolvedRawTargetInfo?.resolvedUrl ||
          demoLoginPre.url ||
          null;
        if (resolvedSequence && Array.isArray(resolvedSequence.actions)) {
          for (const act of resolvedSequence.actions) {
            if (!act || typeof act !== 'object') continue;
            const rawActUrl =
              act.type === 'navigate'
                ? act.url
                : act.type === 'click_button'
                  ? act.submitUrl
                  : act.type === 'custom_request'
                    ? act.url
                    : '';
            const rawTrimmed = typeof rawActUrl === 'string' ? rawActUrl.trim() : '';
            if (!rawTrimmed) continue;
            const resolvedAct = resolveUrlPlaceholders(rawTrimmed, {
              systemVariables: mergedSystemVars,
              secrets: effectiveSecretsForLookup
            }).resolvedUrl;
            if (!resolvedAct) continue;
            const hasScheme = resolvedAct.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/i.test(resolvedAct);
            if (hasScheme) {
              preGuardTargetSet.add(resolvedAct);
              if (!guardActionBase && act.type === 'navigate') guardActionBase = resolvedAct;
            } else if (guardActionBase) {
              try {
                preGuardTargetSet.add(new URL(resolvedAct, guardActionBase).toString());
              } catch {}
            }
          }
        }

        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: Array.from(preGuardTargetSet),
          allowPrivate: effectiveMacroAllowPrivate,
          overrideBlackout: body.overrideBlackout === true,
          action: macroActionName
        }))) {
          return;
        }

        const postDnsResolvedIps = new Map();
        let normalizedTargetUrl = null;
        if (rawTargetUrl) {
          const resolvedTargetInfo = resolvedRawTargetInfo;
          const targetCheck = validateAndGateUrl(resolvedTargetInfo.resolvedUrl, {
            allowPrivate: effectiveAllowPrivate,
            scopeRules,
            normalizeBare: true
          });
          if (!targetCheck.ok) {
            sendJson(res, targetCheck.status, targetCheck.payload);
            return;
          }
          const targetDns = await prevalidateResolvedTarget(targetCheck.url, {
            allowPrivate: effectiveAllowPrivate,
            scopeRules,
            dnsResolver,
            targetPinStore,
            sourceIp: cleanSourceIp
          });
          if (!targetDns.ok) {
            sendJson(res, targetDns.status, targetDns.payload);
            return;
          }
          if (Array.isArray(targetDns.preDns?.resolvedIps) && targetDns.preDns.resolvedIps.length > 0) {
            postDnsResolvedIps.set(targetCheck.url, targetDns.preDns.resolvedIps);
          }
          normalizedTargetUrl = targetCheck.url;
        }

        let normalizedLoginUrl = null;
        if (typeof body.loginUrl === 'string' && body.loginUrl.trim()) {
          const demoLogin = demoLoginPre;
          const loginAllowPrivate = (!authEnabled && !deployedMode && demoLogin.isSelfDemo) ? true : effectiveAllowPrivate;
          const loginCheck = validateAndGateUrl(demoLogin.url, {
            allowPrivate: loginAllowPrivate,
            scopeRules,
            normalizeBare: true
          });
          if (!loginCheck.ok) {
            sendJson(res, loginCheck.status, loginCheck.payload);
            return;
          }
          const loginDns = await prevalidateResolvedTarget(loginCheck.url, {
            allowPrivate: loginAllowPrivate,
            scopeRules,
            dnsResolver,
            targetPinStore,
            sourceIp: cleanSourceIp
          });
          if (!loginDns.ok) {
            sendJson(res, loginDns.status, loginDns.payload);
            return;
          }
          if (Array.isArray(loginDns.preDns?.resolvedIps) && loginDns.preDns.resolvedIps.length > 0) {
            postDnsResolvedIps.set(loginCheck.url, loginDns.preDns.resolvedIps);
          }
          normalizedLoginUrl = loginCheck.url;
        }

        if (resolvedSequence) {
          let resolvedSeqBaseUrl = null;
          if (resolvedSequence.targetUrl) {
            const resolvedSeqTarget = resolvedSeqTargetInfoPre;
            const seqTargetCheck = validateAndGateUrl(resolvedSeqTarget.resolvedUrl, {
              allowPrivate: effectiveAllowPrivate,
              scopeRules,
              normalizeBare: true
            });
            if (!seqTargetCheck.ok) {
              sendJson(res, seqTargetCheck.status, seqTargetCheck.payload);
              return;
            }
            const seqTargetDns = await prevalidateResolvedTarget(seqTargetCheck.url, {
              allowPrivate: effectiveAllowPrivate,
              scopeRules,
              dnsResolver,
              targetPinStore,
              sourceIp: cleanSourceIp
            });
            if (!seqTargetDns.ok) {
              sendJson(res, seqTargetDns.status, seqTargetDns.payload);
              return;
            }
            if (Array.isArray(seqTargetDns.preDns?.resolvedIps) && seqTargetDns.preDns.resolvedIps.length > 0) {
              postDnsResolvedIps.set(seqTargetCheck.url, seqTargetDns.preDns.resolvedIps);
            }
            resolvedSeqBaseUrl = seqTargetCheck.url;
            if (!resolvedSeqTarget.hadPlaceholder) {
              resolvedSequence.targetUrl = seqTargetCheck.url;
            }
            if (!normalizedTargetUrl) normalizedTargetUrl = seqTargetCheck.url;
          } else if (normalizedTargetUrl) {
            resolvedSequence.targetUrl = normalizedTargetUrl;
          }

          const seqActionsCheck = await validateSequenceActionUrls(resolvedSequence, {
            allowPrivate: effectiveAllowPrivate,
            scopeRules,
            dnsResolver,
            targetPinStore,
            baseUrl: resolvedSeqBaseUrl || normalizedTargetUrl || normalizedLoginUrl || null,
            sourceIp: cleanSourceIp,
            systemVariables: mergedSystemVars,
            secrets: effectiveSecretsForLookup
          });
          if (!seqActionsCheck.ok) {
            sendJson(res, seqActionsCheck.status, seqActionsCheck.payload);
            return;
          }
          if (seqActionsCheck.resolvedIpsByTarget instanceof Map) {
            for (const [k, v] of seqActionsCheck.resolvedIpsByTarget.entries()) {
              postDnsResolvedIps.set(k, v);
            }
          }
        }

        if (!normalizedTargetUrl && !normalizedLoginUrl && !(resolvedSequence && resolvedSequence.actions.length > 0)) {
          sendJson(res, 400, { error: 'Provide "loginUrl", "targetUrl", or "loginSequence" (or "html" for CSRF extraction)' });
          return;
        }

        if (postDnsResolvedIps.size > 0) {
          if (!(await enforceOutboundRouteGuardrails(req, res, {
            authz,
            targets: Array.from(postDnsResolvedIps.keys()),
            resolvedIpsByTarget: postDnsResolvedIps,
            allowPrivate: effectiveMacroAllowPrivate,
            checkBlackout: false,
            action: macroActionName
          }))) {
            return;
          }
        }

        const effectiveRecordTimeout = Math.max(2000, Math.min(Number(body.timeout) || 15000, 45000));
        const macroDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate: effectiveMacroAllowPrivate,
          action: macroActionName
        });
        const macroEnforceDns = !options.fetcher || Boolean(dnsResolver);
        governed = createGovernedFetch({
          allowPrivate: effectiveAllowPrivate,
          sourceIp: cleanSourceIp,
          scopeRules,
          trafficStore: createTenantTrafficStore(callerTenantId),
          ...(macroEnforceDns ? { targetPinStore } : {}),
          enforceDnsValidation: macroEnforceDns,
          retries: 1,
          timeout: effectiveRecordTimeout,
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(macroDeploymentGuard ? { deploymentGuardCheck: macroDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {})
        });
        const mgr = new AuthSessionManager({
          ...body,
          ...(normalizedTargetUrl ? { targetUrl: normalizedTargetUrl } : {}),
          ...(normalizedLoginUrl ? { loginUrl: normalizedLoginUrl } : {}),
          ...(resolvedSequence ? { loginSequence: resolvedSequence } : {}),
          ...(body.secrets !== undefined ? { secrets: body.secrets } : {}),
          systemVariables: mergedSystemVars,
          ...(body.otpConfig !== undefined ? { otpConfig: body.otpConfig } : {}),
          ...(body.restrictions !== undefined ? { restrictions: body.restrictions } : {}),
          ...(body.sessionDetection !== undefined ? { sessionDetection: body.sessionDetection } : {})
        });
        const outcome = await mgr.executeLoginMacro(governed);
        const sessionTenantId = callerTenantId;
        storeRecordedSession(recordedSessions, {
          ...mgr.exportRecordedSession(),
          tenantId: sessionTenantId
        });
        if (mgr.loginSequence?.actions?.length > 0 && body.saveSequence !== false) {
          mgr.loginSequence.tenantId = sessionTenantId;
          storeSavedSequence(savedSequences, mgr.loginSequence);
          if (!useInMemory) {
            savePersistedSequences(historyDir, savedSequences);
          }
        }
        const safeSession = mgr.getRecordedSession({ includeSecrets: false });
        const includeArtifactValues = body.includeArtifactValues === true;
        const responsePayload = {
          ...outcome,
          ...safeSession,
          ...(includeArtifactValues
            ? { authArtifacts: mgr.getRecordedSession({ includeSecrets: true }).authArtifacts }
            : {})
        };
        sendJson(res, 200, responsePayload);
      } catch (err) {
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : Boolean(
              err?.isGovernanceBlock ||
              err?.code === 'SSRF_POLICY_BLOCKED' ||
              err?.code === 'TARGET_RULE_BLOCKED' ||
              err?.code === 'DNS_REBIND_OR_PRIVATE_IP'
            ) ? 403 : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governed?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: POST /api/sca/analyze (Runtime Software Composition Analysis) ──
    if (method === 'POST' && pathname === '/api/sca/analyze') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governedFetch = null;
      try {
        const rawTargetCandidate = body.target ?? body.targetUrl ?? body.url;
        const rawTarget = typeof rawTargetCandidate === 'string' ? rawTargetCandidate.trim() : '';
        if (typeof body.html === 'string' && !rawTarget) {
          const runtimeSca = extractRuntimeScaFromResponse({
            html: body.html,
            headers: (body.headers && typeof body.headers === 'object' && !Array.isArray(body.headers)) ? body.headers : {},
            pageUrl: ''
          });
          sendJson(res, 200, { runtimeSca });
          return;
        }
        if (!rawTarget) {
          sendJson(res, 400, { error: 'Provide "target" / "targetUrl" or "html" for Runtime SCA analysis' });
          return;
        }
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: [rawTarget],
          allowPrivate,
          overrideBlackout: body.overrideBlackout === true,
          action: 'sca:analyze'
        }))) {
          return;
        }
        const targetCheck = validateAndGateUrl(rawTarget, { allowPrivate, scopeRules, normalizeBare: true });
        if (!targetCheck.ok) {
          sendJson(res, targetCheck.status, targetCheck.payload);
          return;
        }
        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const targetPinStore = new TargetPinStore({ allowPrivate });
        const cleanSourceIp = typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : null;
        const dnsCheck = await prevalidateResolvedTarget(targetCheck.url, {
          allowPrivate,
          scopeRules,
          dnsResolver,
          targetPinStore,
          sourceIp: cleanSourceIp
        });
        if (!dnsCheck.ok) {
          sendJson(res, dnsCheck.status, dnsCheck.payload);
          return;
        }
        const resolvedIpsByTarget = new Map();
        if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
          resolvedIpsByTarget.set(targetCheck.url, dnsCheck.preDns.resolvedIps);
        }
        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: [targetCheck.url],
          resolvedIpsByTarget,
          allowPrivate,
          checkBlackout: false,
          action: 'sca:analyze'
        }))) {
          return;
        }
        const scaDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'sca:analyze'
        });
        const scaEnforceDns = !options.fetcher || Boolean(dnsResolver);
        governedFetch = createGovernedFetch({
          allowPrivate,
          sourceIp: cleanSourceIp,
          scopeRules,
          trafficStore: createTenantTrafficStore(callerTenantId),
          ...(scaEnforceDns ? { targetPinStore } : {}),
          enforceDnsValidation: scaEnforceDns,
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(scaDeploymentGuard ? { deploymentGuardCheck: scaDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {})
        });
        const runtimeSca = await detectRuntimeScaFindings(targetCheck.url, governedFetch);
        sendJson(res, 200, { target: targetCheck.url, runtimeSca });
      } catch (err) {
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : Boolean(
              err?.isGovernanceBlock ||
              err?.code === 'SSRF_POLICY_BLOCKED' ||
              err?.code === 'TARGET_RULE_BLOCKED' ||
              err?.code === 'DNS_REBIND_OR_PRIVATE_IP'
            ) ? 403 : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governedFetch?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: GET /api/asm/sbom (Zero-Touch Runtime SCA SBOM & CVE Drift) ────
    if (method === 'GET' && pathname === '/api/asm/sbom') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      try {
        const records = [];
        if (!(authEnabled && useInMemory)) {
          try {
            const histFilter = {
              tenantId: callerTenantId,
              authEnabled,
              ...(options.historyDir || authEnabled ? { historyDir } : {})
            };
            const histList = listHistory(histFilter);
            if (Array.isArray(histList)) {
              for (const item of histList) {
                if (!item?.id) continue;
                const rec = loadHistoryById(item.id, histFilter);
                if (rec) records.push(rec);
              }
            }
          } catch {
            // Ignore disk history errors in memory-only mode
          }
        }
        for (const job of jobs.values()) {
          if (authEnabled && normalizeTenantId(job?.tenantId) !== callerTenantId) {
            continue;
          }
          if (job?.status === 'completed' && job.result) {
            records.push({
              id: job.id,
              tenantId: normalizeTenantId(job.tenantId),
              timestamp: job.result.completedAt || new Date().toISOString(),
              targets: job.targets,
              stacks: job.result.stacks,
              runtimeSca: job.result.runtimeSca,
              results: job.result.results
            });
          }
        }
        const report = buildSbomAndCveDriftReport(records);
        sendJson(res, 200, report);
      } catch (err) {
        sendJson(res, 500, { error: `Failed to generate SBOM drift report: ${err.message}` });
      }
      return;
    }

    // ── API: POST /api/asm/rbac-audit (Multi-Role RBAC & BFLA Matrix Audit) ──
    if (method === 'POST' && pathname === '/api/asm/rbac-audit') {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      let governedFetch = null;
      try {
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        let validatedSecondaryHeaders = null;
        if (body.secondaryAuthHeaders !== undefined && body.secondaryAuthHeaders !== null) {
          if (typeof body.secondaryAuthHeaders !== 'object' || Array.isArray(body.secondaryAuthHeaders)) {
            sendJson(res, 400, { error: 'secondaryAuthHeaders must be a header object' });
            return;
          }
          const hdrValidation = validateCustomHeadersResult(body.secondaryAuthHeaders);
          if (!hdrValidation.valid) {
            sendJson(res, 400, { error: hdrValidation.error });
            return;
          }
          validatedSecondaryHeaders = hdrValidation.headers;
        }

        let menus = null;
        let forms = null;

        if (Array.isArray(body.discoveredMenus) || Array.isArray(body.discoveredForms)) {
          menus = Array.isArray(body.discoveredMenus)
            ? body.discoveredMenus.filter(m => m && typeof m === 'object').map(m => ({ ...m }))
            : [];
          forms = Array.isArray(body.discoveredForms)
            ? body.discoveredForms.filter(f => f && typeof f === 'object').map(f => ({ ...f }))
            : [];
        } else if (typeof body.scanId === 'string' && body.scanId.trim()) {
          const job = jobs.get(body.scanId.trim());
          if (!job) {
            sendJson(res, 404, { error: 'Scan job not found or not yet completed' });
            return;
          }
          if (authEnabled && normalizeTenantId(job.tenantId) !== callerTenantId) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          if (!job.result) {
            sendJson(res, 404, { error: 'Scan job not found or not yet completed' });
            return;
          }
          menus = Array.isArray(job.result.discoveredMenus) ? job.result.discoveredMenus : [];
          forms = Array.isArray(job.result.discoveredForms) ? job.result.discoveredForms : [];
        } else if (typeof body.historyId === 'string' && body.historyId.trim()) {
          const hid = body.historyId.trim();
          if (!/^[a-zA-Z0-9._-]+\.json$/.test(hid)) {
            sendJson(res, 400, { error: 'Invalid historyId format' });
            return;
          }
          const histOutcome = loadTenantScanOrHistoryRecord(hid, callerTenantId);
          if (histOutcome.forbidden) {
            sendJson(res, 403, { error: 'Cross-tenant access denied' });
            return;
          }
          const record = histOutcome.record;
          if (!record) {
            sendJson(res, 404, { error: 'History record not found' });
            return;
          }
          menus = Array.isArray(record.discoveredMenus) ? record.discoveredMenus : [];
          forms = Array.isArray(record.discoveredForms) ? record.discoveredForms : [];
        } else {
          sendJson(res, 400, {
            error: 'Provide "discoveredMenus"/"discoveredForms", "scanId", or "historyId" for RBAC audit'
          });
          return;
        }

        const dnsResolver = options.dnsResolver ?? options.retestOptions?.dnsResolver ?? null;
        const targetPinStore = new TargetPinStore({ allowPrivate });
        const cleanSourceIp = typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : null;

        const rawTargetCandidate = body.target ?? body.targetUrl;
        const explicitTargetUrl = typeof rawTargetCandidate === 'string' && rawTargetCandidate.trim()
          ? rawTargetCandidate.trim()
          : '';
        const candidateUrls = new Set();
        const guardUrls = new Set();
        if (explicitTargetUrl) {
          candidateUrls.add(explicitTargetUrl);
          guardUrls.add(explicitTargetUrl);
        }
        for (const m of menus) {
          if (typeof m?.url === 'string' && m.url.trim()) {
            const mu = m.url.trim();
            candidateUrls.add(mu);
            guardUrls.add(mu);
          }
        }
        for (const f of forms) {
          const actionU = typeof f?.actionUrl === 'string' && f.actionUrl.trim() ? f.actionUrl.trim() : '';
          const pageU = typeof f?.pageUrl === 'string' && f.pageUrl.trim() ? f.pageUrl.trim() : '';
          const u = actionU || pageU;
          if (u) candidateUrls.add(u);
          if (actionU && /^https?:\/\//i.test(actionU)) guardUrls.add(actionU);
          if (pageU && /^https?:\/\//i.test(pageU)) guardUrls.add(pageU);
        }

        if (!(await enforceOutboundRouteGuardrails(req, res, {
          authz,
          targets: Array.from(guardUrls),
          allowPrivate,
          overrideBlackout: body.overrideBlackout === true,
          action: 'asm:rbac-audit'
        }))) {
          return;
        }

        const validatedUrls = [];
        const resolvedIpsByTarget = new Map();
        for (const rawUrl of candidateUrls) {
          const urlCheck = validateAndGateUrl(rawUrl, { allowPrivate, scopeRules, normalizeBare: false });
          if (!urlCheck.ok) {
            sendJson(res, urlCheck.status, urlCheck.payload);
            return;
          }
          const dnsCheck = await prevalidateResolvedTarget(urlCheck.url, {
            allowPrivate,
            scopeRules,
            dnsResolver,
            targetPinStore,
            sourceIp: cleanSourceIp
          });
          if (!dnsCheck.ok) {
            sendJson(res, dnsCheck.status, dnsCheck.payload);
            return;
          }
          validatedUrls.push(urlCheck.url);
          if (Array.isArray(dnsCheck.preDns?.resolvedIps) && dnsCheck.preDns.resolvedIps.length > 0) {
            resolvedIpsByTarget.set(urlCheck.url, dnsCheck.preDns.resolvedIps);
          }
        }
        if (validatedUrls.length > 0) {
          if (!(await enforceOutboundRouteGuardrails(req, res, {
            authz,
            targets: validatedUrls,
            resolvedIpsByTarget,
            allowPrivate,
            checkBlackout: false,
            action: 'asm:rbac-audit'
          }))) {
            return;
          }
        }

        const rbacDeploymentGuard = createDeploymentHopGuard({
          authz,
          allowPrivate,
          action: 'asm:rbac-audit'
        });
        const rbacEnforceDns = !options.fetcher || Boolean(dnsResolver);
        governedFetch = createGovernedFetch({
          allowPrivate,
          sourceIp: cleanSourceIp,
          scopeRules,
          trafficStore: createTenantTrafficStore(callerTenantId),
          ...(rbacEnforceDns ? { targetPinStore } : {}),
          enforceDnsValidation: rbacEnforceDns,
          ...(dnsResolver ? { dnsResolver } : {}),
          ...(rbacDeploymentGuard ? { deploymentGuardCheck: rbacDeploymentGuard } : {}),
          ...(options.fetcher ? { fetcher: options.fetcher } : {})
        });

        const maxProbes = Number.isFinite(Number(body.maxProbes))
          ? Math.max(1, Math.min(50, Math.floor(Number(body.maxProbes))))
          : 12;

        const rbacMatrix = await auditMenuAndFormAccessControl({
          discoveredMenus: menus,
          discoveredForms: forms,
          unauthFetch: governedFetch,
          secondaryAuthHeaders: validatedSecondaryHeaders,
          maxProbes
        });

        sendJson(res, 200, { rbacMatrix });
      } catch (err) {
        const status = err instanceof DeploymentGuardError
          ? err.statusCode
          : Boolean(
              err?.isGovernanceBlock ||
              err?.code === 'SSRF_POLICY_BLOCKED' ||
              err?.code === 'TARGET_RULE_BLOCKED' ||
              err?.code === 'DNS_REBIND_OR_PRIVATE_IP'
            ) ? 403 : 400;
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      } finally {
        try {
          governedFetch?.destroyAgents?.();
        } catch {}
      }
      return;
    }

    // ── API: GET /api/auth/sessions (List Recorded Sessions) ────────────────
    if (method === 'GET' && pathname === '/api/auth/sessions') {
      const authz = requirePrincipalAuthz(req, res, 'vault:read');
      if (!authz) return;
      const includeArtifactsParam = (parsedUrl.searchParams.get('includeArtifactValues') || '').trim().toLowerCase();
      const includeArtifactValues = includeArtifactsParam === '1' || includeArtifactsParam === 'true';
      const rawOriginFilter = (parsedUrl.searchParams.get('origin') || parsedUrl.searchParams.get('targetUrl') || '').trim();
      let filterOrigin = '';
      if (rawOriginFilter) {
        try {
          filterOrigin = new URL(rawOriginFilter).origin.toLowerCase();
        } catch {
          filterOrigin = rawOriginFilter.toLowerCase();
        }
      }

      const sessions = [];
      for (const s of recordedSessions.values()) {
        if (authEnabled && (s.tenantId || 'default') !== authz.tenantId) {
          continue;
        }
        const mgr = AuthSessionManager.fromRecordedSession(s);
        const safeSession = mgr.getRecordedSession({ includeSecrets: false });
        if (authEnabled) {
          safeSession.tenantId = s.tenantId || 'default';
        }
        if (filterOrigin) {
          const candidates = [safeSession.targetUrl, safeSession.loginUrl, safeSession.postLoginUrl].filter(Boolean);
          const matchesOrigin = candidates.some(u => {
            try {
              return new URL(u).origin.toLowerCase() === filterOrigin;
            } catch {
              return String(u).toLowerCase().includes(filterOrigin);
            }
          });
          if (!matchesOrigin) continue;
        }
        if (includeArtifactValues) {
          safeSession.authArtifacts = mgr.getRecordedSession({ includeSecrets: true }).authArtifacts;
        }
        sessions.push(safeSession);
      }
      sendJson(res, 200, { sessions });
      return;
    }

    // ── API: DELETE /api/auth/sessions/:id (Delete Recorded Session) ────────
    const authSessionDeleteMatch = pathname.match(/^\/api\/auth\/sessions\/([^/]+)$/);
    if (method === 'DELETE' && authSessionDeleteMatch) {
      const authz = requirePrincipalAuthz(req, res, 'vault:write');
      if (!authz) return;
      let sessionId;
      try {
        sessionId = decodeURIComponent(authSessionDeleteMatch[1]);
      } catch {
        sendJson(res, 400, { error: 'Invalid session ID' });
        return;
      }
      const existingSession = recordedSessions.get(sessionId);
      if (!existingSession) {
        sendJson(res, 404, { error: 'Recorded session not found' });
        return;
      }
      if (authEnabled && (existingSession.tenantId || 'default') !== authz.tenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      recordedSessions.delete(sessionId);
      sendJson(res, 200, { deleted: true, sessionId });
      return;
    }

    // ── API: Target Systems Registry, Clone & Delta Re-Scan ─────────────────
    if (method === 'GET' && pathname === '/api/target-systems') {
      const authz = requirePrincipalAuthz(req, res, 'scans:read');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      if (dbRepos?.targetSystems?.listTargetSystems) {
        await syncTargetSystemsFromDb(dbRepos, callerTenantId);
      }
      const systems = [];
      for (const s of targetSystems.values()) {
        if (authEnabled && normalizeTenantId(s?.tenantId) !== callerTenantId) {
          continue;
        }
        systems.push(exportTargetSystem(s, { includeSecrets: false }));
      }
      sendJson(res, 200, { systems });
      return;
    }

    if (method === 'POST' && pathname === '/api/target-systems') {
      const initialAuthz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!initialAuthz) return;
      const body = await parseJsonBody(req, res);
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const requestedTenant = (authEnabled && typeof body.tenantId === 'string' && body.tenantId.trim())
        ? body.tenantId.trim()
        : undefined;
      const authz = requestedTenant ? requirePrincipalAuthz(req, res, 'scans:write', requestedTenant) : initialAuthz;
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      try {
        const allowPrivate = body.allowPrivate !== undefined ? Boolean(body.allowPrivate) : defaultAllowPrivate;
        const sys = normalizeTargetSystem({ ...body, allowPrivate });
        sys.tenantId = callerTenantId;
        const validated = await validateTargetSystemUrls(sys, {
          checkDns: Boolean(authEnabled || deployedMode || requireDomainVerification)
        });
        if (!validated.ok) {
          sendJson(res, validated.status, validated.payload);
          return;
        }
        if (authEnabled || deployedMode || requireDomainVerification) {
          await enforceScanDeploymentGuardrails(
            buildScanGuardContext({
              tenantId: callerTenantId,
              principal: authz.principal,
              targets: validated.targets || sys.targets,
              resolvedIpsByTarget: validated.resolvedIpsByTarget,
              allowPrivate: Boolean(sys.allowPrivate),
              skipQuota: true
            })
          );
        }
        storeTargetSystem(targetSystems, sys);
        if (!useInMemory) {
          savePersistedTargetSystems(historyDir, targetSystems);
        }
        if (dbRepos?.targetSystems?.upsertTargetSystem) {
          await persistTargetSystemToDb(dbRepos, callerTenantId, sys);
        }
        sendJson(res, 201, { system: exportTargetSystem(sys, { includeSecrets: false }) });
      } catch (err) {
        const status = err instanceof DeploymentGuardError ? err.statusCode : (err?.statusCode || (err?.isGovernanceBlock ? 403 : 400));
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    const targetSystemCloneMatch = pathname.match(/^\/api\/target-systems\/([^/]+)\/clone$/);
    if (method === 'POST' && targetSystemCloneMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      let sysId;
      try {
        sysId = decodeURIComponent(targetSystemCloneMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid target system ID' });
        return;
      }
      if (dbRepos?.targetSystems?.listTargetSystems && (!sysId || !targetSystems.has(sysId))) {
        await syncTargetSystemsFromDb(dbRepos, callerTenantId);
      }
      if (!sysId || !targetSystems.has(sysId)) {
        sendJson(res, 404, { error: 'Target system not found' });
        return;
      }
      const source = targetSystems.get(sysId);
      if (authEnabled && normalizeTenantId(source?.tenantId) !== callerTenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      try {
        const cloned = cloneTargetSystemConfig(source, body);
        cloned.tenantId = callerTenantId;
        const validated = await validateTargetSystemUrls(cloned, {
          checkDns: Boolean(authEnabled || deployedMode || requireDomainVerification)
        });
        if (!validated.ok) {
          sendJson(res, validated.status, validated.payload);
          return;
        }
        if (authEnabled || deployedMode || requireDomainVerification) {
          await enforceScanDeploymentGuardrails(
            buildScanGuardContext({
              tenantId: callerTenantId,
              principal: authz.principal,
              targets: validated.targets || cloned.targets,
              resolvedIpsByTarget: validated.resolvedIpsByTarget,
              allowPrivate: Boolean(cloned.allowPrivate),
              skipQuota: true
            })
          );
        }
        storeTargetSystem(targetSystems, cloned);
        if (!useInMemory) {
          savePersistedTargetSystems(historyDir, targetSystems);
        }
        if (dbRepos?.targetSystems?.upsertTargetSystem) {
          await persistTargetSystemToDb(dbRepos, callerTenantId, cloned);
        }
        sendJson(res, 201, {
          system: exportTargetSystem(cloned, { includeSecrets: false }),
          clonedFromId: source.id
        });
      } catch (err) {
        const status = err instanceof DeploymentGuardError ? err.statusCode : (err?.statusCode || (err?.isGovernanceBlock ? 403 : 400));
        sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
      }
      return;
    }

    const targetSystemRunMatch = pathname.match(/^\/api\/target-systems\/([^/]+)\/run$/);
    if (method === 'POST' && targetSystemRunMatch) {
      const authz = requirePrincipalAuthz(req, res, 'scans:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      if (!(await checkEndpointRateLimit(req, res, 'scan', null, callerTenantId, pathname))) {
        return;
      }
      let sysId;
      try {
        sysId = decodeURIComponent(targetSystemRunMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid target system ID' });
        return;
      }
      if (dbRepos?.targetSystems?.listTargetSystems && (!sysId || !targetSystems.has(sysId))) {
        await syncTargetSystemsFromDb(dbRepos, callerTenantId);
      }
      if (!sysId || !targetSystems.has(sysId)) {
        sendJson(res, 404, { error: 'Target system not found' });
        return;
      }
      const sys = targetSystems.get(sysId);
      if (authEnabled && normalizeTenantId(sys?.tenantId) !== callerTenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }
      const body = await parseOptionalJsonBody(req, res);
      if (!body) return;
      if (typeof body !== 'object' || Array.isArray(body)) {
        sendJson(res, 400, { error: 'Request body must be a JSON object' });
        return;
      }
      const runMode = body.mode === 'open_issues_only' ? 'open_issues_only' : 'full_profile';
      const { checks, fallbackToFullProfile } = resolveChecksForTargetSystemRun(sys, runMode, body.checks);

      const launched = await launchTargetSystemScan(sys, {
        runMode,
        checks,
        tenantId: callerTenantId,
        principal: authz.principal,
        overrideBlackout: body.overrideBlackout === true
      });
      if (!launched.ok) {
        sendJson(res, launched.status, launched.payload);
        return;
      }

      const nowDate = new Date();
      if (sys.schedule) {
        sys.schedule.lastTriggeredAt = nowDate.toISOString();
        if (sys.schedule.enabled) {
          sys.schedule.nextRunAt = computeNextScheduleRunAt(sys.schedule, nowDate);
        }
      }
      sys.updatedAt = nowDate.toISOString();
      if (!useInMemory) {
        savePersistedTargetSystems(historyDir, targetSystems);
      }
      if (dbRepos?.targetSystems?.upsertTargetSystem) {
        await persistTargetSystemToDb(dbRepos, callerTenantId, sys);
      }

      sendJson(res, 202, {
        scanId: launched.job.id,
        status: 'running',
        targetSystemId: sys.id,
        targetSystemName: sys.name,
        mode: runMode,
        checks,
        checksCount: checks.length,
        fallbackToFullProfile,
        targets: launched.job.targets
      });
      return;
    }

    const targetSystemItemMatch = pathname.match(/^\/api\/target-systems\/([^/]+)$/);
    if (targetSystemItemMatch && (method === 'GET' || method === 'PUT' || method === 'DELETE')) {
      const authz = requirePrincipalAuthz(req, res, method === 'GET' ? 'scans:read' : 'scans:write');
      if (!authz) return;
      const callerTenantId = authEnabled ? authz.tenantId : 'default';
      let sysId;
      try {
        sysId = decodeURIComponent(targetSystemItemMatch[1]).trim();
      } catch {
        sendJson(res, 400, { error: 'Invalid target system ID' });
        return;
      }
      if (dbRepos?.targetSystems?.listTargetSystems && (!sysId || !targetSystems.has(sysId))) {
        await syncTargetSystemsFromDb(dbRepos, callerTenantId);
      }
      if (!sysId || !targetSystems.has(sysId)) {
        sendJson(res, 404, { error: 'Target system not found' });
        return;
      }
      const existing = targetSystems.get(sysId);
      if (authEnabled && normalizeTenantId(existing?.tenantId) !== callerTenantId) {
        sendJson(res, 403, { error: 'Cross-tenant access denied' });
        return;
      }

      if (method === 'GET') {
        sendJson(res, 200, { system: exportTargetSystem(existing, { includeSecrets: false }) });
        return;
      }

      if (method === 'PUT') {
        const body = await parseJsonBody(req, res);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          if (body !== null) sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        try {
          const updated = normalizeTargetSystem(body, existing);
          updated.tenantId = authEnabled ? normalizeTenantId(existing.tenantId) : 'default';
          const validated = await validateTargetSystemUrls(updated, {
            checkDns: Boolean(authEnabled || deployedMode || requireDomainVerification)
          });
          if (!validated.ok) {
            sendJson(res, validated.status, validated.payload);
            return;
          }
          if (authEnabled || deployedMode || requireDomainVerification) {
            await enforceScanDeploymentGuardrails(
              buildScanGuardContext({
                tenantId: callerTenantId,
                principal: authz.principal,
                targets: validated.targets || updated.targets,
                resolvedIpsByTarget: validated.resolvedIpsByTarget,
                allowPrivate: Boolean(updated.allowPrivate),
                skipQuota: true
              })
            );
          }
          if (updated.sequenceId && savedSequences.has(updated.sequenceId) && (body.sequenceId !== undefined || !updated.sequenceName)) {
            const seqCandidate = savedSequences.get(updated.sequenceId);
            if (!authEnabled || normalizeTenantId(seqCandidate?.tenantId) === updated.tenantId) {
              updated.sequenceName = seqCandidate?.name || updated.sequenceId;
            }
          }
          storeTargetSystem(targetSystems, updated);
          if (!useInMemory) {
            savePersistedTargetSystems(historyDir, targetSystems);
          }
          if (dbRepos?.targetSystems?.upsertTargetSystem) {
            await persistTargetSystemToDb(dbRepos, updated.tenantId, updated);
          }
          sendJson(res, 200, { system: exportTargetSystem(updated, { includeSecrets: false }) });
        } catch (err) {
          const status = err instanceof DeploymentGuardError ? err.statusCode : (err?.statusCode || (err?.isGovernanceBlock ? 403 : 400));
          sendJson(res, status, { error: err.message, ...(err?.code ? { code: err.code } : {}) });
        }
        return;
      }

      if (method === 'DELETE') {
        targetSystems.delete(sysId);
        if (!useInMemory) {
          savePersistedTargetSystems(historyDir, targetSystems);
        }
        if (dbRepos?.targetSystems?.deleteTargetSystem) {
          await dbRepos.targetSystems.deleteTargetSystem(callerTenantId, sysId).catch(() => {});
        }
        sendJson(res, 200, { deleted: true, id: sysId });
        return;
      }
    }

    // ── Docs Media Assets (GIF / MP4 with RFC 9110 Range support) ───────────
    if (pathname.startsWith('/docs/media/')) {
      if (method !== 'GET' && method !== 'HEAD') {
        sendJson(res, 405, { error: 'Method Not Allowed' }, { Allow: 'GET, HEAD' });
        return;
      }
      serveDocsMedia(req, res, pathname);
      return;
    }

    // ── Static Assets (UI) ──────────────────────────────────────────────────
    if (method === 'GET' || method === 'HEAD') {
      serveStaticFile(req, res, pathname);
      return;
    }

    sendJson(res, 405, { error: 'Method Not Allowed' });
    } finally {
      earlyBodyState?.detach?.();
      if (req && typeof req === 'object' && '__secscanEarlyBody' in req) {
        delete req.__secscanEarlyBody;
      }
    }
  });

  server.context = {
    jobs,
    recordedSessions,
    savedSequences,
    systemVariables,
    targetSystems,
    runDueScheduledTargetSystems,
    getCveDbSyncState: () => cveDbSyncState,
    runDueCveDbSyncSchedule,
    graphStore,
    trafficStore,
    evidenceStore,
    llmPool,
    llmRecorder,
    aiAdvisor,
    sideQuestionService,
    getNoiseGovernor: () => noiseGovernor,
    skillRegistry,
    agentEngine,
    getScopeRules: () => scopeRules,
    getInterceptRules: () => interceptRules,
    authEnabled,
    authStore,
    secretVault,
    triageStore,
    runnerBroker,
    easmHistoryDir,
    oastWorkbenches,
    dbLayer,
    dbRepos,
    cache,
    domainVerificationService,
    deployedMode,
    requireDomainVerification
  };

  server.on('close', () => {
    serverClosing = true;
    if (scheduleTimer) clearInterval(scheduleTimer);
    for (const entry of oastWorkbenches.values()) {
      if (entry.idleTimer) {
        clearTimeout(entry.idleTimer);
        entry.idleTimer = null;
      }
      try {
        entry.provider?.stop?.().catch?.(() => {});
      } catch {}
    }
    oastWorkbenches.clear();
    if (ownsEvidenceStore) evidenceStore.close();
    if (ownsTrafficStore) trafficStore.close();
    if (ownsGraphStore) graphStore.close();
    if (ownsCache && typeof cache?.close === 'function') {
      cache.close().catch?.(() => {});
    }
    if (ownsDbLayer && typeof dbLayer?.close === 'function') {
      dbLayer.close().catch?.(() => {});
    }
  });

  return server;
}

/**
 * Starts the server and listens on the configured host & port.
 */
export async function startServer(options = {}) {
  const { port = 4321, host = '127.0.0.1' } = options;
  const authEnabled = Boolean(
    options.authEnabled ||
    process.env.SECSCAN_AUTH_ENABLED === '1' ||
    (options.authEnabled !== false && options.authStore)
  );

  validateProductionStartup({
    host,
    nodeEnv: options.nodeEnv ?? process.env.NODE_ENV,
    authEnabled,
    authStore: options.authStore,
    tokenSecret: options.tokenSecret ?? process.env.SECSCAN_TOKEN_SECRET,
    vaultKey: options.vaultKey ?? process.env.SECSCAN_VAULT_KEY,
    databaseUrl: options.databaseUrl ?? process.env.DATABASE_URL,
    pgHost: process.env.PGHOST,
    pgDatabase: process.env.PGDATABASE,
    allowLocalStorageInProd: options.allowLocalStorageInProd ?? process.env.SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD,
    allowUnsafeLocalNoAuth: options.allowUnsafeLocalNoAuth ?? process.env.SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH,
    db: options.db,
    dbRepos: options.dbRepos
  });

  let dbLayer = options.db || null;
  let ownsDb = Boolean(options.ownsDb);
  const pgEnvConfigured =
    Boolean(options.databaseUrl) ||
    Boolean(process.env.DATABASE_URL && process.env.DATABASE_URL.trim()) ||
    Boolean(options.pool) ||
    String(options.storageBackend ?? process.env.STORAGE_BACKEND ?? '').trim().toLowerCase() === 'postgres' ||
    Boolean(process.env.PGHOST && process.env.PGHOST.trim() && process.env.PGDATABASE && process.env.PGDATABASE.trim());

  if (!dbLayer && !options.dbRepos && !options.inMemory && pgEnvConfigured) {
    const requestedBackend = options.storageBackend ?? process.env.STORAGE_BACKEND ?? (process.env.PGHOST && process.env.PGDATABASE && !process.env.DATABASE_URL ? 'postgres' : 'auto');
    dbLayer = await createDatabaseLayer({
      ...(options.databaseUrl !== undefined ? { databaseUrl: options.databaseUrl } : {}),
      storageBackend: requestedBackend,
      ...(options.pool !== undefined ? { pool: options.pool } : {})
    });
    ownsDb = dbLayer?.backend === 'postgres';
  }

  const dbRepos = options.dbRepos || dbLayer?.repos || null;
  const cache = options.cache || createCacheLayer({
    dbRepos,
    ...(options.redisUrl !== undefined ? { redisUrl: options.redisUrl } : {}),
    ...(options.redisClient !== undefined ? { redisClient: options.redisClient } : {})
  });
  const ownsCache = !options.cache || Boolean(options.ownsCache);

  try {
    if (typeof cache?.connect === 'function') {
      await cache.connect().catch(() => {});
    }

    const server = createAppServer({
      ...options,
      host,
      db: dbLayer,
      dbRepos,
      ownsDb,
      cache,
      ownsCache
    });

    if (server.context.authStore && dbRepos) {
      await server.context.authStore.hydrateFromDb(dbRepos);
      if (dbRepos.tenants?.upsertTenant) {
        for (const org of server.context.authStore.listOrgs()) {
          const existingTenant = dbRepos.tenants.getTenant ? await dbRepos.tenants.getTenant(org.tenantId).catch(() => null) : null;
          if (!existingTenant) {
            await dbRepos.tenants.upsertTenant({
              tenantId: org.tenantId,
              name: org.name,
              metadata: org.metadata || {}
            }).catch(() => {});
          }
        }
      }
    }

    return await new Promise((resolve, reject) => {
      server.on('error', reject);
      server.listen(port, host, () => {
        const address = server.address();
        const actualPort = typeof address === 'object' && address ? address.port : port;
        const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
        const url = `http://${formattedHost}:${actualPort}`;
        console.log(`🚀 Security Scanner UI Server running at ${url}`);
        resolve({ server, port: actualPort, host, url });
      });
    });
  } catch (err) {
    if (ownsCache && typeof cache?.close === 'function') {
      await cache.close().catch(() => {});
    }
    if (ownsDb && typeof dbLayer?.close === 'function') {
      await dbLayer.close().catch(() => {});
    }
    throw err;
  }
}

// Automatically start if executed directly via `node core/server.js`
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = parseInt(process.env.PORT || '4321', 10);
  const host = process.env.HOST || '127.0.0.1';
  startServer({ port, host }).catch(err => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}
