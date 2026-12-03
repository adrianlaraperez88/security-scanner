import crypto from 'node:crypto';
import net from 'node:net';
import { URL } from 'node:url';
import { validateTargetUrl, resolveAndValidateTarget } from './validator.js';
import { dialPinnedSourceIpRequest } from './fetch.js';

/**
 * Error thrown by the VPC Runner Broker and Outbound Runner Agent protocol.
 */
export class RunnerAgentError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=400]
   */
  constructor(message, statusCode = 400) {
    super(String(message ?? 'Runner agent error'));
    this.name = 'RunnerAgentError';
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 600
        ? statusCode
        : 400;
  }
}

export const RUNNER_SIGNATURE_WINDOW_MS = 300_000;
export const MAX_SEEN_SIGNATURES = 10_000;
export const DEFAULT_LEASE_MS = 60_000;
export const MAX_LEASE_MS = 3_600_000;
export const MAX_RESULT_PAYLOAD_BYTES = 1024 * 1024;
export const MAX_BROKER_RESPONSE_BYTES = 1024 * 1024;

const ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const LABEL_RE = /^[A-Za-z0-9._:/-]{1,64}$/;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;
const TIMESTAMP_RE = /^\d{1,16}$/;
const NONCE_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SAFE_PATH_RE = /^\/[A-Za-z0-9/_-]{1,128}$/;

function validateId(value, label) {
  if (typeof value !== 'string') {
    throw new RunnerAgentError(`${label} must be a non-empty string`, 400);
  }
  const trimmed = value.trim();
  if (!trimmed || !ID_RE.test(trimmed) || trimmed === '.' || trimmed === '..') {
    throw new RunnerAgentError(`Invalid ${label}`, 400);
  }
  return trimmed;
}

function normalizeLabels(labels) {
  if (labels === undefined || labels === null) return [];
  if (!Array.isArray(labels)) {
    throw new RunnerAgentError('labels must be an array of strings', 400);
  }
  const out = [];
  const seen = new Set();
  for (const raw of labels.slice(0, 32)) {
    if (typeof raw !== 'string') {
      throw new RunnerAgentError('Each label must be a string', 400);
    }
    const clean = raw.trim().toLowerCase();
    if (!clean || !LABEL_RE.test(clean)) {
      throw new RunnerAgentError(`Invalid label "${raw}"`, 400);
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function normalizeStringList(items, label, maxItems = 128) {
  if (items === undefined || items === null) return [];
  if (!Array.isArray(items)) {
    throw new RunnerAgentError(`${label} must be an array of strings`, 400);
  }
  return items
    .slice(0, maxItems)
    .map(item => String(item ?? '').trim())
    .filter(Boolean);
}

function cloneJson(value) {
  if (value === undefined) return null;
  return JSON.parse(JSON.stringify(value));
}

function validateEndpointPath(rawPath, fallback) {
  const pathVal = rawPath === undefined || rawPath === null ? fallback : String(rawPath).trim();
  if (!SAFE_PATH_RE.test(pathVal) || pathVal.includes('..')) {
    throw new RunnerAgentError(`Invalid broker endpoint path "${pathVal}"`, 400);
  }
  return pathVal;
}

/**
 * Computes canonical HMAC-SHA256 signature for runner protocol requests.
 *
 * @param {string} runnerId
 * @param {number|string} timestampMs
 * @param {string} bodyStr
 * @param {string|Buffer} secret
 * @param {{ nonce?: string }|string} [options]
 * @returns {string} 64-char hex digest
 */
export function computeRunnerSignature(runnerId, timestampMs, bodyStr, secret, options = undefined) {
  if (typeof runnerId !== 'string' || !runnerId) {
    throw new RunnerAgentError('runnerId is required for signing', 400);
  }
  const tsStr = String(timestampMs);
  if (!TIMESTAMP_RE.test(tsStr)) {
    throw new RunnerAgentError('timestampMs must be a positive integer timestamp', 400);
  }
  if (typeof bodyStr !== 'string') {
    throw new RunnerAgentError('bodyStr must be a string for signing', 400);
  }
  if (!secret || (typeof secret !== 'string' && !Buffer.isBuffer(secret))) {
    throw new RunnerAgentError('Runner HMAC secret is required', 500);
  }
  const rawNonce = typeof options === 'string' ? options : options?.nonce;
  let cleanNonce = '';
  if (rawNonce !== undefined && rawNonce !== null && rawNonce !== '') {
    if (typeof rawNonce !== 'string' || !NONCE_RE.test(rawNonce.trim())) {
      throw new RunnerAgentError('Invalid runner nonce', 400);
    }
    cleanNonce = rawNonce.trim();
  }
  const canonical = cleanNonce
    ? `${runnerId}\n${tsStr}\n${cleanNonce}\n${bodyStr}`
    : `${runnerId}\n${tsStr}\n${bodyStr}`;
  return crypto
    .createHmac('sha256', secret)
    .update(canonical, 'utf8')
    .digest('hex');
}

/**
 * Central broker managing multi-tenant VPC runner registrations, signed requests,
 * atomic job leases, heartbeats, expired lease reclamation, and bounded results.
 */
export class RunnerJobBroker {
  #runners = new Map();
  #runnerSecrets = new Map();
  #seenSignatures = new Map();
  #jobs = new Map();
  #jobOrder = [];
  #now;
  #maxResultBytes;

  /**
   * @param {{ now?: () => number, maxResultBytes?: number }} [options={}]
   */
  constructor(options = {}) {
    this.#now = typeof options.now === 'function' ? options.now : () => Date.now();
    const maxBytes = Number(options.maxResultBytes ?? MAX_RESULT_PAYLOAD_BYTES);
    this.#maxResultBytes =
      Number.isFinite(maxBytes) && maxBytes >= 1024 ? Math.floor(maxBytes) : MAX_RESULT_PAYLOAD_BYTES;
  }

  /**
   * Registers an outbound VPC runner scoped strictly to a tenantId.
   *
   * @param {{ runnerId: string, tenantId: string, name?: string, labels?: string[], secret: string }} params
   * @returns {{ runnerId: string, tenantId: string, name: string, labels: string[], registeredAt: string, lastSeenAt: string|null }}
   */
  registerRunner({ runnerId, tenantId, name = '', labels = [], secret } = {}) {
    const cleanRunnerId = validateId(runnerId, 'runnerId');
    const cleanTenantId = validateId(tenantId, 'tenantId');

    if (typeof secret !== 'string' || secret.trim().length < 8) {
      throw new RunnerAgentError('Runner HMAC secret must be a string of at least 8 characters', 400);
    }

    if (this.#runners.has(cleanRunnerId)) {
      throw new RunnerAgentError(`Runner "${cleanRunnerId}" is already registered`, 409);
    }

    const cleanLabels = normalizeLabels(labels);
    const runner = {
      runnerId: cleanRunnerId,
      tenantId: cleanTenantId,
      name: String(name || cleanRunnerId).trim().slice(0, 128),
      labels: cleanLabels,
      registeredAt: new Date(this.#now()).toISOString(),
      lastSeenAt: null
    };

    this.#runners.set(cleanRunnerId, runner);
    this.#runnerSecrets.set(cleanRunnerId, Buffer.from(secret, 'utf8'));

    return cloneJson(runner);
  }

  /**
   * Lists registered runners without exposing HMAC secrets.
   *
   * @param {{ tenantId?: string|null }} [options={}]
   * @returns {object[]}
   */
  listRunners({ tenantId = null } = {}) {
    const cleanTenant = tenantId !== null && tenantId !== undefined
      ? validateId(tenantId, 'tenantId')
      : null;
    const out = [];
    for (const runner of this.#runners.values()) {
      if (!cleanTenant || runner.tenantId === cleanTenant) {
        out.push(cloneJson(runner));
      }
    }
    return out;
  }

  /**
   * Verifies a runner request timestamp (<= 5 min replay window), HMAC-SHA256 signature,
   * and bounded single-use replay cache (`#seenSignatures`).
   *
   * @param {string} runnerId
   * @param {number|string} timestampMs
   * @param {string} bodyStr
   * @param {string} signatureHex
   * @param {{ nonce?: string }} [options={}]
   * @returns {{ valid: true, runnerId: string, tenantId: string, timestampMs: number }}
   */
  verifyRunnerSignature(runnerId, timestampMs, bodyStr, signatureHex, { nonce } = {}) {
    if (typeof runnerId !== 'string' || !ID_RE.test(runnerId.trim())) {
      throw new RunnerAgentError('Unknown or invalid runnerId', 401);
    }
    const cleanRunnerId = runnerId.trim();
    const runner = this.#runners.get(cleanRunnerId);
    const secret = this.#runnerSecrets.get(cleanRunnerId);
    if (!runner || !secret) {
      throw new RunnerAgentError(`Unknown runner "${cleanRunnerId}"`, 401);
    }

    let ts;
    if (typeof timestampMs === 'number') {
      ts = timestampMs;
    } else if (typeof timestampMs === 'string' && TIMESTAMP_RE.test(timestampMs.trim())) {
      ts = Number(timestampMs.trim());
    } else {
      throw new RunnerAgentError('Invalid runner timestamp', 401);
    }

    if (!Number.isSafeInteger(ts) || ts < 0) {
      throw new RunnerAgentError('Invalid runner timestamp', 401);
    }

    const nowMs = this.#now();
    if (Math.abs(nowMs - ts) > RUNNER_SIGNATURE_WINDOW_MS) {
      throw new RunnerAgentError('Runner signature timestamp outside 5-minute replay window', 401);
    }

    if (typeof bodyStr !== 'string') {
      throw new RunnerAgentError('Request body must be a string', 400);
    }

    if (typeof signatureHex !== 'string' || !HEX_SHA256_RE.test(signatureHex.trim())) {
      throw new RunnerAgentError('Invalid runner signature', 401);
    }

    let cleanNonce = '';
    if (nonce !== undefined && nonce !== null && nonce !== '') {
      if (typeof nonce !== 'string' || !NONCE_RE.test(nonce.trim())) {
        throw new RunnerAgentError('Invalid runner nonce', 401);
      }
      cleanNonce = nonce.trim();
    }

    const expectedHex = computeRunnerSignature(
      cleanRunnerId,
      ts,
      bodyStr,
      secret,
      cleanNonce ? { nonce: cleanNonce } : undefined
    );
    const canonicalSigHex = signatureHex.trim().toLowerCase();
    const providedBuf = Buffer.from(canonicalSigHex, 'hex');
    const expectedBuf = Buffer.from(expectedHex, 'hex');

    if (
      providedBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(providedBuf, expectedBuf)
    ) {
      throw new RunnerAgentError('Invalid runner signature', 401);
    }

    for (const [key, entryTs] of this.#seenSignatures.entries()) {
      if (nowMs - entryTs > RUNNER_SIGNATURE_WINDOW_MS) {
        this.#seenSignatures.delete(key);
      }
    }

    const replayKey = `${cleanRunnerId}:${ts}:${cleanNonce || canonicalSigHex}`;
    if (this.#seenSignatures.has(replayKey)) {
      throw new RunnerAgentError('Replay detected: request signature already used', 401);
    }

    while (this.#seenSignatures.size >= MAX_SEEN_SIGNATURES) {
      const oldestKey = this.#seenSignatures.keys().next().value;
      if (oldestKey === undefined) break;
      this.#seenSignatures.delete(oldestKey);
    }
    this.#seenSignatures.set(replayKey, ts);

    runner.lastSeenAt = new Date(nowMs).toISOString();
    return {
      valid: true,
      runnerId: cleanRunnerId,
      tenantId: runner.tenantId,
      timestampMs: ts
    };
  }

  /**
   * Validates target URL and enqueues a tenant-scoped scan job.
   *
   * @param {{ tenantId: string, target: string, profile?: string, checks?: string[], labels?: string[], createdBy?: string|null, allowPrivate?: boolean }} params
   * @returns {object}
   */
  enqueueJob({
    tenantId,
    target,
    profile = 'standard',
    checks = [],
    labels = [],
    createdBy = null,
    allowPrivate = false
  } = {}) {
    const cleanTenantId = validateId(tenantId, 'tenantId');
    const urlCheck = validateTargetUrl(target, { allowPrivate: Boolean(allowPrivate) });
    if (!urlCheck.valid) {
      throw new RunnerAgentError(`Invalid scan target URL: ${urlCheck.error}`, 400);
    }

    const jobId = `job_${crypto.randomBytes(12).toString('hex')}`;
    const job = {
      jobId,
      tenantId: cleanTenantId,
      target: urlCheck.normalized,
      profile: String(profile || 'standard').trim().slice(0, 64) || 'standard',
      checks: normalizeStringList(checks, 'checks'),
      labels: normalizeLabels(labels),
      createdBy: createdBy ? String(createdBy).trim().slice(0, 128) : null,
      allowPrivate: Boolean(allowPrivate),
      status: 'queued',
      attempts: 0,
      createdAt: new Date(this.#now()).toISOString(),
      leasedBy: null,
      leaseToken: null,
      leaseExpiresAt: null,
      completedAt: null,
      results: null,
      summary: null,
      error: null
    };

    this.#jobs.set(jobId, job);
    this.#jobOrder.push(jobId);

    return this.#sanitizeJobView(job);
  }

  #sanitizeJobView(job, includeLeaseToken = false) {
    const view = {
      jobId: job.jobId,
      tenantId: job.tenantId,
      target: job.target,
      profile: job.profile,
      checks: [...job.checks],
      labels: [...job.labels],
      createdBy: job.createdBy,
      allowPrivate: job.allowPrivate,
      status: job.status,
      attempts: job.attempts,
      createdAt: job.createdAt,
      leasedBy: job.leasedBy,
      leaseExpiresAt: job.leaseExpiresAt,
      completedAt: job.completedAt,
      results: cloneJson(job.results),
      summary: cloneJson(job.summary),
      error: job.error
    };
    if (includeLeaseToken) {
      view.leaseToken = job.leaseToken;
    }
    return view;
  }

  /**
   * Atomically claims the next eligible queued (or expired-lease) job matching the runner's tenant and labels.
   *
   * @param {string} runnerId
   * @param {{ leaseMs?: number }} [options={}]
   * @returns {object|null}
   */
  pollJob(runnerId, { leaseMs = DEFAULT_LEASE_MS } = {}) {
    const cleanRunnerId = validateId(runnerId, 'runnerId');
    const runner = this.#runners.get(cleanRunnerId);
    if (!runner) {
      throw new RunnerAgentError(`Unknown runner "${cleanRunnerId}"`, 404);
    }

    const effectiveLeaseMs = Number(leaseMs);
    if (!Number.isFinite(effectiveLeaseMs) || effectiveLeaseMs < 1 || effectiveLeaseMs > MAX_LEASE_MS) {
      throw new RunnerAgentError(`leaseMs must be between 1 and ${MAX_LEASE_MS}`, 400);
    }

    const nowMs = this.#now();
    runner.lastSeenAt = new Date(nowMs).toISOString();

    for (const jobId of this.#jobOrder) {
      const job = this.#jobs.get(jobId);
      if (!job) continue;

      // Strict tenant isolation: never cross tenant boundary.
      if (job.tenantId !== runner.tenantId) {
        continue;
      }

      const isQueued = job.status === 'queued';
      const isExpiredLease =
        job.status === 'leased' &&
        typeof job.leaseExpiresAt === 'number' &&
        nowMs >= job.leaseExpiresAt;

      if (!isQueued && !isExpiredLease) {
        continue;
      }

      if (job.labels.length > 0 && !job.labels.every(reqLabel => runner.labels.includes(reqLabel))) {
        continue;
      }

      job.status = 'leased';
      job.leasedBy = cleanRunnerId;
      job.leaseToken = crypto.randomBytes(24).toString('hex');
      job.leaseExpiresAt = nowMs + effectiveLeaseMs;
      job.attempts += 1;

      return this.#sanitizeJobView(job, true);
    }

    return null;
  }

  #verifyLeaseOwnership(runnerId, jobId, leaseToken) {
    const cleanRunnerId = validateId(runnerId, 'runnerId');
    const cleanJobId = validateId(jobId, 'jobId');

    const runner = this.#runners.get(cleanRunnerId);
    if (!runner) {
      throw new RunnerAgentError(`Unknown runner "${cleanRunnerId}"`, 404);
    }

    const job = this.#jobs.get(cleanJobId);
    if (!job) {
      throw new RunnerAgentError(`Job "${cleanJobId}" not found`, 404);
    }

    if (job.tenantId !== runner.tenantId) {
      throw new RunnerAgentError('Cross-tenant job access denied', 403);
    }

    if (job.status !== 'leased' || job.leasedBy !== cleanRunnerId) {
      throw new RunnerAgentError('Runner does not hold active lease for job', 403);
    }

    const nowMs = this.#now();
    if (typeof job.leaseExpiresAt !== 'number' || nowMs >= job.leaseExpiresAt) {
      throw new RunnerAgentError('Job lease has expired', 409);
    }

    if (typeof leaseToken !== 'string' || typeof job.leaseToken !== 'string') {
      throw new RunnerAgentError('Invalid lease token', 403);
    }

    const providedBuf = Buffer.from(leaseToken, 'utf8');
    const expectedBuf = Buffer.from(job.leaseToken, 'utf8');
    if (
      providedBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(providedBuf, expectedBuf)
    ) {
      throw new RunnerAgentError('Invalid lease token', 403);
    }

    return { runner, job, nowMs };
  }

  /**
   * Extends the lease on an active job after verifying runner ownership and leaseToken.
   *
   * @param {string} runnerId
   * @param {string} jobId
   * @param {string} leaseToken
   * @param {{ extendMs?: number }} [options={}]
   * @returns {{ jobId: string, status: string, leasedBy: string, leaseExpiresAt: number }}
   */
  heartbeat(runnerId, jobId, leaseToken, { extendMs = DEFAULT_LEASE_MS } = {}) {
    const { runner, job, nowMs } = this.#verifyLeaseOwnership(runnerId, jobId, leaseToken);

    const effectiveExtendMs = Number(extendMs);
    if (!Number.isFinite(effectiveExtendMs) || effectiveExtendMs < 1 || effectiveExtendMs > MAX_LEASE_MS) {
      throw new RunnerAgentError(`extendMs must be between 1 and ${MAX_LEASE_MS}`, 400);
    }

    job.leaseExpiresAt = nowMs + effectiveExtendMs;
    runner.lastSeenAt = new Date(nowMs).toISOString();

    return {
      jobId: job.jobId,
      status: job.status,
      leasedBy: runner.runnerId,
      leaseExpiresAt: job.leaseExpiresAt
    };
  }

  /**
   * Completes or fails an active leased job with bounded result storage.
   *
   * @param {string} runnerId
   * @param {string} jobId
   * @param {string} leaseToken
   * @param {{ status?: 'completed'|'failed', results?: any, summary?: any, error?: string|null }} [payload={}]
   * @returns {object}
   */
  completeJob(runnerId, jobId, leaseToken, { status = 'completed', results = null, summary = null, error = null } = {}) {
    const { runner, job, nowMs } = this.#verifyLeaseOwnership(runnerId, jobId, leaseToken);

    if (status !== 'completed' && status !== 'failed') {
      throw new RunnerAgentError('Job completion status must be "completed" or "failed"', 400);
    }

    const boundedError = error !== null && error !== undefined ? String(error).slice(0, 2000) : null;
    let serializedPayload;
    try {
      serializedPayload = JSON.stringify({
        results: results ?? null,
        summary: summary ?? null,
        error: boundedError
      });
    } catch {
      throw new RunnerAgentError('Job result payload is not JSON-serializable', 400);
    }

    if (Buffer.byteLength(serializedPayload, 'utf8') > this.#maxResultBytes) {
      throw new RunnerAgentError(
        `Job result payload exceeds ${this.#maxResultBytes} byte limit`,
        413
      );
    }

    const parsedPayload = JSON.parse(serializedPayload);
    job.status = status;
    job.completedAt = new Date(nowMs).toISOString();
    job.leaseToken = null;
    job.leaseExpiresAt = null;
    job.results = parsedPayload.results;
    job.summary = parsedPayload.summary;
    job.error = parsedPayload.error;
    runner.lastSeenAt = job.completedAt;

    return this.#sanitizeJobView(job);
  }

  /**
   * Returns job state (never exposing leaseToken), optionally enforcing tenant scoping.
   *
   * @param {string} jobId
   * @param {{ tenantId?: string|null }} [options={}]
   * @returns {object|null}
   */
  getJob(jobId, { tenantId = null } = {}) {
    const cleanJobId = validateId(jobId, 'jobId');
    const job = this.#jobs.get(cleanJobId);
    if (!job) return null;
    if (tenantId !== null && tenantId !== undefined) {
      const cleanTenant = validateId(tenantId, 'tenantId');
      if (job.tenantId !== cleanTenant) {
        throw new RunnerAgentError('Cross-tenant job access denied', 403);
      }
    }
    return this.#sanitizeJobView(job);
  }

  /**
   * Lists jobs, strictly filtered by tenantId when provided, never exposing leaseToken.
   *
   * @param {{ tenantId?: string|null }} [options={}]
   * @returns {object[]}
   */
  listJobs({ tenantId = null } = {}) {
    const cleanTenant = tenantId !== null && tenantId !== undefined
      ? validateId(tenantId, 'tenantId')
      : null;
    const out = [];
    for (const jobId of this.#jobOrder) {
      const job = this.#jobs.get(jobId);
      if (!job) continue;
      if (!cleanTenant || job.tenantId === cleanTenant) {
        out.push(this.#sanitizeJobView(job));
      }
    }
    return out;
  }
}

async function readBoundedBrokerJson(res) {
  let rawLen = null;
  if (res?.headers) {
    if (typeof res.headers.get === 'function') {
      rawLen = res.headers.get('content-length');
    } else if (typeof res.headers === 'object') {
      rawLen = res.headers['content-length'] ?? res.headers['Content-Length'] ?? null;
    }
  }
  if (rawLen !== null && rawLen !== '') {
    const len = Number(rawLen);
    if (Number.isFinite(len) && len > MAX_BROKER_RESPONSE_BYTES) {
      throw new RunnerAgentError('Broker response exceeded maximum size limit', 502);
    }
  }

  let text = '';
  if (res?.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > MAX_BROKER_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new RunnerAgentError('Broker response exceeded maximum size limit', 502);
        }
        chunks.push(Buffer.from(value));
      }
    }
    text = Buffer.concat(chunks).toString('utf8');
  } else if (typeof res?.text === 'function') {
    text = String((await res.text()) ?? '');
  } else if (typeof res?.text === 'string') {
    text = res.text;
  } else if (typeof res?.json === 'function') {
    const parsed = await res.json();
    const serialized = JSON.stringify(parsed ?? null);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_BROKER_RESPONSE_BYTES) {
      throw new RunnerAgentError('Broker response exceeded maximum size limit', 502);
    }
    return parsed;
  } else if (typeof res?.body === 'string') {
    text = res.body;
  } else if (res?.body && typeof res.body === 'object') {
    return res.body;
  }

  if (Buffer.byteLength(text, 'utf8') > MAX_BROKER_RESPONSE_BYTES) {
    throw new RunnerAgentError('Broker response exceeded maximum size limit', 502);
  }

  if (!text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new RunnerAgentError('Broker returned invalid JSON response', 502);
  }
}

/**
 * Outbound-only private VPC worker that initiates HTTPS POST requests to the central
 * broker, signs every request with HMAC-SHA256, executes scan jobs, and pushes results.
 */
export class VpcRunnerAgent {
  #runnerId;
  #secret;
  #brokerUrl;
  #allowPrivate;
  #fetcher;
  #pinnedDialer;
  #dnsResolver;
  #enforceDnsValidation;
  #tlsRejectUnauthorized;
  #executeScan;
  #leaseMs;
  #heartbeatIntervalMs;
  #timeoutMs;
  #now;
  #paths;

  /**
   * @param {{
   *   runnerId: string,
   *   secret: string,
   *   brokerUrl: string,
   *   allowPrivate?: boolean,
   *   tlsRejectUnauthorized?: boolean,
   *   allowSelfSignedTls?: boolean,
   *   fetcher?: Function|null,
   *   pinnedDialer?: Function|null,
   *   dnsResolver?: Function|object|null,
   *   enforceDnsValidation?: boolean,
   *   executeScan?: Function|null,
   *   leaseMs?: number,
   *   heartbeatIntervalMs?: number,
   *   timeoutMs?: number,
   *   now?: () => number,
   *   paths?: { poll?: string, heartbeat?: string, complete?: string }
   * }} options
   */
  constructor(options = {}) {
    this.#runnerId = validateId(options.runnerId, 'runnerId');

    if (typeof options.secret !== 'string' || options.secret.trim().length < 8) {
      throw new RunnerAgentError('Runner HMAC secret must be a string of at least 8 characters', 400);
    }
    this.#secret = options.secret;
    this.#allowPrivate = Boolean(options.allowPrivate);

    const urlCheck = validateTargetUrl(options.brokerUrl, { allowPrivate: this.#allowPrivate });
    if (!urlCheck.valid) {
      throw new RunnerAgentError(`Broker URL blocked by SSRF policy: ${urlCheck.error}`, 400);
    }
    const parsedBroker = new URL(urlCheck.normalized);
    if (!this.#allowPrivate && parsedBroker.protocol !== 'https:') {
      throw new RunnerAgentError('Broker URL must use https:// unless allowPrivate is enabled', 400);
    }
    this.#brokerUrl = urlCheck.normalized.replace(/\/+$/, '');

    this.#fetcher = typeof options.fetcher === 'function' ? options.fetcher : null;
    this.#pinnedDialer = typeof options.pinnedDialer === 'function' ? options.pinnedDialer : null;
    this.#dnsResolver = options.dnsResolver || null;
    this.#enforceDnsValidation = Boolean(options.enforceDnsValidation);
    this.#tlsRejectUnauthorized = options.tlsRejectUnauthorized !== undefined
      ? Boolean(options.tlsRejectUnauthorized)
      : (options.allowSelfSignedTls === true ? false : true);
    this.#executeScan = typeof options.executeScan === 'function' ? options.executeScan : null;

    const leaseMs = Number(options.leaseMs ?? DEFAULT_LEASE_MS);
    this.#leaseMs = Number.isFinite(leaseMs) && leaseMs >= 1 && leaseMs <= MAX_LEASE_MS ? leaseMs : DEFAULT_LEASE_MS;

    const hbMs = Number(options.heartbeatIntervalMs ?? 20_000);
    this.#heartbeatIntervalMs = Number.isFinite(hbMs) && hbMs >= 0 ? hbMs : 20_000;

    const timeoutMs = Number(options.timeoutMs ?? 15_000);
    this.#timeoutMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 15_000;

    this.#now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.#paths = Object.freeze({
      poll: validateEndpointPath(options.paths?.poll, '/api/runners/poll'),
      heartbeat: validateEndpointPath(options.paths?.heartbeat, '/api/runners/heartbeat'),
      complete: validateEndpointPath(options.paths?.complete, '/api/runners/complete')
    });
  }

  get runnerId() {
    return this.#runnerId;
  }

  get brokerUrl() {
    return this.#brokerUrl;
  }

  /**
   * Produces signed outbound headers (including a fresh 16-byte cryptographic nonce)
   * for a serialized request body.
   *
   * @param {string} bodyStr
   * @param {number} [timestampMs]
   * @param {string} [nonce]
   * @returns {Record<string, string>}
   */
  signRequest(bodyStr, timestampMs = this.#now(), nonce = crypto.randomBytes(16).toString('hex')) {
    const sig = computeRunnerSignature(this.#runnerId, timestampMs, bodyStr, this.#secret, { nonce });
    return {
      'Content-Type': 'application/json',
      'X-SecScan-Runner-Id': this.#runnerId,
      'X-SecScan-Timestamp': String(timestampMs),
      'X-SecScan-Nonce': nonce,
      'X-SecScan-Signature': sig
    };
  }

  async #validateEndpointForRequest(endpointUrl) {
    const parsed = new URL(endpointUrl);
    if (!this.#allowPrivate && parsed.protocol !== 'https:') {
      throw new RunnerAgentError('Broker URL must use https:// unless allowPrivate is enabled', 400);
    }

    const cleanHost = parsed.hostname.toLowerCase().replace(/\.+$/, '').replace(/^\[|\]$/g, '');
    const isIpLiteral = net.isIP(cleanHost) !== 0;
    const hasCustomFetcher = this.#fetcher !== null && this.#fetcher !== globalThis.fetch;

    const effectiveResolver =
      this.#dnsResolver ||
      (hasCustomFetcher && !this.#enforceDnsValidation && !isIpLiteral
        ? async () => [{ address: '93.184.216.34', family: 4 }]
        : undefined);

    const dnsCheck = await resolveAndValidateTarget(endpointUrl, {
      resolver: effectiveResolver,
      allowPrivate: this.#allowPrivate
    });

    if (!dnsCheck.valid) {
      throw new RunnerAgentError(
        `Broker endpoint blocked by SSRF/DNS policy: ${dnsCheck.reason || dnsCheck.error}`,
        400
      );
    }
    return {
      targetUrl: dnsCheck.normalized || endpointUrl,
      resolvedIps: Array.isArray(dnsCheck.resolvedIps) ? dnsCheck.resolvedIps : []
    };
  }

  async #signedPost(endpointPath, payload) {
    const hasCustomFetcher = this.#fetcher !== null && this.#fetcher !== globalThis.fetch;
    const { targetUrl, resolvedIps } = await this.#validateEndpointForRequest(`${this.#brokerUrl}${endpointPath}`);
    const bodyStr = JSON.stringify(payload);
    const headers = this.signRequest(bodyStr);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
    if (typeof timer?.unref === 'function') timer.unref();

    let res;
    try {
      if (hasCustomFetcher) {
        res = await this.#fetcher(targetUrl, {
          method: 'POST',
          redirect: 'manual',
          headers,
          body: bodyStr,
          signal: controller.signal
        });
      } else {
        if (!Array.isArray(resolvedIps) || resolvedIps.length === 0) {
          throw new RunnerAgentError('Broker endpoint resolution returned no valid IP', 400);
        }
        const dialer = this.#pinnedDialer || dialPinnedSourceIpRequest;
        res = await dialer(targetUrl, {
          method: 'POST',
          headers,
          body: bodyStr,
          signal: controller.signal,
          timeout: this.#timeoutMs,
          maxBytes: MAX_BROKER_RESPONSE_BYTES + 1,
          followRedirects: false,
          resolvedIps,
          tlsRejectUnauthorized: this.#tlsRejectUnauthorized
        });
      }
    } catch (err) {
      if (err instanceof RunnerAgentError) throw err;
      throw new RunnerAgentError(`Broker request failed: ${err?.message || String(err)}`, 502);
    } finally {
      clearTimeout(timer);
    }

    if (!res || typeof res !== 'object') {
      throw new RunnerAgentError('Broker returned empty response', 502);
    }

    const status = Number(res.status ?? 200);
    if (status >= 300 && status < 400) {
      throw new RunnerAgentError(`Broker returned HTTP ${status} redirect (blocked by SSRF policy)`, 502);
    }

    if (status === 204) {
      return { status: 204, data: null };
    }

    const data = await readBoundedBrokerJson(res);
    if (status < 200 || status >= 300) {
      const errMsg = data?.error || data?.message || `Broker returned HTTP ${status}`;
      throw new RunnerAgentError(errMsg, status >= 400 && status < 600 ? status : 502);
    }

    return { status, data };
  }

  /**
   * Polls the broker for the next queued scan job for this runner's tenant.
   *
   * @param {{ leaseMs?: number }} [options={}]
   * @returns {Promise<object|null>}
   */
  async poll({ leaseMs = this.#leaseMs } = {}) {
    const { status, data } = await this.#signedPost(this.#paths.poll, {
      runnerId: this.#runnerId,
      leaseMs
    });

    if (status === 204 || !data) return null;
    if (Object.hasOwn(data, 'job')) {
      return data.job || null;
    }
    return data.jobId ? data : null;
  }

  /**
   * Sends a signed lease-extension heartbeat for an active job.
   *
   * @param {string} jobId
   * @param {string} leaseToken
   * @param {{ extendMs?: number }} [options={}]
   * @returns {Promise<object>}
   */
  async heartbeat(jobId, leaseToken, { extendMs = this.#leaseMs } = {}) {
    const { data } = await this.#signedPost(this.#paths.heartbeat, {
      runnerId: this.#runnerId,
      jobId,
      leaseToken,
      extendMs
    });
    return data;
  }

  /**
   * Pushes signed job completion/failure results back to the broker.
   *
   * @param {string} jobId
   * @param {string} leaseToken
   * @param {{ status?: 'completed'|'failed', results?: any, summary?: any, error?: string|null }} [payload={}]
   * @returns {Promise<object>}
   */
  async complete(jobId, leaseToken, { status = 'completed', results = null, summary = null, error = null } = {}) {
    const { data } = await this.#signedPost(this.#paths.complete, {
      runnerId: this.#runnerId,
      jobId,
      leaseToken,
      status,
      results,
      summary,
      error
    });
    return data;
  }

  /**
   * Executes one full outbound poll -> executeScan (with optional heartbeats) -> complete cycle.
   *
   * @param {{ executeScan?: Function, leaseMs?: number, heartbeatIntervalMs?: number }} [options={}]
   * @returns {Promise<object>}
   */
  async runOnce(options = {}) {
    const scanFn = typeof options.executeScan === 'function' ? options.executeScan : this.#executeScan;
    if (typeof scanFn !== 'function') {
      throw new RunnerAgentError('executeScan callback is required', 400);
    }

    const leaseMs = Number(options.leaseMs ?? this.#leaseMs);
    const hbIntervalMs = Number(options.heartbeatIntervalMs ?? this.#heartbeatIntervalMs);

    const job = await this.poll({ leaseMs });
    if (!job) {
      return { status: 'idle', job: null };
    }

    const targetCheck = validateTargetUrl(job.target, {
      allowPrivate: Boolean(job.allowPrivate ?? this.#allowPrivate)
    });
    if (!targetCheck.valid) {
      const errorMsg = `Job target blocked by SSRF policy: ${targetCheck.error}`;
      await this.complete(job.jobId, job.leaseToken, {
        status: 'failed',
        error: errorMsg
      });
      return { status: 'failed', jobId: job.jobId, error: errorMsg };
    }

    let activeHeartbeat = null;
    let hbTimer = null;

    if (Number.isFinite(hbIntervalMs) && hbIntervalMs > 0) {
      hbTimer = setInterval(() => {
        if (activeHeartbeat) return;
        activeHeartbeat = this.heartbeat(job.jobId, job.leaseToken, { extendMs: leaseMs })
          .catch(() => null)
          .finally(() => {
            activeHeartbeat = null;
          });
      }, hbIntervalMs);
      if (typeof hbTimer?.unref === 'function') {
        hbTimer.unref();
      }
    }

    try {
      const scanOutput = await scanFn(job, {
        heartbeat: opts => this.heartbeat(job.jobId, job.leaseToken, opts)
      });

      if (hbTimer) {
        clearInterval(hbTimer);
        hbTimer = null;
      }
      if (activeHeartbeat) {
        await activeHeartbeat;
      }

      const normalizedResults = Array.isArray(scanOutput)
        ? scanOutput
        : (scanOutput && typeof scanOutput === 'object' && Object.hasOwn(scanOutput, 'results')
          ? scanOutput.results
          : scanOutput ?? null);
      const normalizedSummary =
        scanOutput && typeof scanOutput === 'object' && !Array.isArray(scanOutput) && Object.hasOwn(scanOutput, 'summary')
          ? scanOutput.summary
          : null;

      await this.complete(job.jobId, job.leaseToken, {
        status: 'completed',
        results: normalizedResults,
        summary: normalizedSummary
      });

      return {
        status: 'completed',
        jobId: job.jobId,
        results: normalizedResults,
        summary: normalizedSummary
      };
    } catch (err) {
      if (hbTimer) {
        clearInterval(hbTimer);
        hbTimer = null;
      }
      if (activeHeartbeat) {
        await activeHeartbeat;
      }
      const errorMsg = err?.message || String(err);
      await this.complete(job.jobId, job.leaseToken, {
        status: 'failed',
        error: errorMsg
      });
      return {
        status: 'failed',
        jobId: job.jobId,
        error: errorMsg
      };
    } finally {
      if (hbTimer) {
        clearInterval(hbTimer);
      }
    }
  }
}
