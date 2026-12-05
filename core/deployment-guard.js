import net from 'node:net';
import { URL } from 'node:url';
import {
  isForbiddenMetadataHost,
  isMetadataOrForbiddenIP,
  canonicalizeIpAddress,
  normalizeTargetInput
} from './validator.js';
import { ipMatchesCidr } from './guard.js';
import { hasEffectivePermission } from './auth-rbac.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const LOOPBACK_BIND_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]', '']);

export const DEFAULT_MAX_CONCURRENT_SCANS = 3;
export const DEFAULT_DAILY_SCAN_QUOTA = 50;

/**
 * Error thrown by deployment, startup, Host/Origin, and scan anti-abuse guardrails.
 */
export class DeploymentGuardError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=403]
   * @param {string} [code='DEPLOYMENT_GUARD_ERROR']
   */
  constructor(message, statusCode = 403, code = 'DEPLOYMENT_GUARD_ERROR') {
    super(String(message ?? 'Deployment guardrail violation'));
    this.name = 'DeploymentGuardError';
    this.statusCode =
      Number.isInteger(statusCode) && statusCode >= 400 && statusCode < 600
        ? statusCode
        : 403;
    this.code = String(code || 'DEPLOYMENT_GUARD_ERROR');
  }
}

function normalizeHostLiteral(hostname) {
  const lower = String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!lower) return '';
  if (lower.startsWith('[') && lower.endsWith(']')) {
    return lower;
  }
  return lower.includes(':') ? `[${lower}]` : lower;
}

/**
 * Returns true when `host` is a loopback bind address (`127.0.0.1`, `localhost`, `::1`, `[::1]`, or empty).
 *
 * @param {string} host
 * @returns {boolean}
 */
export function isLoopbackBindHost(host) {
  const normalized = String(host ?? '').trim().toLowerCase();
  return LOOPBACK_BIND_HOSTS.has(normalized);
}

/**
 * Resolves whether the server is running in a deployed / internet-exposed mode
 * (`NODE_ENV === 'production'` or non-loopback `HOST`).
 *
 * @param {object} [config={}]
 * @returns {{ isProduction: boolean, isNonLoopbackHost: boolean, deployedMode: boolean, host: string }}
 */
export function isDeployedMode(config = {}) {
  const opts = config && typeof config === 'object' ? config : {};
  const env = opts.env || process.env;
  const host = String(opts.host ?? env.HOST ?? '127.0.0.1').trim().toLowerCase();
  const isProduction = (opts.nodeEnv ?? env.NODE_ENV) === 'production';
  const isNonLoopbackHost = !isLoopbackBindHost(host);
  const deployedMode = opts.deployedMode !== undefined
    ? Boolean(opts.deployedMode)
    : (isProduction || isNonLoopbackHost);

  return { isProduction, isNonLoopbackHost, deployedMode, host };
}

/**
 * Fails closed on production or non-loopback startup if mandatory authentication,
 * cryptographic key lengths (>= 32), or PostgreSQL persistence are missing.
 *
 * @param {object} [config={}]
 * @returns {{ ok: true, isProduction: boolean, isNonLoopbackHost: boolean, deployedMode: boolean, allowUnsafeLocalNoAuth: boolean }}
 */
export function validateProductionStartup(config = {}) {
  const opts = config && typeof config === 'object' ? config : {};
  const env = opts.env || process.env;
  const { isProduction, isNonLoopbackHost, deployedMode } = isDeployedMode(opts);

  const rawUnsafeFlag = opts.allowUnsafeLocalNoAuth !== undefined
    ? opts.allowUnsafeLocalNoAuth
    : env.SECSCAN_ALLOW_UNSAFE_LOCAL_NO_AUTH;
  const allowUnsafeFlag = rawUnsafeFlag === true || String(rawUnsafeFlag ?? '').trim() === '1';
  const allowUnsafeLocalNoAuth = allowUnsafeFlag && !isNonLoopbackHost;

  if (!isProduction && !isNonLoopbackHost) {
    return {
      ok: true,
      isProduction,
      isNonLoopbackHost,
      deployedMode,
      allowUnsafeLocalNoAuth
    };
  }

  if (allowUnsafeLocalNoAuth) {
    return {
      ok: true,
      isProduction,
      isNonLoopbackHost,
      deployedMode,
      allowUnsafeLocalNoAuth: true
    };
  }

  const violations = [];

  const authEnabled = opts.authEnabled !== undefined
    ? Boolean(opts.authEnabled)
    : (String(env.SECSCAN_AUTH_ENABLED ?? '').trim() === '1' || Boolean(opts.authStore));

  if (!authEnabled) {
    violations.push('Authentication must be enabled (set SECSCAN_AUTH_ENABLED=1).');
  }

  const tokenSecret = opts.tokenSecret ?? env.SECSCAN_TOKEN_SECRET ?? '';
  const tokenSecretValid = Buffer.isBuffer(tokenSecret)
    ? tokenSecret.length >= 32
    : typeof tokenSecret === 'string' && tokenSecret.trim().length >= 32;
  if (!tokenSecretValid) {
    violations.push('SECSCAN_TOKEN_SECRET must be configured with at least 32 characters/bytes.');
  }

  const vaultKey = opts.vaultKey ?? opts.masterKey ?? env.SECSCAN_VAULT_KEY ?? '';
  const vaultKeyValid = Buffer.isBuffer(vaultKey)
    ? vaultKey.length >= 32
    : typeof vaultKey === 'string' && vaultKey.trim().length >= 32;
  if (!vaultKeyValid) {
    violations.push('SECSCAN_VAULT_KEY must be configured with at least 32 characters/bytes.');
  }

  const rawAllowLocalStorage = opts.allowLocalStorageInProd !== undefined
    ? opts.allowLocalStorageInProd
    : env.SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD;
  const allowLocalStorageInProd =
    rawAllowLocalStorage === true || String(rawAllowLocalStorage ?? '').trim() === '1';

  const databaseUrl = opts.databaseUrl ?? env.DATABASE_URL ?? '';
  const pgHost = opts.pgHost ?? env.PGHOST ?? '';
  const pgDatabase = opts.pgDatabase ?? env.PGDATABASE ?? '';
  const hasDatabaseUrl = typeof databaseUrl === 'string' && databaseUrl.trim().length > 0;
  const hasPgHostDb =
    typeof pgHost === 'string' && pgHost.trim().length > 0 &&
    typeof pgDatabase === 'string' && pgDatabase.trim().length > 0;
  const hasDbLayer = Boolean(opts.db?.backend === 'postgres' || opts.dbRepos);

  if (!allowLocalStorageInProd && !hasDatabaseUrl && !hasPgHostDb && !hasDbLayer) {
    violations.push(
      'PostgreSQL persistence (DATABASE_URL, or PGHOST + PGDATABASE) is required unless SECSCAN_ALLOW_LOCAL_STORAGE_IN_PROD=1 is explicitly set.'
    );
  }

  if (violations.length > 0) {
    throw new DeploymentGuardError(
      `Production/network startup blocked by security policy: ${violations.join(' ')}`,
      500,
      'PRODUCTION_STARTUP_BLOCKED'
    );
  }

  return {
    ok: true,
    isProduction,
    isNonLoopbackHost,
    deployedMode,
    allowUnsafeLocalNoAuth: false
  };
}

/**
 * Parses `SECSCAN_ALLOWED_HOSTS` (comma/newline-separated exact host[:port] entries, NO wildcards).
 *
 * @param {string|string[]|null|undefined} raw
 * @returns {Array<{ raw: string, hostname: string, port: string|null }>}
 */
export function parseAllowedHosts(raw) {
  if (raw === undefined || raw === null) {
    return [];
  }

  let items;
  if (Array.isArray(raw)) {
    items = raw;
  } else if (typeof raw === 'string') {
    items = raw.split(/[\r\n,]+/);
  } else {
    throw new DeploymentGuardError('SECSCAN_ALLOWED_HOSTS must be a string or array', 500, 'INVALID_ALLOWED_HOSTS');
  }

  const out = [];
  const seen = new Set();

  for (const item of items) {
    if (item === undefined || item === null) continue;
    const entry = String(item).trim();
    if (!entry) continue;

    if (
      CONTROL_CHAR_RE.test(entry) ||
      /\s/.test(entry) ||
      entry.includes('*') ||
      entry.includes('@') ||
      entry.includes('/') ||
      entry.includes('?') ||
      entry.includes('#') ||
      entry.includes('\\') ||
      entry.includes('://')
    ) {
      throw new DeploymentGuardError(
        `Invalid host entry "${entry}" in SECSCAN_ALLOWED_HOSTS (wildcards, schemes, paths, and userinfo are forbidden)`,
        500,
        'INVALID_ALLOWED_HOSTS'
      );
    }

    let formatted = entry;
    if (!entry.startsWith('[') && net.isIP(entry) === 6) {
      formatted = `[${entry}]`;
    }
    if (/:\s*$/.test(formatted)) {
      throw new DeploymentGuardError(`Invalid empty port in host entry "${entry}"`, 500, 'INVALID_ALLOWED_HOSTS');
    }

    let parsed;
    try {
      parsed = new URL(`http://${formatted}`);
    } catch {
      throw new DeploymentGuardError(`Invalid host entry "${entry}" in SECSCAN_ALLOWED_HOSTS`, 500, 'INVALID_ALLOWED_HOSTS');
    }

    if (
      parsed.username ||
      parsed.password ||
      parsed.pathname !== '/' ||
      parsed.search ||
      parsed.hash ||
      !parsed.hostname
    ) {
      throw new DeploymentGuardError(`Invalid host entry "${entry}" in SECSCAN_ALLOWED_HOSTS`, 500, 'INVALID_ALLOWED_HOSTS');
    }

    if (parsed.port) {
      const pNum = Number(parsed.port);
      if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) {
        throw new DeploymentGuardError(`Invalid port in host entry "${entry}"`, 500, 'INVALID_ALLOWED_HOSTS');
      }
    }

    const hostname = normalizeHostLiteral(parsed.hostname);
    if (!hostname || FORBIDDEN_KEYS.has(hostname)) {
      throw new DeploymentGuardError(`Invalid host entry "${entry}"`, 500, 'INVALID_ALLOWED_HOSTS');
    }
    const port = parsed.port || null;
    const key = `${hostname}|${port || '*'}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ raw: entry, hostname, port });
    }
  }

  return out;
}

/**
 * Parses `SECSCAN_ALLOWED_ORIGINS` (comma/newline-separated exact http(s) origins, NO wildcards/userinfo/paths).
 *
 * @param {string|string[]|null|undefined} raw
 * @returns {Array<{ origin: string, protocol: string, hostname: string, port: string }>}
 */
export function parseAllowedOrigins(raw) {
  if (raw === undefined || raw === null) {
    return [];
  }

  let items;
  if (Array.isArray(raw)) {
    items = raw;
  } else if (typeof raw === 'string') {
    items = raw.split(/[\r\n,]+/);
  } else {
    throw new DeploymentGuardError('SECSCAN_ALLOWED_ORIGINS must be a string or array', 500, 'INVALID_ALLOWED_ORIGINS');
  }

  const out = [];
  const seen = new Set();

  for (const item of items) {
    if (item === undefined || item === null) continue;
    const entry = String(item).trim();
    if (!entry) continue;

    if (
      CONTROL_CHAR_RE.test(entry) ||
      /\s/.test(entry) ||
      entry.includes('*') ||
      entry.includes('\\')
    ) {
      throw new DeploymentGuardError(
        `Invalid origin entry "${entry}" in SECSCAN_ALLOWED_ORIGINS`,
        500,
        'INVALID_ALLOWED_ORIGINS'
      );
    }

    let parsed;
    try {
      parsed = new URL(entry);
    } catch {
      throw new DeploymentGuardError(`Invalid origin URL "${entry}" in SECSCAN_ALLOWED_ORIGINS`, 500, 'INVALID_ALLOWED_ORIGINS');
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new DeploymentGuardError(
        `Origin "${entry}" must use http:// or https://`,
        500,
        'INVALID_ALLOWED_ORIGINS'
      );
    }
    if (
      parsed.username ||
      parsed.password ||
      parsed.pathname !== '/' ||
      parsed.search ||
      parsed.hash ||
      entry.endsWith('/')
    ) {
      throw new DeploymentGuardError(
        `Origin "${entry}" must not contain userinfo, path, query, or fragment`,
        500,
        'INVALID_ALLOWED_ORIGINS'
      );
    }

    const hostname = normalizeHostLiteral(parsed.hostname);
    if (!hostname || FORBIDDEN_KEYS.has(hostname)) {
      throw new DeploymentGuardError(`Invalid origin hostname in "${entry}"`, 500, 'INVALID_ALLOWED_ORIGINS');
    }
    const defaultPort = parsed.protocol === 'https:' ? '443' : '80';
    const port = parsed.port || defaultPort;
    const key = `${parsed.protocol}//${hostname}:${port}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({
        origin: parsed.origin,
        protocol: parsed.protocol,
        hostname,
        port
      });
    }
  }

  return out;
}

/**
 * Validates HTTP `Host` and `Origin` headers against loopback + configured
 * `SECSCAN_ALLOWED_HOSTS` / `SECSCAN_ALLOWED_ORIGINS` (DNS rebinding & CSRF protection).
 *
 * @param {object} req
 * @param {{ allowedHosts?: string|Array, allowedOrigins?: string|Array, env?: object }} [config={}]
 * @returns {boolean}
 */
export function isHostAndOriginAllowed(req, config = {}) {
  const opts = config && typeof config === 'object' ? config : {};
  const env = opts.env || process.env;

  const host = req?.headers?.['host'];
  if (!host || typeof host !== 'string') {
    return false;
  }

  const trimmedHost = host.trim();
  if (
    !trimmedHost ||
    CONTROL_CHAR_RE.test(trimmedHost) ||
    /\s/.test(trimmedHost) ||
    trimmedHost.includes('@') ||
    trimmedHost.includes('/') ||
    trimmedHost.includes('?') ||
    trimmedHost.includes('#') ||
    trimmedHost.includes('\\') ||
    trimmedHost.includes('*') ||
    /:\s*$/.test(trimmedHost)
  ) {
    return false;
  }

  let parsedHost;
  try {
    parsedHost = new URL(`http://${trimmedHost}`);
  } catch {
    return false;
  }

  if (
    parsedHost.username ||
    parsedHost.password ||
    parsedHost.pathname !== '/' ||
    parsedHost.search ||
    parsedHost.hash ||
    !parsedHost.hostname
  ) {
    return false;
  }

  if (parsedHost.port) {
    const pNum = Number(parsedHost.port);
    if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) {
      return false;
    }
  }

  const reqHostname = normalizeHostLiteral(parsedHost.hostname);
  const isLoopback =
    reqHostname === 'localhost' ||
    reqHostname === '127.0.0.1' ||
    reqHostname === '[::1]';

  let allowedHostsList = [];
  if (Array.isArray(opts.allowedHosts) && (opts.allowedHosts.length === 0 || typeof opts.allowedHosts[0] === 'object')) {
    allowedHostsList = opts.allowedHosts;
  } else {
    const rawHosts = opts.allowedHosts !== undefined ? opts.allowedHosts : env.SECSCAN_ALLOWED_HOSTS;
    try {
      allowedHostsList = parseAllowedHosts(rawHosts);
    } catch {
      return false;
    }
  }

  const hostMatched =
    isLoopback ||
    allowedHostsList.some(
      entry =>
        entry.hostname === reqHostname &&
        (entry.port === null || parsedHost.port === entry.port)
    );

  if (!hostMatched) {
    return false;
  }

  const origin = req?.headers?.['origin'];
  if (origin !== undefined) {
    if (typeof origin !== 'string' || !origin.trim() || CONTROL_CHAR_RE.test(origin) || origin.includes('*') || origin.includes('\\')) {
      return false;
    }

    let parsedOrigin;
    try {
      parsedOrigin = new URL(origin);
    } catch {
      return false;
    }

    if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
      return false;
    }
    if (parsedOrigin.username || parsedOrigin.password) {
      return false;
    }
    if (parsedOrigin.pathname !== '/' || parsedOrigin.search || parsedOrigin.hash) {
      return false;
    }

    const originHostname = normalizeHostLiteral(parsedOrigin.hostname);
    const defaultPort = parsedOrigin.protocol === 'https:' ? '443' : '80';
    const originPort = parsedOrigin.port || defaultPort;
    const hostPort = parsedHost.port || defaultPort;

    const sameHostAllowed = originHostname === reqHostname && originPort === hostPort;

    let allowedOriginsList = [];
    if (Array.isArray(opts.allowedOrigins) && (opts.allowedOrigins.length === 0 || typeof opts.allowedOrigins[0] === 'object')) {
      allowedOriginsList = opts.allowedOrigins;
    } else {
      const rawOrigins = opts.allowedOrigins !== undefined ? opts.allowedOrigins : env.SECSCAN_ALLOWED_ORIGINS;
      try {
        allowedOriginsList = parseAllowedOrigins(rawOrigins);
      } catch {
        return false;
      }
    }

    const explicitOriginAllowed = allowedOriginsList.some(
      entry =>
        entry.protocol === parsedOrigin.protocol &&
        entry.hostname === originHostname &&
        entry.port === originPort
    );

    if (!sameHostAllowed && !explicitOriginAllowed) {
      return false;
    }
  }

  return true;
}

function extractTargetInfo(rawTarget, resolvedIpsByTarget = null) {
  const str = String(rawTarget ?? '').trim();
  const normalized = normalizeTargetInput(str) || str;
  let hostname = '';
  try {
    const parsed = new URL(normalized);
    hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '').replace(/^\[|\]$/g, '');
  } catch {
    hostname = str.toLowerCase().split(/[/?#]/)[0].replace(/:\d+$/, '').replace(/\.+$/, '').replace(/^\[|\]$/g, '');
  }

  let resolvedIps = [];
  if (resolvedIpsByTarget instanceof Map) {
    resolvedIps = resolvedIpsByTarget.get(rawTarget) || resolvedIpsByTarget.get(normalized) || [];
  } else if (resolvedIpsByTarget && typeof resolvedIpsByTarget === 'object') {
    resolvedIps = resolvedIpsByTarget[rawTarget] || resolvedIpsByTarget[normalized] || [];
  }

  const canonicalLiteral = net.isIP(hostname) !== 0 ? canonicalizeIpAddress(hostname) : '';
  return {
    rawTarget: str,
    normalized,
    hostname,
    canonicalLiteral,
    resolvedIps: Array.isArray(resolvedIps) ? resolvedIps : []
  };
}

function isLoopbackIp(ip) {
  const canon = canonicalizeIpAddress(ip);
  if (!canon) return false;
  if (canon === '::1') return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(canon);
}

function isLoopbackTargetInfo(info) {
  const host = info.hostname;
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return info.resolvedIps.length === 0 || info.resolvedIps.every(isLoopbackIp);
  }
  if (info.canonicalLiteral && isLoopbackIp(info.canonicalLiteral)) {
    return info.resolvedIps.length === 0 || info.resolvedIps.every(isLoopbackIp);
  }
  return false;
}

function targetMatchesAllowedCidrs(info, allowedCidrs) {
  if (!Array.isArray(allowedCidrs) || allowedCidrs.length === 0) {
    return false;
  }
  const ips = [];
  if (info.canonicalLiteral) ips.push(info.canonicalLiteral);
  for (const rip of info.resolvedIps) {
    const canon = canonicalizeIpAddress(rip) || rip;
    if (canon && !ips.includes(canon)) ips.push(canon);
  }
  if (ips.length === 0) {
    return false;
  }
  return ips.every(ip => allowedCidrs.some(cidr => ipMatchesCidr(ip, cidr)));
}

function resolveQuotaInt(candidate, fallback, min = 0) {
  if (candidate === undefined || candidate === null || candidate === '') {
    return fallback;
  }
  const num = Number(candidate);
  if (!Number.isFinite(num) || num < min) {
    return fallback;
  }
  return Math.floor(num);
}

/**
 * Resolves the environment concurrent-scans-per-tenant cap, honoring
 * `SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT` before `SECSCAN_MAX_CONCURRENT_SCANS`.
 *
 * @param {object} [env=process.env]
 * @returns {string|number|undefined}
 */
export function resolveEnvMaxConcurrentScans(env = process.env) {
  const source = env && typeof env === 'object' ? env : process.env;
  const perTenant = source.SECSCAN_MAX_CONCURRENT_SCANS_PER_TENANT;
  if (perTenant !== undefined && perTenant !== null && String(perTenant).trim() !== '') {
    return perTenant;
  }
  return source.SECSCAN_MAX_CONCURRENT_SCANS;
}

/**
 * Enforces scan deployment anti-abuse guardrails:
 *  (a) Domain ownership verification when enabled (loopback exempted if allowPrivate is permitted)
 *  (b) `allowPrivate` restricted in deployed mode to `admin` role or tenant `allowedCidrs`
 *  (c) Unconditional Cloud IMDS hard-block even when `allowPrivate: true`
 *  (d) Per-tenant concurrent active scan limit & daily scan quota
 *
 * @param {object} [context={}]
 * @returns {Promise<{ ok: true, tenantId: string, deployedMode: boolean, requireDomainVerification: boolean }>}
 */
export async function enforceScanDeploymentGuardrails(context = {}) {
  const ctx = context && typeof context === 'object' ? context : {};
  const env = ctx.env || process.env;
  const tenantId = typeof ctx.tenantId === 'string' && ctx.tenantId.trim() ? ctx.tenantId.trim() : 'default';
  const principal = ctx.principal || null;
  const allowPrivate = Boolean(ctx.allowPrivate);
  const authEnabled = Boolean(ctx.authEnabled);
  const { deployedMode } = isDeployedMode({
    host: ctx.host,
    nodeEnv: ctx.nodeEnv,
    deployedMode: ctx.deployedMode,
    env
  });

  let requireDomainVerification;
  if (ctx.requireDomainVerification !== undefined) {
    requireDomainVerification = Boolean(ctx.requireDomainVerification);
  } else if (String(env.SECSCAN_REQUIRE_DOMAIN_VERIFICATION ?? '').trim() === '1') {
    requireDomainVerification = true;
  } else if (String(env.SECSCAN_REQUIRE_DOMAIN_VERIFICATION ?? '').trim() === '0') {
    requireDomainVerification = false;
  } else {
    requireDomainVerification = Boolean(deployedMode && authEnabled);
  }

  const rawTargets = Array.isArray(ctx.targets)
    ? ctx.targets
    : (ctx.target ? [ctx.target] : []);
  const targetInfos = rawTargets
    .filter(t => typeof t === 'string' && t.trim())
    .map(t => extractTargetInfo(t, ctx.resolvedIpsByTarget));

  let tenantRecord = ctx.tenant || null;
  if (!tenantRecord && ctx.dbRepos?.tenants?.getTenant) {
    try {
      tenantRecord = await ctx.dbRepos.tenants.getTenant(tenantId);
    } catch {
      tenantRecord = null;
    }
  }

  const allowedCidrs = Array.isArray(ctx.allowedCidrs)
    ? ctx.allowedCidrs
    : (Array.isArray(tenantRecord?.allowedCidrs) ? tenantRecord.allowedCidrs : []);

  // (c) Unconditional Cloud IMDS hard-block (even when allowPrivate: true)
  for (const info of targetInfos) {
    if (
      isForbiddenMetadataHost(info.hostname) ||
      (info.canonicalLiteral && isMetadataOrForbiddenIP(info.canonicalLiteral))
    ) {
      throw new DeploymentGuardError(
        `Cloud metadata or forbidden target "${info.hostname}" is unconditionally blocked`,
        403,
        'CLOUD_IMDS_BLOCKED'
      );
    }
    for (const ip of info.resolvedIps) {
      if (isMetadataOrForbiddenIP(ip)) {
        throw new DeploymentGuardError(
          `Target "${info.hostname}" resolved to forbidden cloud metadata or reserved IP "${ip}"`,
          403,
          'CLOUD_IMDS_BLOCKED'
        );
      }
    }
  }

  // (b) `allowPrivate` blocked in deployed mode unless caller holds `admin:manage` or target matches tenant `allowedCidrs`
  const isAdmin = hasEffectivePermission(principal, 'admin:manage');
  if (allowPrivate && deployedMode && !isAdmin) {
    const allAllowedByCidr =
      targetInfos.length > 0 &&
      targetInfos.every(info => targetMatchesAllowedCidrs(info, allowedCidrs));
    if (!allAllowedByCidr) {
      throw new DeploymentGuardError(
        'Scanning private/internal targets (allowPrivate) is restricted to admins or tenant allowedCidrs in deployed mode',
        403,
        'PRIVATE_TARGET_FORBIDDEN'
      );
    }
  }

  // (a) Domain Ownership Verification when required
  if (requireDomainVerification && targetInfos.length > 0) {
    for (const info of targetInfos) {
      const loopbackAllowed =
        allowPrivate &&
        isLoopbackTargetInfo(info) &&
        (!deployedMode || isAdmin || targetMatchesAllowedCidrs(info, allowedCidrs));

      if (loopbackAllowed) {
        continue;
      }

      if (!ctx.domainVerificationService) {
        throw new DeploymentGuardError(
          `Domain ownership verification is required for "${info.hostname}"`,
          403,
          'DOMAIN_NOT_VERIFIED'
        );
      }

      const verified = await ctx.domainVerificationService.isDomainVerified(tenantId, info.normalized || info.rawTarget);
      if (!verified) {
        throw new DeploymentGuardError(
          `Target domain "${info.hostname}" is not verified for tenant "${tenantId}". Complete DNS TXT or /.well-known/secscan-verify.txt verification first.`,
          403,
          'DOMAIN_NOT_VERIFIED'
        );
      }
    }
  }

  // (d) Per-tenant concurrent active scan limit & daily scan quota
  if (!ctx.skipQuota) {
    const maxConcurrentScans = resolveQuotaInt(
      ctx.maxConcurrentScans ?? tenantRecord?.maxConcurrentScans ?? resolveEnvMaxConcurrentScans(env),
      DEFAULT_MAX_CONCURRENT_SCANS,
      1
    );
    const dailyScanQuota = resolveQuotaInt(
      ctx.dailyScanQuota ?? tenantRecord?.dailyScanQuota ?? env.SECSCAN_DAILY_SCAN_QUOTA,
      DEFAULT_DAILY_SCAN_QUOTA,
      0
    );

    let activeCount = typeof ctx.activeScansCount === 'number' ? ctx.activeScansCount : 0;
    if (ctx.dbRepos?.scans?.countActiveTenantScans) {
      try {
        const dbActive = await ctx.dbRepos.scans.countActiveTenantScans(tenantId);
        activeCount = Math.max(activeCount, dbActive);
      } catch {
        if (deployedMode) {
          throw new DeploymentGuardError('Scan quota store unavailable', 503, 'QUOTA_STORE_UNAVAILABLE');
        }
        // Fall back to in-memory active count on transient DB error outside deployedMode
      }
    }
    if (activeCount >= maxConcurrentScans) {
      throw new DeploymentGuardError(
        `Maximum concurrent scans reached (${maxConcurrentScans}). Please wait for an existing scan to finish.`,
        429,
        'CONCURRENT_SCAN_LIMIT'
      );
    }

    const nowMs = typeof ctx.now === 'function' ? ctx.now() : Date.now();
    const d = new Date(nowMs);
    const dayStart = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 0, 0, 0, 0));
    let dailyCount = typeof ctx.dailyScansCount === 'number' ? ctx.dailyScansCount : 0;
    if (ctx.dbRepos?.scans?.countTenantScansSince) {
      try {
        const dbDaily = await ctx.dbRepos.scans.countTenantScansSince(tenantId, dayStart);
        dailyCount = Math.max(dailyCount, dbDaily);
      } catch {
        if (deployedMode) {
          throw new DeploymentGuardError('Scan quota store unavailable', 503, 'QUOTA_STORE_UNAVAILABLE');
        }
        // Fall back to in-memory count on transient DB error outside deployedMode
      }
    }
    if (dailyCount >= dailyScanQuota) {
      throw new DeploymentGuardError(
        `Daily scan quota reached (${dailyScanQuota} scans/day for tenant "${tenantId}").`,
        429,
        'DAILY_SCAN_QUOTA_EXCEEDED'
      );
    }
  }

  return {
    ok: true,
    tenantId,
    deployedMode,
    requireDomainVerification
  };
}
