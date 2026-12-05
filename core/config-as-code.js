import fs from 'node:fs';
import path from 'node:path';
import { PROFILES } from './profiles.js';
import { parseBlackoutWindows, ScanPolicyError } from './scan-policy.js';

export class ConfigAsCodeError extends Error {
  constructor(message, code = 'CONFIG_AS_CODE_ERROR') {
    super(message);
    this.name = 'ConfigAsCodeError';
    this.code = code;
  }
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_YAML_BYTES = 256 * 1024;
const MAX_YAML_DEPTH = 16;
const MAX_YAML_NODES = 2000;

const ALLOWED_TOP_KEYS = new Set(['version', 'app', 'auth', 'policy', 'scope', 'checks']);
const ALLOWED_APP_KEYS = new Set(['host', 'environment', 'profile', 'allowPrivate']);
const ALLOWED_AUTH_KEYS = new Set(['method', 'sequenceId', 'loginUrl']);
const ALLOWED_POLICY_KEYS = new Set(['blackoutUtc', 'maxConcurrency', 'failOnNew', 'requireDomainVerification']);
const ALLOWED_SCOPE_KEYS = new Set(['includePaths', 'excludePaths']);
const ALLOWED_CHECKS_KEYS = new Set(['include', 'exclude']);
const ALLOWED_AUTH_METHODS = new Set(['none', 'cookie', 'bearer', 'basic', 'oauth2', 'sequence', 'form']);

function assertSafeKey(key, context = 'root') {
  if (FORBIDDEN_KEYS.has(key)) {
    throw new ConfigAsCodeError(`Forbidden prototype-pollution key "${key}" at ${context}`, 'PROTOTYPE_POLLUTION_KEY');
  }
}

function createSafeMap() {
  return Object.create(null);
}

function toPlainObject(val) {
  if (Array.isArray(val)) return val.map(toPlainObject);
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      assertSafeKey(k, 'serialization');
      out[k] = toPlainObject(v);
    }
    return out;
  }
  return val;
}

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

function rejectDangerousYamlConstructs(text) {
  // Reject YAML tags (!!), directives (%YAML/%TAG), anchors (&name), aliases (*name), and merge keys (<<:)
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    if (/^\t+/.test(rawLine)) {
      throw new ConfigAsCodeError(`Line ${lineNo}: tabs are not allowed for YAML indentation`, 'YAML_TAB_INDENT');
    }
    const noComment = stripInlineComment(rawLine).trim();
    if (!noComment || noComment === '---' || noComment === '...') continue;
    if (/^%(?:YAML|TAG)\b/i.test(noComment)) {
      throw new ConfigAsCodeError(`Line ${lineNo}: YAML directives are disallowed for security`, 'YAML_DIRECTIVE_BLOCKED');
    }
    if (/!![a-z0-9_./:-]+/i.test(noComment)) {
      throw new ConfigAsCodeError(`Line ${lineNo}: custom YAML tags (!!) are disallowed for security`, 'YAML_TAG_BLOCKED');
    }
    if (/^<<\s*:/.test(noComment)) {
      throw new ConfigAsCodeError(`Line ${lineNo}: YAML merge keys (<<:) are disallowed for security`, 'YAML_MERGE_BLOCKED');
    }

    // Check unquoted anchors (&foo) or aliases (*foo)
    const strippedQuotes = noComment.replace(/"(?:\\.|[^"])*"|'(?:''|[^'])*'/g, '""');
    if (/(?:^|[\s:[,])&[A-Za-z_][A-Za-z0-9_-]*/.test(strippedQuotes)) {
      throw new ConfigAsCodeError(`Line ${lineNo}: YAML anchors (&) are disallowed to prevent alias expansion bombs`, 'YAML_ANCHOR_BLOCKED');
    }
    if (/(?:^|[\s:[,])\*[A-Za-z_][A-Za-z0-9_-]*/.test(strippedQuotes)) {
      throw new ConfigAsCodeError(`Line ${lineNo}: YAML aliases (*) are disallowed to prevent alias expansion bombs`, 'YAML_ALIAS_BLOCKED');
    }
  }
}

function splitFlowArray(inner) {
  const items = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      cur += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (ch === ',' && !inSingle && !inDouble) {
      items.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (inSingle || inDouble) {
    throw new ConfigAsCodeError('Unterminated quoted string in YAML flow array', 'YAML_SYNTAX_ERROR');
  }
  if (cur.trim() !== '') {
    items.push(cur.trim());
  }
  return items;
}

function parseScalar(rawVal) {
  const val = rawVal.trim();
  if (val === '' || val === 'null' || val === '~') return null;
  if (val === 'true') return true;
  if (val === 'false') return false;
  if (val === '[]') return [];
  if (val === '{}') return createSafeMap();

  if (val.startsWith('[') && val.endsWith(']')) {
    const inner = val.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowArray(inner).map(item => parseScalar(item));
  }

  if (val.startsWith('"')) {
    if (!val.endsWith('"') || val.length < 2) {
      throw new ConfigAsCodeError(`Unterminated double-quoted YAML string: ${val}`, 'YAML_SYNTAX_ERROR');
    }
    return val.slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }

  if (val.startsWith("'")) {
    if (!val.endsWith("'") || val.length < 2) {
      throw new ConfigAsCodeError(`Unterminated single-quoted YAML string: ${val}`, 'YAML_SYNTAX_ERROR');
    }
    return val.slice(1, -1).replace(/''/g, "'");
  }

  if (/^-?\d+$/.test(val)) {
    const num = Number(val);
    if (Number.isSafeInteger(num)) return num;
  }
  if (/^-?\d+\.\d+$/.test(val)) {
    const num = Number(val);
    if (Number.isFinite(num)) return num;
  }

  return val;
}

function findUnquotedColon(str) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === ':' && !inSingle && !inDouble) {
      if (i + 1 === str.length || /\s/.test(str[i + 1])) {
        return i;
      }
    }
  }
  return -1;
}

/**
 * Safe zero-dependency YAML subset parser rejecting prototype-pollution keys and anchors/aliases/bombs.
 *
 * @param {string} yamlText
 * @returns {Record<string, any>}
 */
export function parseSimpleYaml(yamlText) {
  if (typeof yamlText !== 'string') {
    throw new ConfigAsCodeError('YAML input must be a string', 'INVALID_YAML_INPUT');
  }
  if (Buffer.byteLength(yamlText, 'utf8') > MAX_YAML_BYTES) {
    throw new ConfigAsCodeError(`YAML config exceeds maximum size of ${MAX_YAML_BYTES} bytes`, 'YAML_SIZE_LIMIT');
  }

  rejectDangerousYamlConstructs(yamlText);

  const rawLines = yamlText.split(/\r?\n/);
  const tokens = [];
  let docCount = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const rawLine = rawLines[i];
    const clean = stripInlineComment(rawLine);
    if (!clean.trim()) continue;
    const trimmed = clean.trim();
    if (trimmed === '---') {
      docCount++;
      if (docCount > 1) {
        throw new ConfigAsCodeError(`Line ${lineNo}: multi-document YAML streams are not supported`, 'YAML_MULTI_DOC');
      }
      continue;
    }
    if (trimmed === '...') break;
    const indent = clean.match(/^ */)[0].length;
    tokens.push({ lineNo, indent, content: trimmed });
  }

  if (tokens.length === 0) return {};

  let idx = 0;
  let nodeCount = 0;

  function bumpNodes(lineNo) {
    nodeCount++;
    if (nodeCount > MAX_YAML_NODES) {
      throw new ConfigAsCodeError(`Line ${lineNo}: YAML node count exceeds safety limit (${MAX_YAML_NODES})`, 'YAML_NODE_LIMIT');
    }
  }

  function parseBlock(expectedIndent, depth) {
    if (depth > MAX_YAML_DEPTH) {
      throw new ConfigAsCodeError(`YAML nesting depth exceeds maximum (${MAX_YAML_DEPTH})`, 'YAML_DEPTH_LIMIT');
    }
    if (idx >= tokens.length) return createSafeMap();

    const first = tokens[idx];
    if (first.content.startsWith('- ') || first.content === '-') {
      return parseSequence(first.indent, depth);
    }
    return parseMapping(expectedIndent, depth);
  }

  function parseSequence(seqIndent, depth) {
    const arr = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) {
        throw new ConfigAsCodeError(`Line ${tok.lineNo}: unexpected indentation in YAML sequence`, 'YAML_INDENT_ERROR');
      }
      if (!tok.content.startsWith('- ') && tok.content !== '-') break;

      bumpNodes(tok.lineNo);
      const afterDash = tok.content === '-' ? '' : tok.content.slice(2).trim();
      idx++;

      if (!afterDash) {
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          arr.push(parseBlock(tokens[idx].indent, depth + 1));
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findUnquotedColon(afterDash);
      if (colonIdx > 0) {
        const key = String(parseScalar(afterDash.slice(0, colonIdx)) ?? '').trim();
        assertSafeKey(key, `line ${tok.lineNo}`);
        const restVal = afterDash.slice(colonIdx + 1).trim();
        const obj = createSafeMap();
        if (restVal) {
          obj[key] = parseScalar(restVal);
        } else if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          obj[key] = parseBlock(tokens[idx].indent, depth + 1);
        } else {
          obj[key] = null;
        }
        // Parse sibling keys indented under this sequence item
        if (idx < tokens.length && tokens[idx].indent > seqIndent && !tokens[idx].content.startsWith('- ')) {
          const extra = parseMapping(tokens[idx].indent, depth + 1);
          for (const [k, v] of Object.entries(extra)) {
            assertSafeKey(k, `line ${tok.lineNo}`);
            obj[k] = v;
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseScalar(afterDash));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent, depth) {
    const obj = createSafeMap();
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        throw new ConfigAsCodeError(`Line ${tok.lineNo}: unexpected indentation in YAML mapping`, 'YAML_INDENT_ERROR');
      }
      if (tok.content.startsWith('- ') || tok.content === '-') break;

      const colonIdx = findUnquotedColon(tok.content);
      if (colonIdx <= 0) {
        throw new ConfigAsCodeError(`Line ${tok.lineNo}: expected "key: value" mapping entry`, 'YAML_SYNTAX_ERROR');
      }

      const rawKey = tok.content.slice(0, colonIdx).trim();
      const key = String(parseScalar(rawKey) ?? '').trim();
      if (!key) {
        throw new ConfigAsCodeError(`Line ${tok.lineNo}: empty YAML mapping key`, 'YAML_SYNTAX_ERROR');
      }
      assertSafeKey(key, `line ${tok.lineNo}`);
      bumpNodes(tok.lineNo);

      const rawVal = tok.content.slice(colonIdx + 1).trim();
      idx++;

      if (rawVal) {
        obj[key] = parseScalar(rawVal);
      } else if (idx < tokens.length && tokens[idx].indent > mapIndent) {
        obj[key] = parseBlock(tokens[idx].indent, depth + 1);
      } else {
        obj[key] = null;
      }
    }
    return obj;
  }

  const parsed = parseBlock(tokens[0].indent, 0);
  if (Array.isArray(parsed) || !parsed || typeof parsed !== 'object') {
    throw new ConfigAsCodeError('Top-level YAML config must be a mapping/object', 'YAML_ROOT_NOT_OBJECT');
  }
  return toPlainObject(parsed);
}

function assertAllowedKeys(obj, allowedSet, sectionName) {
  for (const key of Object.keys(obj)) {
    assertSafeKey(key, sectionName);
    if (!allowedSet.has(key)) {
      throw new ConfigAsCodeError(`Unknown configuration key "${sectionName}.${key}"`, 'UNKNOWN_CONFIG_KEY');
    }
  }
}

function assertStringArray(val, fieldPath) {
  if (val === undefined || val === null) return [];
  if (!Array.isArray(val)) {
    throw new ConfigAsCodeError(`${fieldPath} must be an array of strings`, 'INVALID_CONFIG_TYPE');
  }
  return val.map((item, i) => {
    if (typeof item !== 'string' || !item.trim()) {
      throw new ConfigAsCodeError(`${fieldPath}[${i}] must be a non-empty string`, 'INVALID_CONFIG_TYPE');
    }
    return item.trim();
  });
}

function assertPlainObject(val, fieldPath) {
  if (val === undefined || val === null) return {};
  if (typeof val !== 'object' || Array.isArray(val)) {
    throw new ConfigAsCodeError(`${fieldPath} must be an object`, 'INVALID_CONFIG_TYPE');
  }
  return val;
}

/**
 * Validates and normalizes a parsed `secscan.yml` configuration object.
 *
 * @param {Record<string, any>} rawObj
 * @returns {object}
 */
export function validateSecScanConfig(rawObj) {
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    throw new ConfigAsCodeError('SecScan configuration must be an object', 'INVALID_CONFIG');
  }

  assertAllowedKeys(rawObj, ALLOWED_TOP_KEYS, 'config');

  // Version
  let version = '1';
  if (rawObj.version !== undefined && rawObj.version !== null) {
    const vStr = String(rawObj.version).trim();
    if (!['1', '1.0', '2', '2.0'].includes(vStr)) {
      throw new ConfigAsCodeError(`Unsupported config version "${vStr}" (supported: 1, 1.0, 2)`, 'UNSUPPORTED_VERSION');
    }
    version = vStr;
  }

  // App section
  const rawApp = assertPlainObject(rawObj.app, 'app');
  assertAllowedKeys(rawApp, ALLOWED_APP_KEYS, 'app');
  let host = null;
  if (rawApp.host !== undefined && rawApp.host !== null) {
    if (typeof rawApp.host !== 'string' || !rawApp.host.trim() || /\s/.test(rawApp.host.trim())) {
      throw new ConfigAsCodeError('app.host must be a valid non-empty host or URL without whitespace', 'INVALID_APP_HOST');
    }
    host = rawApp.host.trim();
  }

  let environment = 'production';
  if (rawApp.environment !== undefined && rawApp.environment !== null) {
    if (typeof rawApp.environment !== 'string' || !rawApp.environment.trim()) {
      throw new ConfigAsCodeError('app.environment must be a non-empty string', 'INVALID_CONFIG_TYPE');
    }
    environment = rawApp.environment.trim();
  }

  let profile = 'smart';
  if (rawApp.profile !== undefined && rawApp.profile !== null) {
    if (typeof rawApp.profile !== 'string' || !rawApp.profile.trim()) {
      throw new ConfigAsCodeError('app.profile must be a non-empty string', 'INVALID_CONFIG_TYPE');
    }
    const normProfile = rawApp.profile.trim().toLowerCase();
    if (!Object.hasOwn(PROFILES, normProfile)) {
      throw new ConfigAsCodeError(
        `Unknown app.profile "${rawApp.profile}". Valid profiles: ${Object.keys(PROFILES).join(', ')}`,
        'UNKNOWN_PROFILE'
      );
    }
    profile = normProfile;
  }

  let allowPrivate = false;
  if (rawApp.allowPrivate !== undefined && rawApp.allowPrivate !== null) {
    if (typeof rawApp.allowPrivate !== 'boolean') {
      throw new ConfigAsCodeError('app.allowPrivate must be a boolean', 'INVALID_CONFIG_TYPE');
    }
    allowPrivate = rawApp.allowPrivate;
  }

  // Auth section
  const rawAuth = assertPlainObject(rawObj.auth, 'auth');
  assertAllowedKeys(rawAuth, ALLOWED_AUTH_KEYS, 'auth');
  let method = 'none';
  if (rawAuth.method !== undefined && rawAuth.method !== null) {
    if (typeof rawAuth.method !== 'string' || !ALLOWED_AUTH_METHODS.has(rawAuth.method.trim().toLowerCase())) {
      throw new ConfigAsCodeError(
        `auth.method must be one of: ${Array.from(ALLOWED_AUTH_METHODS).join(', ')}`,
        'INVALID_AUTH_METHOD'
      );
    }
    method = rawAuth.method.trim().toLowerCase();
  }

  let sequenceId = null;
  if (rawAuth.sequenceId !== undefined && rawAuth.sequenceId !== null) {
    if (typeof rawAuth.sequenceId !== 'string' || !rawAuth.sequenceId.trim()) {
      throw new ConfigAsCodeError('auth.sequenceId must be a non-empty string', 'INVALID_CONFIG_TYPE');
    }
    sequenceId = rawAuth.sequenceId.trim();
  }

  let loginUrl = null;
  if (rawAuth.loginUrl !== undefined && rawAuth.loginUrl !== null) {
    if (typeof rawAuth.loginUrl !== 'string' || !rawAuth.loginUrl.trim()) {
      throw new ConfigAsCodeError('auth.loginUrl must be a valid http(s) URL string', 'INVALID_CONFIG_TYPE');
    }
    try {
      const u = new URL(rawAuth.loginUrl.trim());
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        throw new Error('bad protocol');
      }
      loginUrl = u.href;
    } catch {
      throw new ConfigAsCodeError('auth.loginUrl must be a valid http(s) URL', 'INVALID_LOGIN_URL');
    }
  }

  // Policy section
  const rawPolicy = assertPlainObject(rawObj.policy, 'policy');
  assertAllowedKeys(rawPolicy, ALLOWED_POLICY_KEYS, 'policy');

  let blackoutUtc = null;
  let blackoutWindows = [];
  if (rawPolicy.blackoutUtc !== undefined && rawPolicy.blackoutUtc !== null) {
    if (typeof rawPolicy.blackoutUtc !== 'string') {
      throw new ConfigAsCodeError('policy.blackoutUtc must be a string', 'INVALID_CONFIG_TYPE');
    }
    blackoutUtc = rawPolicy.blackoutUtc.trim();
    try {
      blackoutWindows = parseBlackoutWindows(blackoutUtc);
    } catch (err) {
      if (err instanceof ScanPolicyError) {
        throw new ConfigAsCodeError(`policy.blackoutUtc invalid: ${err.message}`, err.code);
      }
      throw err;
    }
  }

  let maxConcurrency = 4;
  if (rawPolicy.maxConcurrency !== undefined && rawPolicy.maxConcurrency !== null) {
    if (!Number.isInteger(rawPolicy.maxConcurrency) || rawPolicy.maxConcurrency < 1 || rawPolicy.maxConcurrency > 20) {
      throw new ConfigAsCodeError('policy.maxConcurrency must be an integer between 1 and 20', 'INVALID_CONCURRENCY');
    }
    maxConcurrency = rawPolicy.maxConcurrency;
  }

  let failOnNew = false;
  if (rawPolicy.failOnNew !== undefined && rawPolicy.failOnNew !== null) {
    if (typeof rawPolicy.failOnNew !== 'boolean') {
      throw new ConfigAsCodeError('policy.failOnNew must be a boolean', 'INVALID_CONFIG_TYPE');
    }
    failOnNew = rawPolicy.failOnNew;
  }

  let requireDomainVerification = false;
  if (rawPolicy.requireDomainVerification !== undefined && rawPolicy.requireDomainVerification !== null) {
    if (typeof rawPolicy.requireDomainVerification !== 'boolean') {
      throw new ConfigAsCodeError('policy.requireDomainVerification must be a boolean', 'INVALID_CONFIG_TYPE');
    }
    requireDomainVerification = rawPolicy.requireDomainVerification;
  }

  // Scope section
  const rawScope = assertPlainObject(rawObj.scope, 'scope');
  assertAllowedKeys(rawScope, ALLOWED_SCOPE_KEYS, 'scope');
  const includePaths = assertStringArray(rawScope.includePaths, 'scope.includePaths');
  const excludePaths = assertStringArray(rawScope.excludePaths, 'scope.excludePaths');

  // Checks section
  const rawChecks = assertPlainObject(rawObj.checks, 'checks');
  assertAllowedKeys(rawChecks, ALLOWED_CHECKS_KEYS, 'checks');
  const includeChecks = assertStringArray(rawChecks.include, 'checks.include');
  const excludeChecks = assertStringArray(rawChecks.exclude, 'checks.exclude');

  return {
    version,
    app: {
      host,
      environment,
      profile,
      allowPrivate
    },
    auth: {
      method,
      sequenceId,
      loginUrl
    },
    policy: {
      blackoutUtc,
      blackoutWindows,
      maxConcurrency,
      failOnNew,
      requireDomainVerification
    },
    scope: {
      includePaths,
      excludePaths
    },
    checks: {
      include: includeChecks,
      exclude: excludeChecks
    }
  };
}

/**
 * Loads, parses, and validates a `secscan.yml` file from disk.
 *
 * @param {string} filePath
 * @returns {object}
 */
export function loadSecScanConfigFile(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim() || filePath.includes('\0')) {
    throw new ConfigAsCodeError('Invalid config file path', 'INVALID_FILE_PATH');
  }

  const resolved = path.resolve(filePath);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch (err) {
    throw new ConfigAsCodeError(`Unable to access config file "${filePath}": ${err.message}`, 'CONFIG_FILE_NOT_FOUND');
  }

  if (stat.isSymbolicLink()) {
    throw new ConfigAsCodeError(`Refusing to load symlinked config file "${filePath}"`, 'SYMLINK_REJECTED');
  }
  if (!stat.isFile()) {
    throw new ConfigAsCodeError(`Config path "${filePath}" is not a regular file`, 'NOT_A_FILE');
  }
  if (stat.size > MAX_YAML_BYTES) {
    throw new ConfigAsCodeError(`Config file "${filePath}" exceeds max allowed size (${MAX_YAML_BYTES} bytes)`, 'YAML_SIZE_LIMIT');
  }

  const rawText = fs.readFileSync(resolved, 'utf8');
  const parsed = parseSimpleYaml(rawText);
  return validateSecScanConfig(parsed);
}

function normalizeRoutePath(rawRoute) {
  if (!rawRoute || typeof rawRoute !== 'string') return null;
  let cleaned = rawRoute.trim().replace(/^[('^$]+|[)'"$]+$/g, '');
  if (!cleaned) return null;
  // Convert regex anchors / Django converters / Next.js dynamic brackets neatly if needed
  cleaned = cleaned.replace(/^\^/, '').replace(/\$$/, '');
  if (!cleaned.startsWith('/')) {
    cleaned = `/${cleaned}`;
  }
  cleaned = cleaned.replace(/\/{2,}/g, '/');
  if (cleaned.length > 200 || /\s/.test(cleaned)) return null;
  return cleaned;
}

/**
 * Parses a unified git diff to discover added/modified backend and Next.js route paths
 * for PR diff-scoped endpoint scanning (`--changed-routes`).
 *
 * @param {string} gitDiffText
 * @returns {string[]}
 */
export function extractChangedRoutesFromDiff(gitDiffText) {
  if (typeof gitDiffText !== 'string' || !gitDiffText.trim()) {
    return [];
  }

  const routes = new Set();
  const lines = gitDiffText.split(/\r?\n/);

  const addRoute = (candidate) => {
    const norm = normalizeRoutePath(candidate);
    if (norm) routes.add(norm);
  };

  for (const line of lines) {
    // Next.js App Router & Pages Router file paths in diff headers: +++ b/...
    if (line.startsWith('+++ ')) {
      const fileSpec = line.slice(4).trim().replace(/^b\//, '');
      // App Router: app/api/users/[id]/route.ts or src/app/dashboard/page.tsx
      const appMatch = fileSpec.match(/^(?:src\/)?app(\/.*)?\/(?:route|page)\.(?:js|jsx|ts|tsx|mjs|cjs)$/i);
      if (appMatch) {
        const seg = (appMatch[1] || '/').replace(/\/\([^)]+\)/g, ''); // strip Next.js route groups (auth)
        addRoute(seg || '/');
      }
      // Pages Router: pages/api/auth/login.ts or src/pages/users/[id].tsx
      const pagesMatch = fileSpec.match(/^(?:src\/)?pages(\/api\/.+?|\/[^_][^/]+(?:\/[^_][^/]+)*)\.(?:js|jsx|ts|tsx)$/i);
      if (pagesMatch && !/\/_(?:app|document|error)$/i.test(pagesMatch[1])) {
        const seg = pagesMatch[1].replace(/\/index$/i, '') || '/';
        addRoute(seg);
      }
      continue;
    }

    // Only inspect added/modified content lines (ignore '--- ' and context/removed lines)
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const code = line.slice(1);

    // 1. Express / Fastify / Koa / Hono: app.get('/api/...'), router.post("/..."), app.use('/api/...')
    const expressRe = /\b(?:app|router|fastify|server|route)\.(?:get|post|put|patch|delete|options|head|all|use|route)\s*\(\s*['"`]([^'"`\s]+)['"`]/gi;
    let m;
    while ((m = expressRe.exec(code)) !== null) {
      addRoute(m[1]);
    }

    // Fastify route object: url: '/api/...'
    const fastifyUrlRe = /\burl\s*:\s*['"`](\/[^'"`\s]+)['"`]/gi;
    while ((m = fastifyUrlRe.exec(code)) !== null) {
      addRoute(m[1]);
    }

    // 2. Python FastAPI / Flask decorators: @app.get('/...'), @router.post("/..."), @bp.route('/...')
    const pyDecoratorRe = /@\w+\.(?:get|post|put|patch|delete|route|api_route)\s*\(\s*['"]([^'"\s]+)['"]/gi;
    while ((m = pyDecoratorRe.exec(code)) !== null) {
      addRoute(m[1]);
    }

    // 3. Django urls.py: path('api/users/', ...) / re_path(r'^api/orders/', ...)
    const djangoPathRe = /\b(?:path|re_path|url)\s*\(\s*r?['"]([^'"\s]+)['"]/g;
    while ((m = djangoPathRe.exec(code)) !== null) {
      addRoute(m[1]);
    }

    // 4. Laravel PHP: Route::get('/api/...', ...)
    const laravelRe = /\bRoute::(?:get|post|put|patch|delete|any|match|resource|apiResource)\s*\(\s*(?:\[[^\]]+\]\s*,\s*)?['"]([^'"\s]+)['"]/gi;
    while ((m = laravelRe.exec(code)) !== null) {
      addRoute(m[1]);
    }

    // 5. Spring Boot Java: @GetMapping("/api/..."), @RequestMapping(value = "/...")
    const springRe = /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?['"]([^'"\s]+)['"]/g;
    while ((m = springRe.exec(code)) !== null) {
      addRoute(m[1]);
    }

    // 6. Explicit /api/... path literals introduced in route definitions
    const apiLiteralRe = /['"`](\/api\/[A-Za-z0-9_./:{}-]{1,120})['"`]/g;
    while ((m = apiLiteralRe.exec(code)) !== null) {
      addRoute(m[1]);
    }
  }

  return Array.from(routes);
}
