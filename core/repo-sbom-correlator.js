import fs from 'node:fs';
import path from 'node:path';
import {
  KNOWN_CVE_ADVISORIES,
  ECOSYSTEM_ALIASES,
  inferEcosystemFromMetadata,
  normalizeAdvisoryRecord
} from './cve-catalog.js';
import { compareVersions, isVersionAffected } from './cve-utils.js';

export const DEFAULT_MAX_DEPTH = 6;
export const DEFAULT_MAX_FILES = 500;
export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_MAX_CONFIG_BYTES = 256 * 1024; // 256 KiB
export const DEFAULT_MAX_SBOM_BYTES = 5 * 1024 * 1024; // 5 MiB

const MAX_LINES_PER_FILE = 20_000;
const MAX_LINE_CHARS = 1024;
const MAX_JSON_DEPTH = 64;
const MAX_POM_DEPENDENCIES = 5000;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'venv',
  '.venv',
  '__pycache__',
  'vendor',
  'dist',
  'build',
  '.next'
]);

const RUNTIME_SKIP_COMPOSER_NAMES = new Set([
  'php',
  'php-64bit',
  'hhvm',
  'composer-plugin-api',
  'composer-runtime-api'
]);

const PURL_TYPE_TO_ECOSYSTEM = Object.freeze({
  pypi: 'python',
  pip: 'python',
  npm: 'node',
  composer: 'php',
  packagist: 'php',
  maven: 'java',
  gradle: 'java',
  golang: 'go',
  go: 'go',
  cargo: 'rust',
  gem: 'ruby',
  rubygems: 'ruby',
  nuget: 'dotnet',
  deb: 'linux',
  rpm: 'linux',
  apk: 'linux',
  oci: 'container',
  docker: 'container'
});

const ECOSYSTEM_FAMILY_MAP = Object.freeze({
  python: 'python',
  pypi: 'python',
  pip: 'python',
  django: 'python',
  fastapi: 'python',
  flask: 'python',
  starlette: 'python',
  jinja2: 'python',
  node: 'node',
  npm: 'node',
  nextjs: 'node',
  react: 'node',
  express: 'node',
  php: 'php',
  composer: 'php',
  packagist: 'php',
  laravel: 'php',
  symfony: 'php',
  drupal: 'php',
  magento: 'php',
  codeigniter: 'php',
  yii: 'php',
  yii1: 'php',
  yii2: 'php',
  wordpress: 'php',
  java: 'java',
  maven: 'java',
  spring: 'java',
  tomcat: 'java'
});

const FRAMEWORK_KEYWORDS = new Set([
  'django',
  'nextjs',
  'react',
  'express',
  'fastapi',
  'flask',
  'spring',
  'tomcat',
  'laravel',
  'symfony',
  'drupal',
  'magento',
  'codeigniter',
  'yii',
  'yii1',
  'yii2',
  'wordpress'
]);

const DJANGO_GEODJANGO_CVES = new Set([
  'CVE-2026-124827',
  'CVE-2026-132809',
  'CVE-2026-111362',
  'CVE-2026-114582',
  'CVE-2026-111211',
  'CVE-2026-87890',
  'CVE-2026-15307',
  'CVE-2026-15830',
  'CVE-2026-53877',
  'CVE-2026-1207'
]);

const DJANGO_ADMIN_CVES = new Set([
  'CVE-2026-119642',
  'CVE-2026-127929',
  'CVE-2026-15920',
  'CVE-2026-4277',
  'CVE-2026-4292'
]);

const DJANGO_ASGI_CVES = new Set([
  'CVE-2026-5766',
  'CVE-2026-3902'
]);

const DJANGO_CACHE_CVES = new Set([
  'CVE-2026-48588'
]);

/**
 * Structured error thrown by repository/SBOM parsing and reachability correlation.
 */
export class CorrelatorError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode=400]
   * @param {string} [code='CORRELATOR_ERROR']
   */
  constructor(message, statusCode = 400, code = 'CORRELATOR_ERROR') {
    super(message);
    this.name = 'CorrelatorError';
    this.statusCode = typeof statusCode === 'number' && Number.isFinite(statusCode)
      ? statusCode
      : 400;
    this.code = typeof code === 'string' && code ? code : 'CORRELATOR_ERROR';
  }
}

function normalizePosixRelPath(root, fullPath) {
  return path.relative(root, fullPath).replace(/\\/g, '/');
}

function normalizePathKey(p) {
  return process.platform === 'win32' ? p.toLowerCase() : p;
}

function isStrictlyInsideRoot(resolvedPath, repoRoot) {
  const prefix = repoRoot.endsWith(path.sep) ? repoRoot : `${repoRoot}${path.sep}`;
  if (process.platform === 'win32') {
    return resolvedPath.toLowerCase().startsWith(prefix.toLowerCase());
  }
  return resolvedPath.startsWith(prefix);
}

function normalizePackageName(rawName, ecosystem = '') {
  const clean = String(rawName || '').trim().toLowerCase();
  if (!clean || FORBIDDEN_KEYS.has(clean)) return '';
  if (ecosystem === 'python') {
    // PEP 503 lightweight normalization for underscores/dots vs hyphens where helpful,
    // while keeping standard package identifiers consistent.
    return clean;
  }
  return clean;
}

function getEcosystemFamily(eco) {
  const clean = String(eco || '').trim().toLowerCase();
  const aliased = ECOSYSTEM_ALIASES[clean] || clean;
  return ECOSYSTEM_FAMILY_MAP[aliased] || aliased;
}

/**
 * Reads up to `byteLimit` bytes from an already-validated regular file path safely.
 */
function readBoundedFileText(filePath, byteLimit) {
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) return null;
    const toRead = Math.min(stat.size, byteLimit);
    if (toRead <= 0) return '';
    const buf = Buffer.allocUnsafe(toRead);
    let offset = 0;
    while (offset < toRead) {
      const bytesRead = fs.readSync(fd, buf, offset, toRead - offset, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;
    }
    return buf.subarray(0, offset).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Recursively validates an object graph against prototype-pollution keys and tampered prototypes.
 */
function assertNoForbiddenKeys(rootNode, contextLabel = 'JSON payload') {
  const stack = [{ node: rootNode, depth: 0 }];
  const seen = new WeakSet();

  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (depth > MAX_JSON_DEPTH) {
      throw new CorrelatorError(`${contextLabel} exceeds maximum object nesting depth (${MAX_JSON_DEPTH})`, 400);
    }
    if (seen.has(node)) {
      throw new CorrelatorError(`${contextLabel} contains circular object references`, 400);
    }
    seen.add(node);

    if (!Array.isArray(node)) {
      const proto = Object.getPrototypeOf(node);
      if (proto !== null && proto !== Object.prototype) {
        throw new CorrelatorError(`${contextLabel} contains an object with an unexpected prototype`, 400);
      }
    }

    const ownKeys = Object.getOwnPropertyNames(node);
    for (const k of ownKeys) {
      if (FORBIDDEN_KEYS.has(k)) {
        throw new CorrelatorError(`${contextLabel} contains forbidden prototype-pollution key "${k}"`, 400);
      }
      const val = node[k];
      if (val && typeof val === 'object') {
        stack.push({ node: val, depth: depth + 1 });
      }
    }
  }
}

/**
 * Clones a JSON structure onto null-prototype objects while stripping forbidden keys (for untrusted repo manifests).
 */
function sanitizeParsedJson(rootNode) {
  if (rootNode === null || typeof rootNode !== 'object') return rootNode;

  const cloneValue = (val, depth) => {
    if (val === null || typeof val !== 'object' || depth > MAX_JSON_DEPTH) {
      return val;
    }
    if (Array.isArray(val)) {
      const arr = [];
      for (let i = 0; i < val.length; i++) {
        arr.push(cloneValue(val[i], depth + 1));
      }
      return arr;
    }
    const clean = Object.create(null);
    for (const k of Object.getOwnPropertyNames(val)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      clean[k] = cloneValue(val[k], depth + 1);
    }
    return clean;
  };

  return cloneValue(rootNode, 0);
}

/**
 * Safely parses JSON text with prototype-pollution protection.
 */
function safeJsonParse(rawText, { rejectForbiddenKeys = false, label = 'JSON payload' } = {}) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new CorrelatorError(`${label} is empty`, 400);
  }
  const cleanText = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;

  let parsed;
  try {
    parsed = JSON.parse(cleanText, (key, value) => {
      if (key && FORBIDDEN_KEYS.has(key)) {
        if (rejectForbiddenKeys) {
          throw new CorrelatorError(`${label} contains forbidden prototype-pollution key "${key}"`, 400);
        }
        return undefined;
      }
      return value;
    });
  } catch (err) {
    if (err instanceof CorrelatorError) throw err;
    throw new CorrelatorError(`Malformed ${label}: ${err.message}`, 400);
  }

  if (rejectForbiddenKeys && parsed && typeof parsed === 'object') {
    assertNoForbiddenKeys(parsed, label);
    return parsed;
  }

  return sanitizeParsedJson(parsed);
}

/**
 * Normalizes a PEP 440 or SemVer-like single version token so `isVersionAffected` can compare it.
 */
function normalizeVersionToken(rawVersion) {
  if (rawVersion === null || rawVersion === undefined) return null;
  let v = String(rawVersion).trim().slice(0, 128);
  if (!v) return null;

  // Strip leading single 'v' / 'V' when followed by digit
  if (/^[vV]\d/.test(v)) {
    v = v.slice(1);
  }

  // Convert PEP 440 post/pre-releases: 6.0rc1 -> 6.0.0-rc.1, 6.0a1 -> 6.0.0-a.1, 1.2.3rc2 -> 1.2.3-rc.2
  const pepPreMatch = /^(\d{1,4}\.\d{1,4})(?:\.(\d{1,4}))?(?:[._-]?(a|b|rc|alpha|beta|dev|post)\.?(\d{1,4}))(?:\+([0-9A-Za-z.-]{1,48}))?$/i.exec(v);
  if (pepPreMatch) {
    const base = pepPreMatch[2] !== undefined
      ? `${pepPreMatch[1]}.${pepPreMatch[2]}`
      : `${pepPreMatch[1]}.0`;
    const tag = pepPreMatch[3].toLowerCase();
    const num = pepPreMatch[4];
    if (tag === 'post') {
      return `${base}.${num}`;
    }
    return `${base}-${tag}.${num}`;
  }

  // Convert Maven/Tomcat M-milestones like 9.0.0.M1 -> 9.0.0-M1
  const dotMilestone = /^(\d{1,4}\.\d{1,4}\.\d{1,4})\.(M\d{1,4}|RC\d{1,4}|alpha\d{0,4}|beta\d{0,4})$/i.exec(v);
  if (dotMilestone) {
    return `${dotMilestone[1]}-${dotMilestone[2]}`;
  }

  return v;
}

/**
 * Extracts a clean base numeric version from a constraint string such as `^14.2.1` or `>=5.2.0,<5.3.0`.
 */
function extractBaseVersionFromConstraint(spec) {
  const clean = String(spec || '').trim().slice(0, 128);
  if (!clean) return null;
  const m = /(?:^|[^0-9A-Za-z])v?(\d{1,5}(?:\.\d{1,5}){1,3}(?:(?:a|b|rc|alpha|beta)\d{1,4}|-[0-9A-Za-z.-]{1,32})?)/i.exec(clean);
  return m ? normalizeVersionToken(m[1]) : null;
}

function isExactVersionString(raw) {
  const s = String(raw || '').trim();
  return /^v?\d{1,5}(?:\.\d{1,5}){1,3}(?:[-+][0-9A-Za-z.-]{1,48})?$/i.test(s);
}

/**
 * Strips Python `#` comments outside single/double quotes in O(n) time.
 */
function stripPythonLineComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote && ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '\'' || ch === '"') {
      if (!quote) quote = ch;
      else if (quote === ch) quote = null;
      continue;
    }
    if (!quote && ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function makePackageEntry({
  name,
  ecosystem,
  version = null,
  exact = false,
  versionSpec = null,
  purl = null,
  purlType = null,
  sourceFile,
  rawSpec
}) {
  const normName = normalizePackageName(name, ecosystem);
  if (!normName) return null;
  const canonicalEco = getEcosystemFamily(ecosystem);
  const inferred = inferEcosystemFromMetadata({
    packageNames: [normName],
    packageEcosystems: [purlType || canonicalEco]
  });

  const normVer = version ? normalizeVersionToken(version) : null;
  return {
    name: normName,
    ecosystem: canonicalEco,
    scannerEcosystem: inferred.ecosystem,
    ...(purlType ? { purlType } : {}),
    version: normVer,
    exact: Boolean(exact && normVer),
    ...(versionSpec ? { versionSpec } : {}),
    ...(purl ? { purl } : {}),
    sourceFile,
    rawSpec: String(rawSpec || normName).slice(0, 256)
  };
}

function parsePythonVersionConstraint(rawConstraint) {
  const spec = String(rawConstraint || '').trim();
  if (!spec) {
    return { version: null, exact: false, versionSpec: null };
  }

  // Exact pin: ==1.2.3 or ===1.2.3 (without wildcard or comma compound constraints)
  const exactMatch = /^(?:===|==)\s*v?(\d{1,5}(?:\.\d{1,5}){1,3}(?:(?:a|b|rc|alpha|beta|dev|post)\d{1,4}|[-+][0-9A-Za-z.-]{1,32})?)$/i.exec(spec);
  if (exactMatch && !spec.includes('*') && !spec.includes(',')) {
    return {
      version: normalizeVersionToken(exactMatch[1]),
      exact: true,
      versionSpec: spec
    };
  }

  const baseVer = extractBaseVersionFromConstraint(spec);
  return {
    version: baseVer,
    exact: false,
    versionSpec: spec
  };
}

function parseRequirementsTxt(text, relPath) {
  const packages = [];
  const rawLines = text.split(/\r?\n/);
  const limit = Math.min(rawLines.length, MAX_LINES_PER_FILE);

  let carryLine = '';
  for (let i = 0; i < limit; i++) {
    let line = rawLines[i].slice(0, MAX_LINE_CHARS);
    line = stripPythonLineComment(line).trim();
    if (!line) continue;

    if (line.endsWith('\\')) {
      carryLine = `${carryLine} ${line.slice(0, -1).trim()}`.trim().slice(0, MAX_LINE_CHARS);
      continue;
    }
    if (carryLine) {
      line = `${carryLine} ${line}`.trim().slice(0, MAX_LINE_CHARS);
      carryLine = '';
    }

    if (line.startsWith('-')) continue;
    if (/^(?:https?:|git\+|hg\+|svn\+|bzr\+|file:)/i.test(line)) continue;

    const rawSpec = line;
    const semiIdx = line.indexOf(';');
    const specNoMarker = (semiIdx !== -1 ? line.slice(0, semiIdx) : line).trim();
    if (!specNoMarker) continue;

    const pkgMatch = /^([A-Za-z0-9][A-Za-z0-9._-]{0,127})(?:\[[^\]]{0,128}\])?\s*(.*)$/.exec(specNoMarker);
    if (!pkgMatch) continue;

    const pkgName = pkgMatch[1];
    const restConstraint = pkgMatch[2].trim();
    if (restConstraint.startsWith('@')) continue; // PEP 508 direct URL

    const parsedVer = parsePythonVersionConstraint(restConstraint);
    const entry = makePackageEntry({
      name: pkgName,
      ecosystem: 'python',
      version: parsedVer.version,
      exact: parsedVer.exact,
      versionSpec: parsedVer.versionSpec,
      sourceFile: relPath,
      rawSpec
    });
    if (entry) packages.push(entry);
  }

  return packages;
}

function isPyprojectDepSection(section) {
  if (!section) return false;
  if (
    section === 'project' ||
    section === 'project.optional-dependencies' ||
    section === 'dependency-groups' ||
    section === 'tool.poetry.dependencies' ||
    section === 'tool.poetry.dev-dependencies'
  ) {
    return true;
  }
  return /^tool\.poetry\.group\.[a-z0-9_.-]{1,64}\.dependencies$/.test(section);
}

function parsePyprojectDepString(rawDep, relPath) {
  const semiIdx = rawDep.indexOf(';');
  const spec = (semiIdx !== -1 ? rawDep.slice(0, semiIdx) : rawDep).trim();
  if (!spec) return null;
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]{0,127})(?:\[[^\]]{0,128}\])?\s*(.*)$/.exec(spec);
  if (!m) return null;
  const name = m[1];
  const constraint = m[2].trim();
  if (constraint.startsWith('@')) return null;

  const parsed = parsePythonVersionConstraint(constraint);
  return makePackageEntry({
    name,
    ecosystem: 'python',
    version: parsed.version,
    exact: parsed.exact,
    versionSpec: parsed.versionSpec,
    sourceFile: relPath,
    rawSpec: rawDep
  });
}

function parsePyprojectToml(text, relPath) {
  const packages = [];
  const lines = text.split(/\r?\n/);
  const limit = Math.min(lines.length, MAX_LINES_PER_FILE);

  let section = '';
  let inDepArray = false;

  for (let i = 0; i < limit; i++) {
    const rawLine = stripPythonLineComment(lines[i].slice(0, MAX_LINE_CHARS)).trim();
    if (!rawLine) continue;

    if (!inDepArray && rawLine.startsWith('[') && rawLine.endsWith(']')) {
      section = rawLine.slice(1, -1).trim().replace(/^["']|["']$/g, '').toLowerCase();
      continue;
    }

    if (!isPyprojectDepSection(section)) continue;

    // PEP 621 / dependency-groups array handling
    if (section === 'project' || section === 'project.optional-dependencies' || section === 'dependency-groups') {
      if (!inDepArray) {
        const arrPattern = section === 'project'
          ? /^dependencies\s*=\s*\[(.*)$/
          : /^[A-Za-z0-9_.-]{1,64}\s*=\s*\[(.*)$/;
        const arrStart = arrPattern.exec(rawLine);
        if (arrStart) {
          inDepArray = !arrStart[1].includes(']');
          const body = arrStart[1].replace(/\].*$/, '');
          const quotedMatches = body.match(/["']([^"'\r\n]{1,256})["']/g) || [];
          for (const q of quotedMatches) {
            const inner = q.slice(1, -1).trim();
            const entry = parsePyprojectDepString(inner, relPath);
            if (entry) packages.push(entry);
          }
        }
      } else {
        if (rawLine.includes(']')) {
          inDepArray = false;
        }
        const body = rawLine.replace(/\].*$/, '');
        const quotedMatches = body.match(/["']([^"'\r\n]{1,256})["']/g) || [];
        for (const q of quotedMatches) {
          const inner = q.slice(1, -1).trim();
          const entry = parsePyprojectDepString(inner, relPath);
          if (entry) packages.push(entry);
        }
      }
      continue;
    }

    // Poetry table handling
    const kvMatch = /^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\s*=\s*["']([^"'\r\n]{1,128})["']$/.exec(rawLine);
    if (kvMatch) {
      const pkgName = kvMatch[1];
      if (pkgName.toLowerCase() === 'python') continue;
      const rawVer = kvMatch[2].trim();
      const exact = isExactVersionString(rawVer) || /^===?[^,*<>~!]+$/.test(rawVer);
      const parsed = exact && isExactVersionString(rawVer)
        ? { version: normalizeVersionToken(rawVer), exact: true, versionSpec: rawVer }
        : parsePythonVersionConstraint(rawVer);
      const entry = makePackageEntry({
        name: pkgName,
        ecosystem: 'python',
        version: parsed.version,
        exact: parsed.exact,
        versionSpec: parsed.versionSpec,
        sourceFile: relPath,
        rawSpec: `${pkgName} ${rawVer}`
      });
      if (entry) packages.push(entry);
      continue;
    }

    const inlineMatch = /^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\s*=\s*\{[^}\r\n]{0,256}\bversion\s*=\s*["']([^"'\r\n]{1,128})["']/.exec(rawLine);
    if (inlineMatch) {
      const pkgName = inlineMatch[1];
      if (pkgName.toLowerCase() === 'python') continue;
      const rawVer = inlineMatch[2].trim();
      const exact = isExactVersionString(rawVer) || /^===?[^,*<>~!]+$/.test(rawVer);
      const parsed = exact && isExactVersionString(rawVer)
        ? { version: normalizeVersionToken(rawVer), exact: true, versionSpec: rawVer }
        : parsePythonVersionConstraint(rawVer);
      const entry = makePackageEntry({
        name: pkgName,
        ecosystem: 'python',
        version: parsed.version,
        exact: parsed.exact,
        versionSpec: parsed.versionSpec,
        sourceFile: relPath,
        rawSpec: `${pkgName} ${rawVer}`
      });
      if (entry) packages.push(entry);
    }
  }

  return packages;
}

function parsePipfileLock(text, relPath) {
  let parsed;
  try {
    parsed = safeJsonParse(text, { rejectForbiddenKeys: false, label: relPath });
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object') return [];

  const packages = [];
  for (const sectionName of ['default', 'develop']) {
    const section = parsed[sectionName];
    if (!section || typeof section !== 'object') continue;
    for (const pkgName of Object.getOwnPropertyNames(section)) {
      if (FORBIDDEN_KEYS.has(pkgName)) continue;
      const specObj = section[pkgName];
      if (!specObj || typeof specObj !== 'object') continue;
      const rawVer = typeof specObj.version === 'string' ? specObj.version.trim() : '';
      if (!rawVer || rawVer === '*') continue;
      const parsedVer = parsePythonVersionConstraint(rawVer);
      const entry = makePackageEntry({
        name: pkgName,
        ecosystem: 'python',
        version: parsedVer.version,
        exact: parsedVer.exact,
        versionSpec: parsedVer.versionSpec,
        sourceFile: relPath,
        rawSpec: `${pkgName}${rawVer}`
      });
      if (entry) packages.push(entry);
    }
  }
  return packages;
}

function extractPackageNameFromNodeModulesKey(lockKey) {
  if (typeof lockKey !== 'string' || !lockKey) return '';
  const marker = 'node_modules/';
  const idx = lockKey.lastIndexOf(marker);
  if (idx === -1) return '';
  const pkgName = lockKey.slice(idx + marker.length).trim();
  if (!pkgName || FORBIDDEN_KEYS.has(pkgName)) return '';
  return pkgName;
}

function parsePackageLockJson(text, relPath) {
  let parsed;
  try {
    parsed = safeJsonParse(text, { rejectForbiddenKeys: false, label: relPath });
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object') return [];

  const packages = [];
  const seen = new Set();

  const pushNodePkg = (name, version) => {
    if (!name || FORBIDDEN_KEYS.has(name)) return;
    const ver = typeof version === 'string' ? version.trim() : '';
    if (!ver || /^(?:file:|git|http|workspace:|link:)/i.test(ver)) return;
    const exact = isExactVersionString(ver);
    const cleanVer = exact ? normalizeVersionToken(ver.replace(/^=/, '')) : extractBaseVersionFromConstraint(ver);
    if (!cleanVer) return;
    const dedupeKey = `${name.toLowerCase()}@${cleanVer}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);
    const entry = makePackageEntry({
      name,
      ecosystem: 'node',
      version: cleanVer,
      exact,
      versionSpec: ver,
      sourceFile: relPath,
      rawSpec: `${name}@${ver}`
    });
    if (entry) packages.push(entry);
  };

  // Lockfile v2/v3: `packages`
  if (parsed.packages && typeof parsed.packages === 'object') {
    for (const key of Object.getOwnPropertyNames(parsed.packages)) {
      if (FORBIDDEN_KEYS.has(key) || key === '') continue;
      const pkgObj = parsed.packages[key];
      if (!pkgObj || typeof pkgObj !== 'object') continue;
      const pkgName = extractPackageNameFromNodeModulesKey(key) || (typeof pkgObj.name === 'string' ? pkgObj.name.trim() : '');
      if (!pkgName) continue;
      pushNodePkg(pkgName, pkgObj.version);
    }
  }

  // Lockfile v1 (or v2 compatibility fallback): `dependencies`
  if (parsed.dependencies && typeof parsed.dependencies === 'object') {
    const queue = [{ deps: parsed.dependencies, depth: 0 }];
    let visitedNodes = 0;
    while (queue.length > 0 && visitedNodes < 10_000) {
      const { deps, depth } = queue.shift();
      if (!deps || typeof deps !== 'object' || depth > 16) continue;
      for (const name of Object.getOwnPropertyNames(deps)) {
        if (FORBIDDEN_KEYS.has(name)) continue;
        visitedNodes++;
        const depObj = deps[name];
        if (!depObj || typeof depObj !== 'object') continue;
        pushNodePkg(name, depObj.version);
        if (depObj.dependencies && typeof depObj.dependencies === 'object') {
          queue.push({ deps: depObj.dependencies, depth: depth + 1 });
        }
      }
    }
  }

  return packages;
}

function parseNpmConstraint(rawVer) {
  let clean = String(rawVer || '').trim();
  if (!clean || clean === '*' || clean === 'latest') {
    return { version: null, exact: false, versionSpec: null };
  }
  if (clean.startsWith('npm:')) {
    const atIdx = clean.lastIndexOf('@');
    if (atIdx > 4) clean = clean.slice(atIdx + 1).trim();
    else return { version: null, exact: false, versionSpec: null };
  }
  if (/^(?:workspace:|file:|git\+|https?:|github:|link:)/i.test(clean)) {
    return { version: null, exact: false, versionSpec: null };
  }
  const strippedEq = clean.replace(/^=\s*/, '');
  if (isExactVersionString(strippedEq)) {
    return {
      version: normalizeVersionToken(strippedEq),
      exact: true,
      versionSpec: clean
    };
  }
  return {
    version: extractBaseVersionFromConstraint(clean),
    exact: false,
    versionSpec: clean
  };
}

function parsePackageJson(text, relPath) {
  let parsed;
  try {
    parsed = safeJsonParse(text, { rejectForbiddenKeys: false, label: relPath });
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object') return [];

  const packages = [];
  const seen = new Set();
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const depMap = parsed[field];
    if (!depMap || typeof depMap !== 'object') continue;
    for (const pkgName of Object.getOwnPropertyNames(depMap)) {
      if (FORBIDDEN_KEYS.has(pkgName)) continue;
      const rawVer = depMap[pkgName];
      if (typeof rawVer !== 'string') continue;
      const parsedVer = parseNpmConstraint(rawVer);
      if (!parsedVer.version) continue;
      const key = `${pkgName.toLowerCase()}@${rawVer.trim()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const entry = makePackageEntry({
        name: pkgName,
        ecosystem: 'node',
        version: parsedVer.version,
        exact: parsedVer.exact,
        versionSpec: parsedVer.versionSpec,
        sourceFile: relPath,
        rawSpec: `${pkgName}@${rawVer.trim()}`
      });
      if (entry) packages.push(entry);
    }
  }
  return packages;
}

function parseComposerLock(text, relPath) {
  let parsed;
  try {
    parsed = safeJsonParse(text, { rejectForbiddenKeys: false, label: relPath });
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object') return [];

  const packages = [];
  for (const field of ['packages', 'packages-dev']) {
    const list = parsed[field];
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const name = typeof item.name === 'string' ? item.name.trim() : '';
      const rawVer = typeof item.version === 'string' ? item.version.trim() : '';
      if (!name || !rawVer || FORBIDDEN_KEYS.has(name.toLowerCase())) continue;
      if (/^dev-/i.test(rawVer)) continue;
      const exact = isExactVersionString(rawVer);
      const cleanVer = normalizeVersionToken(rawVer);
      if (!cleanVer) continue;
      const entry = makePackageEntry({
        name,
        ecosystem: 'php',
        version: cleanVer,
        exact,
        versionSpec: rawVer,
        sourceFile: relPath,
        rawSpec: `${name}@${rawVer}`
      });
      if (entry) packages.push(entry);
    }
  }
  return packages;
}

function parseComposerJson(text, relPath) {
  let parsed;
  try {
    parsed = safeJsonParse(text, { rejectForbiddenKeys: false, label: relPath });
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object') return [];

  const packages = [];
  for (const field of ['require', 'require-dev']) {
    const reqMap = parsed[field];
    if (!reqMap || typeof reqMap !== 'object') continue;
    for (const rawName of Object.getOwnPropertyNames(reqMap)) {
      const lower = rawName.toLowerCase();
      if (
        FORBIDDEN_KEYS.has(lower) ||
        RUNTIME_SKIP_COMPOSER_NAMES.has(lower) ||
        lower.startsWith('ext-') ||
        lower.startsWith('lib-') ||
        lower.startsWith('php-')
      ) {
        continue;
      }
      const rawVer = reqMap[rawName];
      if (typeof rawVer !== 'string') continue;
      const trimmed = rawVer.trim();
      if (!trimmed || trimmed === '*' || /^dev-/i.test(trimmed)) continue;
      const exact = isExactVersionString(trimmed.replace(/^=\s*/, ''));
      const cleanVer = exact
        ? normalizeVersionToken(trimmed.replace(/^=\s*/, ''))
        : extractBaseVersionFromConstraint(trimmed);
      if (!cleanVer) continue;
      const entry = makePackageEntry({
        name: rawName,
        ecosystem: 'php',
        version: cleanVer,
        exact,
        versionSpec: trimmed,
        sourceFile: relPath,
        rawSpec: `${rawName}@${trimmed}`
      });
      if (entry) packages.push(entry);
    }
  }
  return packages;
}

function stripXmlComments(xml) {
  let out = '';
  let idx = 0;
  while (idx < xml.length) {
    const start = xml.indexOf('<!--', idx);
    if (start === -1) {
      out += xml.slice(idx);
      break;
    }
    out += xml.slice(idx, start);
    const end = xml.indexOf('-->', start + 4);
    if (end === -1) break;
    idx = end + 3;
  }
  return out;
}

function extractXmlTagText(block, tagName) {
  const openTag = `<${tagName}>`;
  const closeTag = `</${tagName}>`;
  const start = block.indexOf(openTag);
  if (start === -1) return null;
  const contentStart = start + openTag.length;
  const end = block.indexOf(closeTag, contentStart);
  if (end === -1) return null;
  return block.slice(contentStart, end).trim();
}

function extractPomProperties(xml) {
  const props = Object.create(null);
  const startTag = '<properties>';
  const endTag = '</properties>';
  const start = xml.indexOf(startTag);
  if (start === -1) return props;
  const end = xml.indexOf(endTag, start + startTag.length);
  if (end === -1) return props;
  const body = xml.slice(start + startTag.length, end);

  let pos = 0;
  let guard = 0;
  while (pos < body.length && guard < 1000) {
    guard++;
    const tagOpen = body.indexOf('<', pos);
    if (tagOpen === -1) break;
    const tagClose = body.indexOf('>', tagOpen + 1);
    if (tagClose === -1) break;
    const rawTag = body.slice(tagOpen + 1, tagClose).trim();
    if (!rawTag || rawTag.startsWith('/') || rawTag.endsWith('/')) {
      pos = tagClose + 1;
      continue;
    }
    const key = rawTag.split(/\s+/)[0];
    if (!key || FORBIDDEN_KEYS.has(key)) {
      pos = tagClose + 1;
      continue;
    }
    const closeTag = `</${key}>`;
    const endVal = body.indexOf(closeTag, tagClose + 1);
    if (endVal === -1) {
      pos = tagClose + 1;
      continue;
    }
    const val = body.slice(tagClose + 1, endVal).trim();
    if (val && val.length <= 128) {
      props[key] = val;
    }
    pos = endVal + closeTag.length;
  }
  return props;
}

function parsePomXml(text, relPath) {
  const cleanXml = stripXmlComments(text);
  const props = extractPomProperties(cleanXml);
  const packages = [];

  let pos = 0;
  let count = 0;
  while (pos < cleanXml.length && count < MAX_POM_DEPENDENCIES) {
    const depStart = cleanXml.indexOf('<dependency>', pos);
    if (depStart === -1) break;
    const depEnd = cleanXml.indexOf('</dependency>', depStart + 12);
    if (depEnd === -1) break;
    pos = depEnd + 13;
    count++;

    const block = cleanXml.slice(depStart + 12, depEnd).slice(0, 4096);
    const groupId = extractXmlTagText(block, 'groupId');
    const artifactId = extractXmlTagText(block, 'artifactId');
    let rawVer = extractXmlTagText(block, 'version');

    if (!artifactId || !rawVer) continue;
    if (rawVer.startsWith('${') && rawVer.endsWith('}')) {
      const propKey = rawVer.slice(2, -1).trim();
      if (propKey && !FORBIDDEN_KEYS.has(propKey) && Object.hasOwn(props, propKey)) {
        rawVer = props[propKey];
      } else {
        continue;
      }
    }

    const pkgName = groupId ? `${groupId}:${artifactId}` : artifactId;
    if (FORBIDDEN_KEYS.has(pkgName.toLowerCase())) continue;

    // Handle Maven version ranges like [6.1.0,6.1.12] or simple pinned version 6.1.12
    const isRangeBracket = /^[[(]/.test(rawVer) || rawVer.includes(',');
    const exact = !isRangeBracket && isExactVersionString(rawVer);
    const cleanVer = exact
      ? normalizeVersionToken(rawVer)
      : extractBaseVersionFromConstraint(rawVer);
    if (!cleanVer) continue;

    const entry = makePackageEntry({
      name: pkgName,
      ecosystem: 'java',
      version: cleanVer,
      exact,
      versionSpec: rawVer,
      sourceFile: relPath,
      rawSpec: `${pkgName}@${rawVer}`
    });
    if (entry) packages.push(entry);
  }

  return packages;
}

function inspectDjangoSettingsFeatures(text, relPath, featureFlags) {
  const lines = text.split(/\r?\n/);
  const limit = Math.min(lines.length, MAX_LINES_PER_FILE);
  const activeLines = [];

  for (let i = 0; i < limit; i++) {
    const cleanLine = stripPythonLineComment(lines[i].slice(0, MAX_LINE_CHARS)).trim();
    if (cleanLine) activeLines.push(cleanLine);
  }
  const activeText = activeLines.join('\n');

  const recordFlag = (flag, detail) => {
    featureFlags[flag] = true;
    featureFlags.evidence.push({ flag, sourceFile: relPath, detail });
  };

  if (/\bdjango\.contrib\.gis\b/.test(activeText)) {
    recordFlag('geodjango', 'Detected django.contrib.gis in Django settings');
  }
  if (/(?:^|\n)\s*DEBUG\s*=\s*True\b/.test(activeText)) {
    recordFlag('debug', 'Detected DEBUG = True in Django settings');
  }
  if (/\bdjango\.contrib\.admin\b/.test(activeText)) {
    recordFlag('admin', 'Detected django.contrib.admin in Django settings');
  }
  if (/(?:^|\n)\s*ASGI_APPLICATION\s*=/.test(activeText) || /\bdjango\.core\.asgi\b/.test(activeText)) {
    recordFlag('asgi', 'Detected ASGI_APPLICATION in Django settings');
  }
  if (/\bdjango\.middleware\.cache\b/.test(activeText) || /\b(?:UpdateCacheMiddleware|FetchFromCacheMiddleware)\b/.test(activeText)) {
    recordFlag('cache', 'Detected django.middleware.cache in Django settings');
  }
}

function inspectSpringConfigFeatures(text, relPath, featureFlags) {
  const lines = text.split(/\r?\n/);
  const limit = Math.min(lines.length, MAX_LINES_PER_FILE);
  const isYaml = /\.ya?ml$/i.test(relPath);

  if (!isYaml) {
    for (let i = 0; i < limit; i++) {
      const clean = lines[i].slice(0, MAX_LINE_CHARS).trim();
      if (!clean || clean.startsWith('#') || clean.startsWith('!')) continue;
      const m = /^management\.endpoints\.web\.exposure\.include\s*[:=]\s*(.+)$/i.exec(clean);
      if (m) {
        const val = m[1].trim();
        if (val && val !== '""' && val !== "''") {
          featureFlags.springActuatorExposed = true;
          featureFlags.springActuatorExposureInclude = val;
          featureFlags.evidence.push({
            flag: 'springActuatorExposed',
            sourceFile: relPath,
            detail: `management.endpoints.web.exposure.include=${val}`
          });
        }
      }
    }
    return;
  }

  // Bounded indentation-aware YAML scan for management.endpoints.web.exposure.include
  const stack = [];
  for (let i = 0; i < limit; i++) {
    const line = stripPythonLineComment(lines[i].slice(0, MAX_LINE_CHARS));
    const trimmed = line.trim();
    if (!trimmed || trimmed === '---') continue;

    const indent = line.length - line.trimStart().length;
    const kv = /^([A-Za-z0-9._-]{1,128})\s*:\s*(.*)$/.exec(trimmed);
    if (!kv) continue;

    while (stack.length > 0 && stack[stack.length - 1].indent >= indent) {
      stack.pop();
    }
    const key = kv[1];
    const val = kv[2].trim();
    stack.push({ indent, key });

    const fullPath = stack.map(s => s.key).join('.');
    if (fullPath.toLowerCase() === 'management.endpoints.web.exposure.include' && val) {
      featureFlags.springActuatorExposed = true;
      featureFlags.springActuatorExposureInclude = val;
      featureFlags.evidence.push({
        flag: 'springActuatorExposed',
        sourceFile: relPath,
        detail: `${fullPath}: ${val}`
      });
    }
  }
}

function classifyRepoFile(fileName, relPath) {
  const lower = fileName.toLowerCase();
  const relLower = relPath.toLowerCase();

  if (
    lower === 'requirements.txt' ||
    /^requirements[-_.][a-z0-9_.-]+\.txt$/i.test(lower) ||
    (relLower.includes('requirements/') && lower.endsWith('.txt'))
  ) {
    return { kind: 'manifest', parser: 'requirements' };
  }
  if (lower === 'pyproject.toml') return { kind: 'manifest', parser: 'pyproject' };
  if (lower === 'pipfile.lock') return { kind: 'manifest', parser: 'pipfile_lock' };
  if (lower === 'package-lock.json') return { kind: 'manifest', parser: 'package_lock' };
  if (lower === 'package.json') return { kind: 'manifest', parser: 'package_json' };
  if (lower === 'composer.lock') return { kind: 'manifest', parser: 'composer_lock' };
  if (lower === 'composer.json') return { kind: 'manifest', parser: 'composer_json' };
  if (lower === 'pom.xml') return { kind: 'manifest', parser: 'pom_xml' };

  if (/^settings(?:[._-][a-z0-9_.-]+)?\.py$/i.test(lower)) {
    return { kind: 'config', parser: 'django_settings' };
  }
  if (/^next\.config\.(?:js|mjs|cjs|ts)$/i.test(lower)) {
    return { kind: 'config', parser: 'next_config' };
  }
  if (/^middleware\.(?:js|mjs|cjs|ts)$/i.test(lower)) {
    return { kind: 'config', parser: 'middleware' };
  }
  if (/^application(?:[._-][a-z0-9_.-]+)?\.(?:properties|ya?ml)$/i.test(lower)) {
    return { kind: 'config', parser: 'spring_config' };
  }

  return null;
}

/**
 * Deduplicates repo packages: lockfile/exact pins take precedence over unpinned manifest ranges
 * in the same project directory scope, while preserving distinct versions across subprojects.
 */
function deduplicateRepoPackages(rawPackages) {
  const exactScopes = new Set();
  for (const pkg of rawPackages) {
    if (!pkg.exact) continue;
    const dirScope = path.posix.dirname(pkg.sourceFile || '.');
    exactScopes.add(`${dirScope}::${pkg.ecosystem}::${pkg.name}`);
  }

  const out = [];
  const seen = new Set();

  for (const pkg of rawPackages) {
    const dirScope = path.posix.dirname(pkg.sourceFile || '.');
    const scopeKey = `${dirScope}::${pkg.ecosystem}::${pkg.name}`;
    if (!pkg.exact && exactScopes.has(scopeKey)) {
      continue;
    }
    const dedupeKey = `${pkg.sourceFile}::${pkg.ecosystem}::${pkg.name}::${pkg.version || '*'}::${pkg.exact}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push(pkg);
  }

  return out;
}

/**
 * Hardened gray-box local repository scanner.
 * Safely walks `repoPath` with strict depth/file/byte caps and symlink escape protection,
 * extracting exact & range dependencies across Python, Node, PHP, and Java plus framework feature flags.
 *
 * @param {string} repoPath
 * @param {{
 *   maxDepth?: number,
 *   maxFiles?: number,
 *   maxFileBytes?: number,
 *   maxConfigBytes?: number
 * }} [options={}]
 * @returns {{
 *   repoRoot: string,
 *   packages: Array<object>,
 *   featureFlags: object,
 *   filesScanned: number,
 *   skippedSymlinks: string[]
 * }}
 */
export function scanRepositoryDependencies(repoPath, options = {}) {
  if (typeof repoPath !== 'string' || !repoPath.trim() || repoPath.includes('\0')) {
    throw new CorrelatorError('Repository path must be a non-empty string without NUL bytes', 400);
  }

  const maxDepth = Number.isInteger(options.maxDepth) && options.maxDepth >= 0
    ? Math.min(options.maxDepth, 32)
    : DEFAULT_MAX_DEPTH;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles > 0
    ? Math.min(options.maxFiles, 20_000)
    : DEFAULT_MAX_FILES;
  const maxFileBytes = Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0
    ? Math.min(options.maxFileBytes, 50 * 1024 * 1024)
    : DEFAULT_MAX_FILE_BYTES;
  const maxConfigBytes = Number.isInteger(options.maxConfigBytes) && options.maxConfigBytes > 0
    ? Math.min(options.maxConfigBytes, maxFileBytes)
    : Math.min(DEFAULT_MAX_CONFIG_BYTES, maxFileBytes);

  const resolvedInput = path.resolve(repoPath.trim());
  let repoRoot;
  try {
    repoRoot = fs.realpathSync(resolvedInput);
  } catch (err) {
    throw new CorrelatorError(`Repository path does not exist or cannot be resolved: ${err.message}`, 400);
  }

  let rootStat;
  try {
    rootStat = fs.statSync(repoRoot);
  } catch (err) {
    throw new CorrelatorError(`Cannot stat repository path: ${err.message}`, 400);
  }
  if (!rootStat.isDirectory()) {
    throw new CorrelatorError('Repository path must point to a directory', 400);
  }

  const featureFlags = {
    repoScanned: true,
    geodjango: false,
    debug: false,
    admin: false,
    asgi: false,
    cache: false,
    nextjsConfig: false,
    nextjsMiddleware: false,
    middleware: false,
    springActuatorExposed: false,
    springActuatorExposureInclude: null,
    scannedConfigFiles: [],
    evidence: []
  };

  const rawPackages = [];
  const skippedSymlinks = [];
  const visitedDirs = new Set([normalizePathKey(repoRoot)]);
  const queue = [{ dirPath: repoRoot, depth: 0 }];

  let filesVisited = 0;
  let filesScanned = 0;

  while (queue.length > 0 && filesVisited < maxFiles) {
    const { dirPath, depth } = queue.shift();

    let entries;
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
      continue;
    }

    // Prioritize manifest/config files in each directory so maxFiles never starves them.
    entries.sort((a, b) => {
      const aClass = classifyRepoFile(a.name, a.name) ? 0 : 1;
      const bClass = classifyRepoFile(b.name, b.name) ? 0 : 1;
      if (aClass !== bClass) return aClass - bClass;
      return a.name.localeCompare(b.name);
    });

    for (const entry of entries) {
      if (filesVisited >= maxFiles) break;

      const entryPath = path.join(dirPath, entry.name);
      const relPath = normalizePosixRelPath(repoRoot, entryPath);

      let lstat;
      try {
        lstat = fs.lstatSync(entryPath);
      } catch {
        continue;
      }

      let targetPath = entryPath;
      let targetStat = lstat;

      if (lstat.isSymbolicLink()) {
        let realTarget;
        try {
          realTarget = fs.realpathSync(entryPath);
        } catch {
          skippedSymlinks.push(relPath);
          continue;
        }
        if (!isStrictlyInsideRoot(realTarget, repoRoot)) {
          skippedSymlinks.push(relPath);
          continue;
        }
        try {
          targetStat = fs.statSync(realTarget);
        } catch {
          skippedSymlinks.push(relPath);
          continue;
        }
        targetPath = realTarget;
      }

      if (targetStat.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name.toLowerCase())) {
          continue;
        }
        if (depth >= maxDepth) {
          continue;
        }
        const dirKey = normalizePathKey(targetPath);
        if (!visitedDirs.has(dirKey)) {
          visitedDirs.add(dirKey);
          queue.push({ dirPath: targetPath, depth: depth + 1 });
        }
        continue;
      }

      if (!targetStat.isFile()) {
        continue;
      }

      filesVisited++;

      const fileInfo = classifyRepoFile(entry.name, relPath);
      if (!fileInfo) continue;

      if (targetStat.size > maxFileBytes) {
        continue;
      }

      const byteLimit = fileInfo.kind === 'config' ? maxConfigBytes : maxFileBytes;
      let text;
      try {
        text = readBoundedFileText(targetPath, byteLimit);
      } catch {
        continue;
      }
      if (typeof text !== 'string') continue;

      filesScanned++;

      if (fileInfo.kind === 'manifest') {
        switch (fileInfo.parser) {
          case 'requirements':
            rawPackages.push(...parseRequirementsTxt(text, relPath));
            break;
          case 'pyproject':
            rawPackages.push(...parsePyprojectToml(text, relPath));
            break;
          case 'pipfile_lock':
            rawPackages.push(...parsePipfileLock(text, relPath));
            break;
          case 'package_lock':
            rawPackages.push(...parsePackageLockJson(text, relPath));
            break;
          case 'package_json':
            rawPackages.push(...parsePackageJson(text, relPath));
            break;
          case 'composer_lock':
            rawPackages.push(...parseComposerLock(text, relPath));
            break;
          case 'composer_json':
            rawPackages.push(...parseComposerJson(text, relPath));
            break;
          case 'pom_xml':
            rawPackages.push(...parsePomXml(text, relPath));
            break;
        }
      } else if (fileInfo.kind === 'config') {
        featureFlags.scannedConfigFiles.push(relPath);
        switch (fileInfo.parser) {
          case 'django_settings':
            inspectDjangoSettingsFeatures(text, relPath, featureFlags);
            break;
          case 'next_config':
            featureFlags.nextjsConfig = true;
            featureFlags.evidence.push({
              flag: 'nextjsConfig',
              sourceFile: relPath,
              detail: `Detected Next.js configuration file ${relPath}`
            });
            break;
          case 'middleware':
            featureFlags.nextjsMiddleware = true;
            featureFlags.middleware = true;
            featureFlags.evidence.push({
              flag: 'middleware',
              sourceFile: relPath,
              detail: `Detected middleware file ${relPath}`
            });
            break;
          case 'spring_config':
            inspectSpringConfigFeatures(text, relPath, featureFlags);
            break;
        }
      }
    }
  }

  return {
    repoRoot,
    packages: deduplicateRepoPackages(rawPackages),
    featureFlags,
    filesScanned,
    skippedSymlinks
  };
}

/**
 * Parses a Package URL (PURL) such as `pkg:pypi/django@5.2.19` or `pkg:maven/org.springframework/spring-webmvc@6.1.12`.
 *
 * @param {string} rawPurl
 * @returns {{ type: string, namespace: string | null, name: string, version: string | null } | null}
 */
export function parsePurl(rawPurl) {
  if (typeof rawPurl !== 'string') return null;
  const bounded = rawPurl.trim().slice(0, 1024);
  if (!bounded.toLowerCase().startsWith('pkg:')) return null;

  let body = bounded.slice(4);
  const hashIdx = body.indexOf('#');
  if (hashIdx !== -1) body = body.slice(0, hashIdx);
  const qIdx = body.indexOf('?');
  if (qIdx !== -1) body = body.slice(0, qIdx);

  body = body.replace(/^\/+/, '');
  const firstSlash = body.indexOf('/');
  if (firstSlash <= 0) return null;

  const type = body.slice(0, firstSlash).trim().toLowerCase();
  let rest = body.slice(firstSlash + 1).trim();
  if (!type || !rest) return null;

  let version = null;
  const atIdx = rest.lastIndexOf('@');
  if (atIdx > 0 && rest[atIdx - 1] !== '/') {
    version = rest.slice(atIdx + 1).trim() || null;
    rest = rest.slice(0, atIdx).trim();
  }

  const decodeSeg = (seg) => {
    try {
      return decodeURIComponent(seg);
    } catch {
      return seg;
    }
  };

  const segments = rest.split('/').filter(Boolean).map(decodeSeg);
  if (segments.length === 0) return null;

  if (version) {
    version = decodeSeg(version);
  }

  let namespace = null;
  let name;
  if (segments.length >= 2) {
    namespace = segments.slice(0, -1).join('/');
    const shortName = segments[segments.length - 1];
    if (type === 'maven' || type === 'gradle') {
      name = `${namespace}:${shortName}`;
    } else {
      name = `${namespace}/${shortName}`;
    }
  } else {
    name = segments[0];
  }

  return {
    type,
    namespace,
    name: name.toLowerCase(),
    version
  };
}

/**
 * Parses and validates a CycloneDX 1.4 / 1.5 JSON SBOM from a parsed object, JSON string, or file path.
 * Enforces <= 5 MiB size limit and strict prototype-pollution key rejection.
 *
 * @param {object | string} inputOrPath
 * @param {{ maxFileBytes?: number, baseDir?: string }} [options={}]
 * @returns {{
 *   bomFormat: string,
 *   specVersion: string | null,
 *   serialNumber: string | null,
 *   sourceFile: string,
 *   packages: Array<object>,
 *   componentsCount: number,
 *   featureFlags: { repoScanned: boolean }
 * }}
 */
export function parseCycloneDxSbom(inputOrPath, options = {}) {
  const maxFileBytes = Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0
    ? Math.min(options.maxFileBytes, 50 * 1024 * 1024)
    : DEFAULT_MAX_SBOM_BYTES;

  let parsed = null;
  let sbomSourcePath = 'cyclonedx-sbom';

  if (typeof inputOrPath === 'string') {
    if (inputOrPath.includes('\0')) {
      throw new CorrelatorError('SBOM input contains invalid NUL bytes', 400);
    }
    const trimmed = inputOrPath.trim();
    if (!trimmed) {
      throw new CorrelatorError('SBOM input must not be empty', 400);
    }

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      if (Buffer.byteLength(trimmed, 'utf8') > maxFileBytes) {
        throw new CorrelatorError(`SBOM JSON payload exceeds ${maxFileBytes} byte limit`, 400);
      }
      parsed = safeJsonParse(trimmed, { rejectForbiddenKeys: true, label: 'CycloneDX SBOM' });
    } else {
      const resolvedPath = path.resolve(trimmed);
      let realPath;
      try {
        realPath = fs.realpathSync(resolvedPath);
      } catch (err) {
        throw new CorrelatorError(`SBOM file does not exist or cannot be resolved: ${err.message}`, 400);
      }

      if (typeof options.baseDir === 'string' && options.baseDir.trim()) {
        const baseReal = fs.realpathSync(path.resolve(options.baseDir.trim()));
        if (!isStrictlyInsideRoot(realPath, baseReal)) {
          throw new CorrelatorError('SBOM file path escapes allowed base directory', 400);
        }
      }

      let stat;
      try {
        stat = fs.statSync(realPath);
      } catch (err) {
        throw new CorrelatorError(`Cannot stat SBOM file: ${err.message}`, 400);
      }
      if (!stat.isFile()) {
        throw new CorrelatorError('SBOM path must point to a regular file', 400);
      }
      if (stat.size > maxFileBytes) {
        throw new CorrelatorError(`SBOM file exceeds maximum size limit of ${maxFileBytes} bytes`, 400);
      }

      const rawText = readBoundedFileText(realPath, maxFileBytes);
      sbomSourcePath = realPath;
      parsed = safeJsonParse(rawText, { rejectForbiddenKeys: true, label: 'CycloneDX SBOM' });
    }
  } else if (inputOrPath && typeof inputOrPath === 'object' && !Array.isArray(inputOrPath)) {
    if (Buffer.isBuffer(inputOrPath)) {
      throw new CorrelatorError('SBOM input Buffer is unsupported; pass a JSON string, file path, or parsed object', 400);
    }
    assertNoForbiddenKeys(inputOrPath, 'CycloneDX SBOM');
    parsed = inputOrPath;
  } else {
    throw new CorrelatorError('Invalid CycloneDX SBOM input: expected object, JSON string, or file path', 400);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CorrelatorError('Malformed CycloneDX SBOM: root payload must be a JSON object', 400);
  }

  if (parsed.bomFormat !== undefined && parsed.bomFormat !== 'CycloneDX') {
    throw new CorrelatorError(`Malformed CycloneDX SBOM: expected bomFormat "CycloneDX", got "${String(parsed.bomFormat)}"`, 400);
  }

  if (parsed.bomFormat !== 'CycloneDX' && !Array.isArray(parsed.components)) {
    throw new CorrelatorError('Malformed CycloneDX SBOM: missing bomFormat "CycloneDX" or components array', 400);
  }

  if (parsed.components !== undefined && !Array.isArray(parsed.components)) {
    throw new CorrelatorError('Malformed CycloneDX SBOM: "components" must be an array', 400);
  }

  if (parsed.specVersion !== undefined && typeof parsed.specVersion !== 'string') {
    throw new CorrelatorError('Malformed CycloneDX SBOM: "specVersion" must be a string', 400);
  }

  const packages = [];
  const seen = new Set();
  const stack = [];
  const topComponents = Array.isArray(parsed.components) ? parsed.components : [];
  for (let i = topComponents.length - 1; i >= 0; i--) {
    stack.push({ comp: topComponents[i], depth: 0 });
  }

  let processed = 0;
  while (stack.length > 0 && processed < 25_000) {
    const { comp, depth } = stack.pop();
    if (!comp || typeof comp !== 'object' || Array.isArray(comp)) {
      throw new CorrelatorError('Malformed CycloneDX SBOM: each component entry must be an object', 400);
    }
    if (depth > 16) continue;
    processed++;

    if (comp.components !== undefined && !Array.isArray(comp.components)) {
      throw new CorrelatorError('Malformed CycloneDX SBOM: nested "components" must be an array', 400);
    }
    if (Array.isArray(comp.components)) {
      for (let i = comp.components.length - 1; i >= 0; i--) {
        stack.push({ comp: comp.components[i], depth: depth + 1 });
      }
    }

    const rawPurl = typeof comp.purl === 'string' ? comp.purl.trim() : '';
    const parsedPurl = rawPurl ? parsePurl(rawPurl) : null;

    const compGroup = typeof comp.group === 'string' ? comp.group.trim() : '';
    const compName = typeof comp.name === 'string' ? comp.name.trim() : '';
    const rawVersion = typeof comp.version === 'string' && comp.version.trim()
      ? comp.version.trim()
      : (parsedPurl?.version || null);

    let purlType = parsedPurl?.type || null;
    let ecosystem = purlType && PURL_TYPE_TO_ECOSYSTEM[purlType]
      ? PURL_TYPE_TO_ECOSYSTEM[purlType]
      : null;

    let name = '';
    if (parsedPurl?.name) {
      name = parsedPurl.name;
    } else if (compName) {
      if (compGroup) {
        name = (ecosystem === 'java' || purlType === 'maven')
          ? `${compGroup}:${compName}`
          : `${compGroup}/${compName}`;
      } else {
        name = compName;
      }
    }

    name = name.toLowerCase();
    if (!name || FORBIDDEN_KEYS.has(name)) continue;

    if (!ecosystem) {
      if (name.includes(':') && !name.startsWith('@')) {
        ecosystem = 'java';
      } else if (name.includes('/') && !name.startsWith('@')) {
        ecosystem = 'php';
      } else {
        const inferred = inferEcosystemFromMetadata({ packageNames: [name] });
        ecosystem = getEcosystemFamily(inferred.ecosystem);
      }
    }

    const cleanVersion = rawVersion ? normalizeVersionToken(rawVersion) : null;
    const dedupeKey = `${ecosystem}::${name}::${cleanVersion || '*'}::${rawPurl}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    const entry = makePackageEntry({
      name,
      ecosystem,
      version: cleanVersion,
      exact: Boolean(cleanVersion),
      versionSpec: rawVersion,
      purl: rawPurl || null,
      purlType,
      sourceFile: 'cyclonedx-sbom',
      rawSpec: rawPurl || (cleanVersion ? `${name}@${cleanVersion}` : name)
    });
    if (entry) packages.push(entry);
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: parsed.specVersion || null,
    serialNumber: typeof parsed.serialNumber === 'string' ? parsed.serialNumber : null,
    sourceFile: sbomSourcePath,
    packages,
    componentsCount: packages.length,
    featureFlags: { repoScanned: false }
  };
}

/**
 * Resolves the target package names an advisory applies to, preventing cross-library false positives
 * in shared ecosystems like Node, Python, PHP, and Java.
 */
function resolveAdvisoryPackageMatchSpec(adv) {
  if (Array.isArray(adv.packages) && adv.packages.length > 0) {
    return { names: adv.packages.map(p => String(p).toLowerCase()), strictName: true };
  }

  const eco = String(adv.ecosystem || '').toLowerCase();
  const titleLower = `${adv.title || ''} ${adv.summary || ''}`.toLowerCase();
  const rangeLower = String(adv.affectedRange || '').toLowerCase();

  if (eco === 'django') return { names: ['django'], strictName: true };
  if (eco === 'nextjs') return { names: ['next'], strictName: true };
  if (eco === 'react') {
    return {
      names: ['react', 'react-dom', 'react-server-dom-webpack', 'react-server-dom-turbopack'],
      strictName: true
    };
  }
  if (eco === 'express') return { names: ['express'], strictName: true };
  if (eco === 'fastapi') {
    if (titleLower.includes('starlette')) {
      return { names: ['starlette'], strictName: true };
    }
    return { names: ['fastapi', 'starlette'], strictName: true };
  }
  if (eco === 'laravel') {
    if (rangeLower.includes('facade/ignition') || titleLower.includes('ignition')) {
      return { names: ['facade/ignition', 'spatie/laravel-ignition'], strictName: true };
    }
    if (rangeLower.includes('livewire') || titleLower.includes('livewire')) {
      return { names: ['livewire/livewire'], strictName: true };
    }
    return { names: ['laravel/framework', 'laravel/laravel'], strictName: true };
  }
  if (eco === 'symfony') {
    return {
      names: ['symfony/http-client', 'symfony/http-kernel', 'symfony/symfony', 'symfony/framework-bundle'],
      strictName: true
    };
  }
  if (eco === 'drupal') return { names: ['drupal/core', 'drupal/drupal'], strictName: true };
  if (eco === 'magento') {
    return {
      names: ['magento/product-community-edition', 'magento/magento2-base', 'magento/framework'],
      strictName: true
    };
  }
  if (eco === 'codeigniter') {
    return { names: ['codeigniter4/framework', 'bcit-ci/codeigniter'], strictName: true };
  }
  if (eco === 'yii') return { names: ['yiisoft/yii2', 'yiisoft/yii'], strictName: true };
  if (eco === 'wordpress') return { names: ['wordpress'], strictName: true };
  if (eco === 'spring') {
    if (titleLower.includes('spring boot') || titleLower.includes('actuator')) {
      return {
        names: [
          'org.springframework.boot:spring-boot',
          'org.springframework.boot:spring-boot-starter-web',
          'org.springframework.boot:spring-boot-starter-actuator',
          'spring-boot'
        ],
        strictName: true
      };
    }
    return {
      names: [
        'org.springframework:spring-webmvc',
        'org.springframework:spring-webflux',
        'org.springframework:spring-core',
        'org.springframework:spring-web',
        'spring-webmvc',
        'spring-webflux',
        'spring-core'
      ],
      strictName: true
    };
  }
  if (eco === 'tomcat') {
    return {
      names: [
        'org.apache.tomcat:tomcat-catalina',
        'org.apache.tomcat.embed:tomcat-embed-core',
        'org.apache.tomcat:tomcat-coyote',
        'tomcat'
      ],
      strictName: true
    };
  }
  if (eco === 'java') return { names: ['jdk', 'openjdk', 'java'], strictName: true };
  if (eco === 'node') {
    if (titleLower.includes('ws ') || titleLower.includes('websocket')) {
      return { names: ['ws'], strictName: true };
    }
    if (titleLower.includes('axios')) {
      return { names: ['axios'], strictName: true };
    }
    return { names: ['node', 'nodejs'], strictName: true };
  }
  if (eco === 'python') {
    if (titleLower.includes('jinja2')) return { names: ['jinja2'], strictName: true };
    if (titleLower.includes('flask')) return { names: ['flask'], strictName: true };
    if (titleLower.includes('werkzeug')) return { names: ['werkzeug'], strictName: true };
    return { names: ['python'], strictName: true };
  }
  if (eco === 'php') {
    if (titleLower.includes('phpunit')) return { names: ['phpunit/phpunit', 'phpunit'], strictName: true };
    return { names: ['php', 'php-cgi', 'php-fpm'], strictName: true };
  }
  if (eco === 'nginx') return { names: ['nginx'], strictName: true };
  if (eco === 'apache') return { names: ['apache', 'httpd', 'apache-httpd', 'apache/httpd'], strictName: true };

  // Custom extra advisory without explicit packages: fallback to ecosystem / tags matching
  const fallbackNames = new Set([eco]);
  if (Array.isArray(adv.tags)) {
    for (const t of adv.tags) {
      if (t) fallbackNames.add(String(t).toLowerCase());
    }
  }
  return { names: Array.from(fallbackNames).filter(Boolean), strictName: false };
}

function packageMatchesAdvisory(pkg, adv) {
  const pkgName = pkg.name.toLowerCase();
  const pkgEcoFamily = getEcosystemFamily(pkg.ecosystem);
  const advEcoFamily = getEcosystemFamily(adv.ecosystem);

  // Enforce ecosystem family compatibility when both are known language/platform families
  const knownFamilies = new Set(['python', 'node', 'php', 'java']);
  if (knownFamilies.has(pkgEcoFamily) && knownFamilies.has(advEcoFamily) && pkgEcoFamily !== advEcoFamily) {
    return false;
  }

  const spec = resolveAdvisoryPackageMatchSpec(adv);
  const pkgShort = pkgName.includes(':')
    ? pkgName.split(':').pop()
    : (pkgName.includes('/') && !pkgName.startsWith('@') ? pkgName.split('/').pop() : pkgName);

  for (const target of spec.names) {
    if (target === pkgName) return true;
    // Match short Maven artifact only when one side lacks groupId
    if (target.includes(':') && !pkgName.includes(':') && target.split(':').pop() === pkgShort) return true;
    if (!target.includes(':') && pkgName.includes(':') && target === pkgShort) return true;
  }

  if (!spec.strictName) {
    return spec.names.includes(pkg.scannerEcosystem) || spec.names.includes(pkgShort);
  }
  return false;
}

/**
 * Normalizes catalog `affectedRange` syntax (`4.2 < 4.2.16, 5.0 < 5.0.9`, `5.6.0 - < 8.2.36`,
 * `< 4.20.0, < 5.0.0`, `facade/ignition < 2.5.2`, `||` branches) into clean branches consumable by `isVersionAffected`.
 *
 * @param {string} rawRange
 * @param {string[]} [fixedVersions=[]]
 * @returns {string[]}
 */
export function normalizeAffectedRangeBranches(rawRange, fixedVersions = []) {
  const trimmed = String(rawRange || '').trim();
  if (!trimmed) return [];

  // Strip leading package prefix like "facade/ignition < 2.5.2" or "livewire/livewire 3.0.0 - 3.6.3"
  let cleaned = trimmed.replace(/^[a-z0-9_.-]+\/[a-z0-9_.-]+\s+/i, '');

  const orParts = cleaned.split('||').map(s => s.trim()).filter(Boolean);
  const branches = [];

  for (const part of orParts) {
    if (part.includes(',')) {
      const commaParts = part.split(',').map(s => s.trim()).filter(Boolean);
      const isSingleAndPair =
        commaParts.length === 2 &&
        /^>=?\s*[^\s-]+$/.test(commaParts[0]) &&
        /^<=?\s*[^\s-]+$/.test(commaParts[1]);

      if (isSingleAndPair) {
        branches.push(`${commaParts[0]} ${commaParts[1]}`);
      } else {
        // Check if multiple bare "< X" clauses across branches (e.g., "< 4.20.0, < 5.0.0" or "< 2.4.7-p1, < 2.4.6-p6")
        const allBareUpper = commaParts.length > 1 && commaParts.every(p => /^<=?\s*v?\d/.test(p));
        if (allBareUpper) {
          const parsedUpper = commaParts
            .map(p => {
              const m = /^(<=?)\s*v?([^\s]+)$/.exec(p);
              return m ? { op: m[1], ver: normalizeVersionToken(m[2]) } : null;
            })
            .filter(Boolean)
            .sort((a, b) => compareVersions(a.ver, b.ver) ?? 0);

          for (let i = 0; i < parsedUpper.length; i++) {
            const cur = parsedUpper[i];
            if (i === 0) {
              branches.push(`${cur.op} ${cur.ver}`);
            } else {
              const segs = cur.ver.split('-')[0].split('.').map(Number);
              const floor = segs.length >= 2 ? `${segs[0]}.${segs[1]}.0-0` : `${segs[0]}.0.0-0`;
              branches.push(`>= ${floor} ${cur.op} ${cur.ver}`);
            }
          }
          continue;
        }

        for (const cp of commaParts) {
          branches.push(cp);
        }
      }
    } else {
      branches.push(part);
    }
  }

  return branches
    .map(b => normalizeSingleRangeBranch(b, fixedVersions))
    .filter(Boolean);
}

function normalizeSingleRangeBranch(branch, fixedVersions = []) {
  let b = String(branch || '').trim();
  if (!b) return null;

  // Rewrite "5.6.0 - < 8.2.36" or "5.6.0 - <= 8.2.36" -> ">= 5.6.0 < 8.2.36"
  const rangeToOp = /^([^\s]+)\s+-\s+(<=?)\s*([^\s]+)$/.exec(b);
  if (rangeToOp) {
    return `>= ${normalizeVersionToken(rangeToOp[1])} ${rangeToOp[2]} ${normalizeVersionToken(rangeToOp[3])}`;
  }

  // Rewrite branch-prefixed upper bound "4.2 < 4.2.16" or "5.4 < 5.4.47" -> ">= 4.2.0 < 4.2.16"
  const branchFloorUpper = /^(\d{1,4}\.\d{1,4})\s+(<=?)\s*([^\s]+)$/.exec(b);
  if (branchFloorUpper) {
    return `>= ${branchFloorUpper[1]}.0 ${branchFloorUpper[2]} ${normalizeVersionToken(branchFloorUpper[3])}`;
  }

  // Rewrite "< 10.4.x" using matching fixedVersion or ".0"
  const wildcardUpper = /^(<=?)\s*(\d{1,4})\.(\d{1,4})\.[x*]$/i.exec(b);
  if (wildcardUpper) {
    const prefix = `${wildcardUpper[2]}.${wildcardUpper[3]}.`;
    const matchingFixed = Array.isArray(fixedVersions)
      ? fixedVersions.find(v => String(v).startsWith(prefix))
      : null;
    return `${wildcardUpper[1]} ${matchingFixed || `${prefix}0`}`;
  }

  // Normalize hyphenated range endpoints e.g. "9.0.0.M1 - 9.0.98"
  const hyphen = /^([^\s]+)\s+-\s+([^\s]+)$/.exec(b);
  if (hyphen) {
    return `${normalizeVersionToken(hyphen[1])} - ${normalizeVersionToken(hyphen[2])}`;
  }

  // Normalize operators & version tokens
  b = b.replace(/(<=|>=|==|!=|<|>|=|~|\^)\s+/g, '$1');
  const tokens = b.split(/[\s,]+/).filter(Boolean);
  return tokens
    .map(tok => {
      const opM = /^(<=|>=|==|!=|<|>|=|~|\^)(.+)$/.exec(tok);
      if (opM) {
        return `${opM[1]}${normalizeVersionToken(opM[2])}`;
      }
      return normalizeVersionToken(tok);
    })
    .join(' ');
}

function parseBranchIntervalBounds(clause) {
  let lowerVer = null;
  let lowerStrict = false;
  let upperVer = null;
  let upperStrict = false;

  const hyphen = /^([^\s]+)\s+-\s+([^\s]+)$/.exec(clause);
  if (hyphen) {
    return {
      lowerVer: normalizeVersionToken(hyphen[1]),
      lowerStrict: false,
      upperVer: normalizeVersionToken(hyphen[2]),
      upperStrict: false
    };
  }

  const norm = String(clause || '').replace(/(<=|>=|==|!=|<|>|=)\s+/g, '$1').trim();
  for (const tok of norm.split(/[\s,]+/).filter(Boolean)) {
    if (tok.startsWith('>=')) {
      lowerVer = tok.slice(2);
      lowerStrict = false;
    } else if (tok.startsWith('>')) {
      lowerVer = tok.slice(1);
      lowerStrict = true;
    } else if (tok.startsWith('<=')) {
      upperVer = tok.slice(2);
      upperStrict = false;
    } else if (tok.startsWith('<')) {
      upperVer = tok.slice(1);
      upperStrict = true;
    } else if (tok.includes('*') || tok.toLowerCase().includes('x')) {
      const parts = tok.split('.');
      const nums = [];
      for (const p of parts) {
        if (p === '*' || p.toLowerCase() === 'x') break;
        if (/^\d+$/.test(p)) nums.push(Number(p));
      }
      if (nums.length > 0) {
        const lo = [...nums];
        while (lo.length < 3) lo.push(0);
        const hi = [...nums];
        hi[hi.length - 1] += 1;
        while (hi.length < 3) hi.push(0);
        lowerVer = lo.join('.');
        lowerStrict = false;
        upperVer = hi.join('.');
        upperStrict = true;
      }
    }
  }
  return { lowerVer, lowerStrict, upperVer, upperStrict };
}

function intervalsOverlap(aLo, aLoStrict, aHi, aHiStrict, bLo, bLoStrict, bHi, bHiStrict) {
  if (aLo && bHi) {
    const cmp = compareVersions(aLo, bHi);
    if (cmp === null) return false;
    if (cmp > 0 || (cmp === 0 && (aLoStrict || bHiStrict))) return false;
  }
  if (bLo && aHi) {
    const cmp = compareVersions(bLo, aHi);
    if (cmp === null) return false;
    if (cmp > 0 || (cmp === 0 && (bLoStrict || aHiStrict))) return false;
  }
  return true;
}

function parseSpecConstraintBounds(versionSpec) {
  const rawTrimmed = String(versionSpec || '').trim();
  if (!rawTrimmed) return null;

  // Handle Maven bracket range syntax e.g. [6.1.0,6.1.12] or [6.1.0,6.1.13)
  const mavenBracket = /^([[([])\s*([^,\s]{0,64})\s*,\s*([^\]\)\s]{0,64})\s*([\]\)])$/.exec(rawTrimmed);
  if (mavenBracket) {
    const lo = mavenBracket[2] ? normalizeVersionToken(mavenBracket[2]) : null;
    const hi = mavenBracket[3] ? normalizeVersionToken(mavenBracket[3]) : null;
    if (!lo && !hi) return null;
    return {
      lowerVer: lo,
      lowerStrict: mavenBracket[1] === '(',
      upperVer: hi,
      upperStrict: mavenBracket[4] === ')'
    };
  }

  const clean = rawTrimmed.replace(/(<=|>=|===|==|~=|!=|<|>|=|\^|~)\s+/g, '$1');

  let lowerVer = null;
  let lowerStrict = false;
  let upperVer = null;
  let upperStrict = false;

  const tokens = clean.split(/[\s,]+/).filter(Boolean);
  for (const tok of tokens) {
    if (/^(?:==|=)?\d{1,5}(?:\.\d{1,5}){0,2}\.[x*]$/i.test(tok)) {
      const stripped = tok.replace(/^==?/, '');
      const nums = [];
      for (const seg of stripped.split('.')) {
        if (seg === '*' || seg.toLowerCase() === 'x') break;
        if (/^\d+$/.test(seg)) nums.push(Number(seg));
      }
      if (nums.length > 0) {
        const lo = [...nums];
        while (lo.length < 3) lo.push(0);
        const hi = [...nums];
        hi[hi.length - 1] += 1;
        while (hi.length < 3) hi.push(0);
        lowerVer = lo.join('.');
        lowerStrict = false;
        upperVer = hi.join('.');
        upperStrict = true;
      }
    } else if (/^\^/.test(tok)) {
      const base = normalizeVersionToken(tok.slice(1));
      const segs = base ? base.split('-')[0].split('.').map(Number) : [];
      if (segs.length < 1 || segs.some(n => !Number.isInteger(n))) return null;
      const major = segs[0] ?? 0;
      const minor = segs[1] ?? 0;
      const patch = segs[2] ?? 0;
      lowerVer = base;
      lowerStrict = false;
      upperVer = major > 0
        ? `${major + 1}.0.0`
        : (minor > 0 ? `0.${minor + 1}.0` : `0.0.${patch + 1}`);
      upperStrict = true;
    } else if (/^~=/.test(tok)) {
      const raw = tok.slice(2);
      const base = normalizeVersionToken(raw);
      const segs = raw.split('-')[0].split('.').map(Number);
      if (segs.length < 2 || segs.some(n => !Number.isInteger(n))) return null;
      lowerVer = base;
      lowerStrict = false;
      upperVer = segs.length >= 3 ? `${segs[0]}.${segs[1] + 1}.0` : `${segs[0] + 1}.0.0`;
      upperStrict = true;
    } else if (/^~/.test(tok)) {
      const raw = tok.slice(1);
      const base = normalizeVersionToken(raw);
      const segs = raw.split('-')[0].split('.').map(Number);
      if (segs.length < 1 || segs.some(n => !Number.isInteger(n))) return null;
      lowerVer = base;
      lowerStrict = false;
      upperVer = segs.length >= 2 ? `${segs[0]}.${segs[1] + 1}.0` : `${segs[0] + 1}.0.0`;
      upperStrict = true;
    } else if (tok.startsWith('>=')) {
      lowerVer = normalizeVersionToken(tok.slice(2));
      lowerStrict = false;
    } else if (tok.startsWith('>')) {
      lowerVer = normalizeVersionToken(tok.slice(1));
      lowerStrict = true;
    } else if (tok.startsWith('<=')) {
      upperVer = normalizeVersionToken(tok.slice(2));
      upperStrict = false;
    } else if (tok.startsWith('<')) {
      upperVer = normalizeVersionToken(tok.slice(1));
      upperStrict = true;
    }
  }

  if (!lowerVer && !upperVer) return null;
  if (lowerVer && upperVer) {
    const cmp = compareVersions(lowerVer, upperVer);
    if (cmp === null || cmp > 0 || (cmp === 0 && (lowerStrict || upperStrict))) {
      return null;
    }
  }
  return { lowerVer, lowerStrict, upperVer, upperStrict };
}

function isPackageAffectedByAdvisory(pkg, adv) {
  if (!pkg.version) return false;
  const branches = normalizeAffectedRangeBranches(adv.affectedRange, adv.fixedVersions);

  if (branches.length === 0) {
    if (Array.isArray(adv.fixedVersions) && adv.fixedVersions.length > 0) {
      const fallbackBranches = adv.fixedVersions.map(v => `< ${normalizeVersionToken(v)}`);
      return isVersionAffected(pkg.version, fallbackBranches);
    }
    return false;
  }

  if (pkg.exact) {
    return isVersionAffected(pkg.version, branches);
  }

  // Range specifier evaluation (`>=`, `^`, `~`, `~=`, `<`, etc.)
  const bounds = parseSpecConstraintBounds(pkg.versionSpec || pkg.rawSpec);
  if (!bounds) {
    return isVersionAffected(pkg.version, branches);
  }

  // Unbounded lower constraints like `Django>=5.2.20` evaluate against the declared floor version
  // to avoid falsely flagging future unrelated major branches.
  if (bounds.lowerVer && !bounds.upperVer) {
    return isVersionAffected(bounds.lowerVer, branches);
  }

  return branches.some(clause => {
    const advBounds = parseBranchIntervalBounds(clause);
    return intervalsOverlap(
      bounds.lowerVer,
      bounds.lowerStrict,
      bounds.upperVer,
      bounds.upperStrict,
      advBounds.lowerVer,
      advBounds.lowerStrict,
      advBounds.upperVer,
      advBounds.upperStrict
    );
  });
}

function resolveRequiredPrerequisites(adv) {
  const reqs = new Set();

  if (typeof adv.prerequisite === 'string' && adv.prerequisite.trim()) {
    reqs.add(adv.prerequisite.trim().toLowerCase());
  }
  if (Array.isArray(adv.prerequisites)) {
    for (const p of adv.prerequisites) {
      if (typeof p === 'string' && p.trim()) reqs.add(p.trim().toLowerCase());
    }
  }

  const cveId = String(adv.cveId || '').toUpperCase();
  const eco = String(adv.ecosystem || '').toLowerCase();

  if (DJANGO_GEODJANGO_CVES.has(cveId)) reqs.add('geodjango');
  if (DJANGO_ADMIN_CVES.has(cveId)) reqs.add('admin');
  if (DJANGO_ASGI_CVES.has(cveId)) reqs.add('asgi');
  if (DJANGO_CACHE_CVES.has(cveId)) reqs.add('cache');

  if (eco === 'django' && reqs.size === 0) {
    const text = `${adv.title || ''} ${adv.summary || ''}`.toLowerCase();
    if (/\b(?:geodjango|ogrgeometry|gdalraster|rasterfield|spatialreference)\b/.test(text)) {
      reqs.add('geodjango');
    }
  }

  if (cveId === 'CVE-2025-29927') reqs.add('middleware');
  if (cveId === 'CVE-2025-22235') reqs.add('springActuatorExposed');

  return Array.from(reqs);
}

function normalizeInventories(inventory) {
  const mergedFeatureFlags = {
    repoScanned: false,
    geodjango: false,
    debug: false,
    admin: false,
    asgi: false,
    cache: false,
    nextjsConfig: false,
    nextjsMiddleware: false,
    middleware: false,
    springActuatorExposed: false,
    springActuatorExposureInclude: null,
    scannedConfigFiles: [],
    evidence: []
  };

  const rawPackages = [];

  const absorbInventory = (inv) => {
    if (!inv) return;
    if (Array.isArray(inv)) {
      for (const item of inv) {
        if (item && typeof item === 'object' && Array.isArray(item.packages)) {
          absorbInventory(item);
        } else if (item && typeof item === 'object' && item.name) {
          rawPackages.push(item);
        }
      }
      return;
    }

    if (typeof inv !== 'object') {
      throw new CorrelatorError('Invalid inventory input passed to correlateCodeWithDast', 400);
    }

    if (inv.repo) absorbInventory(inv.repo);
    if (inv.sbom) absorbInventory(inv.sbom);
    if (Array.isArray(inv.inventories)) absorbInventory(inv.inventories);

    if (Array.isArray(inv.packages)) {
      for (const p of inv.packages) {
        if (p && typeof p === 'object' && p.name) {
          rawPackages.push(p);
        }
      }
    }

    if (inv.featureFlags && typeof inv.featureFlags === 'object') {
      const ff = inv.featureFlags;
      if (ff.repoScanned) mergedFeatureFlags.repoScanned = true;
      for (const boolFlag of [
        'geodjango',
        'debug',
        'admin',
        'asgi',
        'cache',
        'nextjsConfig',
        'nextjsMiddleware',
        'middleware',
        'springActuatorExposed'
      ]) {
        if (ff[boolFlag]) mergedFeatureFlags[boolFlag] = true;
      }
      if (ff.springActuatorExposureInclude && !mergedFeatureFlags.springActuatorExposureInclude) {
        mergedFeatureFlags.springActuatorExposureInclude = String(ff.springActuatorExposureInclude);
      }
      if (Array.isArray(ff.scannedConfigFiles)) {
        for (const f of ff.scannedConfigFiles) {
          if (typeof f === 'string' && !mergedFeatureFlags.scannedConfigFiles.includes(f)) {
            mergedFeatureFlags.scannedConfigFiles.push(f);
          }
        }
      }
      if (Array.isArray(ff.evidence)) {
        mergedFeatureFlags.evidence.push(...ff.evidence);
      }
    }
  };

  absorbInventory(inventory);

  // Deduplicate merged packages, preferring exact pins over range constraints
  const byKey = new Map();
  for (const rawPkg of rawPackages) {
    const eco = getEcosystemFamily(rawPkg.ecosystem || 'general');
    const normName = normalizePackageName(rawPkg.name, eco);
    if (!normName) continue;
    const normVer = rawPkg.version ? normalizeVersionToken(rawPkg.version) : null;
    const exact = Boolean(rawPkg.exact && normVer);
    const inferred = inferEcosystemFromMetadata({
      packageNames: [normName],
      packageEcosystems: [rawPkg.purlType || eco]
    });

    const normalizedPkg = {
      name: normName,
      ecosystem: eco,
      scannerEcosystem: rawPkg.scannerEcosystem || inferred.ecosystem,
      purlType: rawPkg.purlType || null,
      version: normVer,
      exact,
      versionSpec: rawPkg.versionSpec || null,
      purl: rawPkg.purl || null,
      sourceFile: rawPkg.sourceFile || 'unknown',
      rawSpec: rawPkg.rawSpec || (normVer ? `${normName}@${normVer}` : normName)
    };

    const key = `${eco}::${normName}::${normVer || '*'}::${exact}`;
    if (!byKey.has(key)) {
      byKey.set(key, normalizedPkg);
    }
  }

  // If an exact package exists in the same repo project dir (or from CycloneDX SBOM),
  // drop unpinned range entries for that same package in that scope.
  const exactScopedPkgNames = new Set();
  const exactSbomPkgNames = new Set();
  for (const pkg of byKey.values()) {
    if (!pkg.exact) continue;
    if (pkg.sourceFile === 'cyclonedx-sbom') {
      exactSbomPkgNames.add(`${pkg.ecosystem}::${pkg.name}`);
    } else {
      const dirScope = path.posix.dirname(pkg.sourceFile || '.');
      exactScopedPkgNames.add(`${dirScope}::${pkg.ecosystem}::${pkg.name}`);
    }
  }

  const packages = [];
  for (const pkg of byKey.values()) {
    if (!pkg.exact) {
      const dirScope = path.posix.dirname(pkg.sourceFile || '.');
      if (
        exactSbomPkgNames.has(`${pkg.ecosystem}::${pkg.name}`) ||
        exactScopedPkgNames.has(`${dirScope}::${pkg.ecosystem}::${pkg.name}`)
      ) {
        continue;
      }
    }
    packages.push(pkg);
  }

  return { packages, featureFlags: mergedFeatureFlags };
}

function normalizeDastSignals(dastFindings, options = {}) {
  const detectedStacks = new Set();
  const discoveredRoutes = [];
  const exposedEndpoints = [];
  const dastConfirmedCves = new Set();
  let target = null;

  const addStackToken = (token) => {
    if (!token) return;
    const raw = typeof token === 'object'
      ? String(token.id || token.key || token.name || token.tech || '')
      : String(token);
    const clean = raw.trim().toLowerCase();
    if (!clean) return;
    const aliased = ECOSYSTEM_ALIASES[clean] || clean;
    detectedStacks.add(aliased);
    const family = getEcosystemFamily(aliased);
    if (family) detectedStacks.add(family);
  };

  const addRouteList = (arr, targetArr) => {
    if (!Array.isArray(arr)) return;
    for (const item of arr) {
      if (typeof item === 'string' && item.trim()) {
        targetArr.push(item.trim());
      } else if (item && typeof item === 'object') {
        const val = item.path || item.url || item.endpoint || item.route;
        if (typeof val === 'string' && val.trim()) {
          targetArr.push(val.trim());
        }
      }
    }
  };

  const absorbContext = (ctx) => {
    if (!ctx || typeof ctx !== 'object') return;
    if (typeof ctx.target === 'string' && ctx.target.trim()) {
      target = ctx.target.trim();
    }
    if (Array.isArray(ctx.detectedStacks)) {
      for (const s of ctx.detectedStacks) addStackToken(s);
    }
    if (Array.isArray(ctx.stacks)) {
      for (const s of ctx.stacks) addStackToken(s);
    }
    addRouteList(ctx.discoveredRoutes, discoveredRoutes);
    addRouteList(ctx.exposedEndpoints, exposedEndpoints);
  };

  let findingsList = [];
  if (Array.isArray(dastFindings)) {
    findingsList = dastFindings;
  } else if (dastFindings && typeof dastFindings === 'object') {
    absorbContext(dastFindings.dastContext || dastFindings);
    if (Array.isArray(dastFindings.findings)) findingsList = dastFindings.findings;
    else if (Array.isArray(dastFindings.results)) findingsList = dastFindings.results;
  }

  absorbContext(options.dastContext);
  absorbContext(options);

  for (const finding of findingsList) {
    if (!finding || typeof finding !== 'object') continue;
    if (finding.dastContext) absorbContext(finding.dastContext);
    if (typeof finding.target === 'string' && finding.target.trim() && !target) {
      target = finding.target.trim();
    }
    if (Array.isArray(finding.detectedStacks)) {
      for (const s of finding.detectedStacks) addStackToken(s);
    }
    addRouteList(finding.discoveredRoutes, discoveredRoutes);
    addRouteList(finding.exposedEndpoints, exposedEndpoints);

    const status = String(finding.status || '').toUpperCase();
    const isHit = status === 'VULNERABLE' || status === 'SUSPICIOUS';

    if (isHit) {
      if (Array.isArray(finding.cveIds)) {
        for (const id of finding.cveIds) {
          if (typeof id === 'string' && id.trim()) dastConfirmedCves.add(id.trim().toUpperCase());
        }
      }
      for (const field of [finding.cveId, finding.cve]) {
        if (typeof field === 'string' && field.trim()) {
          dastConfirmedCves.add(field.trim().toUpperCase());
        }
      }
      if (Array.isArray(finding.subFindings)) {
        for (const sf of finding.subFindings) {
          if (sf && typeof sf === 'object') {
            const cve = sf.cve || sf.cveId;
            if (typeof cve === 'string' && cve.trim()) dastConfirmedCves.add(cve.trim().toUpperCase());
          }
        }
      }
      if (Array.isArray(finding.tags)) {
        for (const t of finding.tags) addStackToken(t);
      }
      if (typeof finding.ecosystem === 'string') {
        addStackToken(finding.ecosystem);
      }
    }

    const endpoint = finding.endpoint || finding.url;
    if (typeof endpoint === 'string' && endpoint.trim() && isHit) {
      exposedEndpoints.push(endpoint.trim());
    }
  }

  const allRoutes = Array.from(new Set([...discoveredRoutes, ...exposedEndpoints]));

  // Derive runtime stack/route signals from discovered routes & exposed endpoints
  const routeRuntimeFlags = {
    admin: allRoutes.some(r => /\/admin(?:\/|$)/i.test(r)),
    geodjango: allRoutes.some(r => /\/(?:gis|geodjango|raster|spatial|geojson)(?:\/|$)/i.test(r)),
    springActuatorExposed: allRoutes.some(r => /\/actuator(?:\/|$)/i.test(r)),
    middleware: false
  };

  if (allRoutes.some(r => /\/_next(?:\/|$)/i.test(r))) {
    addStackToken('nextjs');
  }
  if (allRoutes.some(r => /\/_ignition(?:\/|$)/i.test(r) || /\/livewire(?:\/|$)/i.test(r))) {
    addStackToken('laravel');
  }
  if (allRoutes.some(r => /\/actuator(?:\/|$)/i.test(r))) {
    addStackToken('spring');
  }

  return {
    target,
    detectedStacks,
    discoveredRoutes: Array.from(new Set(discoveredRoutes)),
    exposedEndpoints: Array.from(new Set(exposedEndpoints)),
    allRoutes,
    dastConfirmedCves,
    routeRuntimeFlags
  };
}

function getMergedAdvisories(extraAdvisories = []) {
  const byCveId = new Map();
  for (const adv of KNOWN_CVE_ADVISORIES) {
    byCveId.set(adv.cveId, adv);
  }
  if (Array.isArray(extraAdvisories)) {
    for (const raw of extraAdvisories) {
      if (!raw || typeof raw !== 'object') continue;
      const normalized = normalizeAdvisoryRecord(raw, { strict: false });
      const merged = {
        ...normalized,
        ...(raw.prerequisite !== undefined ? { prerequisite: raw.prerequisite } : {}),
        ...(raw.prerequisites !== undefined ? { prerequisites: raw.prerequisites } : {})
      };
      byCveId.set(merged.cveId, merged);
    }
  }
  return Array.from(byCveId.values());
}

/**
 * Correlates code/SBOM package inventory and repository configuration feature flags against
 * DAST scan findings and runtime stack/route context to produce reachability-tiered CVE intelligence.
 *
 * @param {object | Array} inventory
 * @param {Array<object> | object} [dastFindings=[]]
 * @param {{
 *   dastContext?: {
 *     target?: string,
 *     detectedStacks?: Array<string | object>,
 *     discoveredRoutes?: string[],
 *     exposedEndpoints?: string[]
 *   },
 *   extraAdvisories?: Array<object>
 * }} [options={}]
 * @returns {{
 *   summary: {
 *     totalPackages: number,
 *     matchedCves: number,
 *     reachableConfirmed: number,
 *     installedExposed: number,
 *     installedUnverifiedExposure: number,
 *     potentialRange: number,
 *     suppressedByMissingPrereq: number,
 *     hiddenBannerDetections: number
 *   },
 *   findings: Array<object>,
 *   inventorySummary: object
 * }}
 */
export function correlateCodeWithDast(inventory, dastFindings = [], options = {}) {
  const { packages, featureFlags } = normalizeInventories(inventory);
  const dast = normalizeDastSignals(dastFindings, options);
  const advisories = getMergedAdvisories(options.extraAdvisories);

  const findings = [];
  const seenFindings = new Set();

  let reachableConfirmed = 0;
  let installedExposed = 0;
  let installedUnverifiedExposure = 0;
  let potentialRange = 0;
  let suppressedByMissingPrereq = 0;
  let hiddenBannerDetections = 0;

  for (const pkg of packages) {
    for (const adv of advisories) {
      if (!packageMatchesAdvisory(pkg, adv)) continue;
      if (!isPackageAffectedByAdvisory(pkg, adv)) continue;

      const findingKey = `${adv.cveId}::${pkg.name}::${pkg.version || '*'}`;
      if (seenFindings.has(findingKey)) continue;
      seenFindings.add(findingKey);

      const requiredPrerequisites = resolveRequiredPrerequisites(adv);
      const observedPrerequisites = [];
      const missingPrerequisites = [];

      for (const req of requiredPrerequisites) {
        const observedInRepo = Boolean(featureFlags[req]);
        const observedInRoute = Boolean(dast.routeRuntimeFlags[req]);
        if (observedInRepo || observedInRoute) {
          observedPrerequisites.push(req);
        } else {
          missingPrerequisites.push(req);
        }
      }

      const dastConfirmedCve = dast.dastConfirmedCves.has(adv.cveId);
      const advEco = String(adv.ecosystem || '').toLowerCase();
      const pkgFramework = String(pkg.scannerEcosystem || '').toLowerCase();
      const pkgFamily = String(pkg.ecosystem || '').toLowerCase();

      const matchedStacks = [];
      if (dast.detectedStacks.has(advEco)) matchedStacks.push(advEco);
      if (FRAMEWORK_KEYWORDS.has(pkgFramework) && dast.detectedStacks.has(pkgFramework) && !matchedStacks.includes(pkgFramework)) {
        matchedStacks.push(pkgFramework);
      }
      if (dast.detectedStacks.has(pkgFamily) && !matchedStacks.includes(pkgFamily)) {
        matchedStacks.push(pkgFamily);
      }

      const exactFrameworkConfirmed =
        (FRAMEWORK_KEYWORDS.has(advEco) && dast.detectedStacks.has(advEco)) ||
        (FRAMEWORK_KEYWORDS.has(pkgFramework) && dast.detectedStacks.has(pkgFramework));
      const broadEcosystemConfirmed = matchedStacks.length > 0;

      const matchedRoutes = dast.allRoutes.filter(r => {
        const lower = r.toLowerCase();
        if (requiredPrerequisites.includes('admin') && /\/admin(?:\/|$)/.test(lower)) return true;
        if (requiredPrerequisites.includes('geodjango') && /\/(?:gis|geodjango|raster|spatial|geojson)(?:\/|$)/.test(lower)) return true;
        if (requiredPrerequisites.includes('springActuatorExposed') && /\/actuator(?:\/|$)/.test(lower)) return true;
        if (advEco === 'nextjs' && /\/_next(?:\/|$)/.test(lower)) return true;
        if (advEco === 'laravel' && /\/(?:_ignition|livewire)(?:\/|$)/.test(lower)) return true;
        return false;
      });

      let reachabilityTier;
      let reachabilityScore;
      let reachabilityReason;
      let downgradedByMissingPrereq = false;
      let hiddenBannerDetection = false;

      if (!pkg.exact) {
        reachabilityTier = 'POTENTIAL_RANGE';
        reachabilityScore = 50;
        potentialRange++;
        reachabilityReason = `Unpinned range specifier "${pkg.rawSpec}" overlaps affected range ${adv.affectedRange}; lock or pin version to confirm exact exposure.`;
      } else if (missingPrerequisites.length > 0 && !dastConfirmedCve) {
        reachabilityTier = 'INSTALLED_UNVERIFIED_EXPOSURE';
        reachabilityScore = 65;
        installedUnverifiedExposure++;
        downgradedByMissingPrereq = true;
        suppressedByMissingPrereq++;
        const prereqList = missingPrerequisites.join(', ');
        reachabilityReason = featureFlags.repoScanned
          ? `Downgraded: exact vulnerable ${pkg.name}@${pkg.version} found, but required prerequisite (${prereqList}) was not enabled in scanned repository configuration.`
          : `Downgraded: exact vulnerable ${pkg.name}@${pkg.version} found in SBOM, but required prerequisite (${prereqList}) could not be verified without repository config.`;
      } else if (dastConfirmedCve) {
        reachabilityTier = 'REACHABLE_CONFIRMED';
        reachabilityScore = 95;
        reachableConfirmed++;
        reachabilityReason = `Confirmed by both exact package ${pkg.name}@${pkg.version} and live DAST finding for ${adv.cveId}.`;
      } else if (exactFrameworkConfirmed || (matchedRoutes.length > 0 && missingPrerequisites.length === 0)) {
        reachabilityTier = 'REACHABLE_CONFIRMED';
        reachabilityScore = 95;
        reachableConfirmed++;
        hiddenBannerDetection = true;
        hiddenBannerDetections++;
        const prereqNote = observedPrerequisites.length > 0
          ? ` with prerequisite feature(s) [${observedPrerequisites.join(', ')}] observed`
          : '';
        const routeNote = matchedRoutes.length > 0
          ? ` and live route signal (${matchedRoutes[0]})`
          : '';
        reachabilityReason = `Elevated via gray-box correlation: exact vulnerable ${pkg.name}@${pkg.version}${prereqNote} on live ${matchedStacks.join('/')} target${routeNote} despite hidden/suppressed version banner.`;
      } else if (broadEcosystemConfirmed) {
        reachabilityTier = 'INSTALLED_EXPOSED';
        reachabilityScore = 85;
        installedExposed++;
        hiddenBannerDetection = true;
        hiddenBannerDetections++;
        reachabilityReason = `Exact vulnerable ${pkg.name}@${pkg.version} matches live target ecosystem (${matchedStacks.join('/')}) without explicit banner disclosure.`;
      } else {
        reachabilityTier = 'INSTALLED_UNVERIFIED_EXPOSURE';
        reachabilityScore = 65;
        installedUnverifiedExposure++;
        reachabilityReason = `Exact vulnerable ${pkg.name}@${pkg.version} present in code/SBOM, but no matching live DAST stack or runtime exposure signal was observed.`;
      }

      findings.push({
        cveId: adv.cveId,
        title: adv.title,
        summary: adv.summary,
        severity: adv.severity,
        cvssScore: adv.cvssScore,
        cwe: adv.cwe,
        owasp: adv.owasp,
        kev: Boolean(adv.kev),
        ecosystem: adv.ecosystem,
        package: pkg.name,
        installedVersion: pkg.version,
        exact: pkg.exact,
        sourceFile: pkg.sourceFile,
        rawSpec: pkg.rawSpec,
        purl: pkg.purl || null,
        affectedRange: adv.affectedRange,
        fixedVersions: [...(adv.fixedVersions || [])],
        references: [...(adv.references || [])],
        reachabilityTier,
        reachabilityScore,
        reachabilityReason,
        requiredPrerequisites,
        observedPrerequisites,
        missingPrerequisites,
        downgradedByMissingPrereq,
        hiddenBannerDetection,
        dastConfirmedCve,
        dastMatchedStacks: matchedStacks,
        dastMatchedRoutes: matchedRoutes
      });
    }
  }

  findings.sort((a, b) =>
    (b.reachabilityScore - a.reachabilityScore) ||
    ((b.cvssScore || 0) - (a.cvssScore || 0)) ||
    a.cveId.localeCompare(b.cveId) ||
    a.package.localeCompare(b.package)
  );

  const exactPackagesCount = packages.filter(p => p.exact).length;
  const ecosystems = Array.from(new Set(packages.map(p => p.ecosystem))).sort();
  const sources = Array.from(new Set(packages.map(p => p.sourceFile))).sort();

  return {
    summary: {
      totalPackages: packages.length,
      matchedCves: findings.length,
      reachableConfirmed,
      installedExposed,
      installedUnverifiedExposure,
      potentialRange,
      suppressedByMissingPrereq,
      hiddenBannerDetections
    },
    findings,
    inventorySummary: {
      totalPackages: packages.length,
      exactPackages: exactPackagesCount,
      rangePackages: packages.length - exactPackagesCount,
      ecosystems,
      sources,
      target: dast.target,
      detectedStacks: Array.from(dast.detectedStacks).sort(),
      featureFlags
    }
  };
}
