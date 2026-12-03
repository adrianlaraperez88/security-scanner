import fs   from 'fs';
import path  from 'path';
import { groupFindings } from './html-report.js';
import { calculateRisk } from './severity.js';

const HISTORY_DIR = '.secscan-history';

const NON_SCAN_HISTORY_FILES = new Set([
  'advisory-cache.json',
  'auth-sequences.json',
  'system-variables.json',
  'target-systems.json',
  'cve-db-sync.json',
  'tenant-ownership.json'
]);

function safeHostname(target) {
  try {
    return new URL(target).hostname.replace(/[^a-z0-9.-]/gi, '_');
  } catch {
    return 'unknown';
  }
}

function resolveHistoryDir(historyDir = null) {
  return typeof historyDir === 'string' && historyDir.trim()
    ? path.resolve(historyDir.trim())
    : path.join(process.cwd(), HISTORY_DIR);
}

function normalizeHistoryOptions(optionsOrTenantId = {}) {
  if (typeof optionsOrTenantId === 'string') {
    const trimmed = optionsOrTenantId.trim();
    return {
      tenantId: trimmed || null,
      authEnabled: false,
      historyDir: null
    };
  }
  const opts = optionsOrTenantId && typeof optionsOrTenantId === 'object' ? optionsOrTenantId : {};
  const tenantId = typeof opts.tenantId === 'string' && opts.tenantId.trim() ? opts.tenantId.trim() : null;
  const historyDir = typeof opts.historyDir === 'string' && opts.historyDir.trim() ? opts.historyDir.trim() : null;
  return {
    tenantId,
    authEnabled: Boolean(opts.authEnabled),
    historyDir
  };
}

function historyPath(target, timestamp) {
  const dir  = path.join(process.cwd(), HISTORY_DIR);
  const ts   = timestamp.replace(/[:.]/g, '-').replace('T', '_').slice(0, 19);
  const host = safeHostname(target);
  return path.join(dir, `${ts}_${host}.json`);
}

// ── Save ───────────────────────────────────────────────────────────────────────
export function saveHistory(targets, results, risk, stacks = null, optionsOrTenantId = {}) {
  const { tenantId, historyDir } = normalizeHistoryOptions(optionsOrTenantId);
  const dir = resolveHistoryDir(historyDir);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

  const timestamp = new Date().toISOString();
  const record    = {
    ...(tenantId ? { tenantId } : {}),
    timestamp,
    targets,
    risk,
    results,
    ...(stacks ? { stacks } : {})
  };

  // One file per unique target hostname group
  const key       = targets.map(safeHostname).join('_');
  const ts        = timestamp.replace(/[:.]/g, '-').replace('T', '_').slice(0, 19);
  let filePath    = path.join(dir, `${ts}_${key}.json`);
  if (fs.existsSync(filePath)) {
    const ms = timestamp.slice(20, 23).padEnd(3, '0');
    filePath = path.join(dir, `${ts}-${ms}_${key}.json`);
  }

  fs.writeFileSync(filePath, JSON.stringify(record, null, 2));
  return filePath;
}

// ── Load last scan for given targets ─────────────────────────────────────────
export function loadLastHistory(targets, options = {}) {
  const { tenantId, authEnabled, historyDir } = normalizeHistoryOptions(options);
  if (authEnabled && !tenantId) return null;

  const dir = resolveHistoryDir(historyDir);
  if (!fs.existsSync(dir)) return null;

  const key   = targets.map(safeHostname).join('_');
  const files = fs.readdirSync(dir)
    .filter(f => f.endsWith(`_${key}.json`) && f.endsWith('.json') && !NON_SCAN_HISTORY_FILES.has(f))
    .sort()
    .reverse();

  for (const file of files) {
    try {
      const raw = fs.readFileSync(path.join(dir, file), 'utf8');
      const record = JSON.parse(raw);
      if (!record || typeof record !== 'object' || Array.isArray(record)) continue;
      if (authEnabled && (record.tenantId || 'default') !== tenantId) continue;
      return record;
    } catch {
      // Try earlier file
    }
  }
  return null;
}

// ── List scan history (newest first) ─────────────────────────────────────────
export function listHistory(options = {}) {
  const { tenantId, authEnabled, historyDir } = normalizeHistoryOptions(options);
  if (authEnabled && !tenantId) return [];

  const dir = resolveHistoryDir(historyDir);
  if (!fs.existsSync(dir)) return [];

  try {
    const files = fs.readdirSync(dir)
      .filter(f => f.endsWith('.json') && !NON_SCAN_HISTORY_FILES.has(f));
    const list = [];

    for (const file of files) {
      try {
        const filePath = path.join(dir, file);
        const raw = fs.readFileSync(filePath, 'utf8');
        const record = JSON.parse(raw);
        if (!record || typeof record !== 'object' || Array.isArray(record)) continue;
        if (authEnabled && (record.tenantId || 'default') !== tenantId) continue;

        const results = Array.isArray(record.results) ? record.results : [];
        const grouped = groupFindings(results);

        const vulnerable = grouped.filter(r => r.status === 'VULNERABLE').length;
        const suspicious = grouped.filter(r => r.status === 'SUSPICIOUS').length;
        const normalizedRisk = results.length > 0 ? calculateRisk(results) : (record.risk || null);

        list.push({
          id: file,
          ...(authEnabled ? { tenantId: record.tenantId || 'default' } : {}),
          timestamp: record.timestamp || file.slice(0, 19).replace(/_/g, 'T'),
          targets: Array.isArray(record.targets) ? record.targets : [],
          risk: normalizedRisk,
          count: grouped.length,
          vulnerable,
          suspicious
        });
      } catch {
        // Skip unparseable files
      }
    }

    list.sort((a, b) => {
      const timeA = new Date(a.timestamp).getTime() || 0;
      const timeB = new Date(b.timestamp).getTime() || 0;
      if (timeB !== timeA) return timeB - timeA;
      return b.id.localeCompare(a.id);
    });

    return list;
  } catch {
    return [];
  }
}

// ── Load scan history by ID ──────────────────────────────────────────────────
export function loadHistoryById(id, options = {}) {
  if (typeof id !== 'string' || !/^[a-zA-Z0-9._-]+\.json$/.test(id) || NON_SCAN_HISTORY_FILES.has(id)) {
    return null;
  }
  const { tenantId, authEnabled, historyDir } = normalizeHistoryOptions(options);
  if (authEnabled && !tenantId) {
    return null;
  }

  const dir = resolveHistoryDir(historyDir);
  const resolvedDir = path.resolve(dir);
  const resolvedPath = path.resolve(dir, id);

  if (!resolvedPath.startsWith(resolvedDir + path.sep)) {
    return null;
  }

  if (!fs.existsSync(resolvedPath)) {
    return null;
  }

  try {
    const raw = fs.readFileSync(resolvedPath, 'utf8');
    const record = JSON.parse(raw);
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      return null;
    }
    if (authEnabled && (record.tenantId || 'default') !== tenantId) {
      return null;
    }
    if (Array.isArray(record.results) && record.results.length > 0) {
      record.risk = calculateRisk(record.results);
    }
    return record;
  } catch {
    return null;
  }
}

// ── Diff two result sets ──────────────────────────────────────────────────────
export function diffScans(previous, current) {
  const prevMap = new Map(
    previous.results.map(r => [`${r.target}::${r.name}`, r])
  );
  const currMap = new Map(
    current.map(r => [`${r.target}::${r.name}`, r])
  );

  const newFindings     = [];
  const fixedFindings   = [];
  const changedFindings = [];
  const unchanged       = [];

  // Check current against previous
  for (const [key, curr] of currMap) {
    const prev = prevMap.get(key);
    if (!prev) {
      if (curr.status !== 'SAFE' && curr.status !== 'ERROR') {
        newFindings.push(curr);          // brand-new finding
      }
      continue;
    }

    if (prev.status !== curr.status || prev.severity !== curr.severity) {
      if (curr.status === 'SAFE' && prev.status !== 'SAFE') {
        fixedFindings.push({ prev, curr });
      } else {
        changedFindings.push({ prev, curr });
      }
    } else {
      unchanged.push(curr);
    }
  }

  // Checks that existed before but are gone now
  for (const [key, prev] of prevMap) {
    if (!currMap.has(key) && prev.status !== 'SAFE') {
      fixedFindings.push({ prev, curr: null });
    }
  }

  return { newFindings, fixedFindings, changedFindings, unchanged, previous };
}
