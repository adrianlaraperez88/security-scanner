import { mapCweToCompliance } from './compliance-proof.js';
import { calculateRisk } from './severity.js';
import { escapeHtml } from './html-report.js';
import { fingerprintFinding } from './ci-gate.js';
import {
  isSuppressionActive,
  normalizeTriageLookupMap,
  matchFindingTriage
} from './findings-triage.js';

const DEFAULT_SLA_DAYS = Object.freeze({
  CRITICAL: 3,
  HIGH: 7,
  MEDIUM: 30,
  LOW: 90
});

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, NONE: 0 };
const COMPLIANCE_PENALTY = { CRITICAL: 20, HIGH: 12, MEDIUM: 6, LOW: 2 };

const FRAMEWORKS = [
  { key: 'pciDss4', label: 'PCI-DSS v4.0' },
  { key: 'iso27001', label: 'ISO 27001:2022' },
  { key: 'soc2', label: 'SOC 2' },
  { key: 'hipaa', label: 'HIPAA' },
  { key: 'nist80053', label: 'NIST SP 800-53' }
];

function parseTimeMs(ts, fallbackMs = 0) {
  if (typeof ts === 'number' && Number.isFinite(ts)) return ts;
  if (typeof ts === 'string' && ts.trim()) {
    const parsed = Date.parse(ts);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallbackMs;
}

function normalizeSeverity(sev) {
  const s = String(sev || 'LOW').toUpperCase().trim();
  return SEVERITIES.includes(s) ? s : 'LOW';
}

function normalizeStatus(status) {
  return String(status || 'ERROR').toUpperCase().trim();
}

function isActiveStatus(status) {
  return status === 'VULNERABLE' || status === 'SUSPICIOUS';
}

function buildFindingKey(finding, fallbackTarget = '') {
  const target = String(finding?.target || fallbackTarget || 'default').trim().toLowerCase();
  const checkKey = String(finding?.checkId || finding?.name || finding?.title || 'unknown')
    .trim()
    .toLowerCase();
  return `${target}::${checkKey}`;
}

function extractEcosystemsFromScan(scan) {
  const names = new Set();
  const stacks = scan?.stacks;
  if (Array.isArray(stacks)) {
    for (const item of stacks) {
      if (typeof item === 'string' && item.trim()) names.add(item.trim());
      else if (item && typeof item === 'object' && (item.name || item.stack || item.ecosystem)) {
        names.add(String(item.name || item.stack || item.ecosystem).trim());
      }
    }
  } else if (stacks && typeof stacks === 'object') {
    for (const [k, v] of Object.entries(stacks)) {
      if (v) names.add(String(k).trim());
    }
  }
  return Array.from(names);
}

function inferFindingEcosystem(finding, scanEcosystems = []) {
  const explicit = finding?.ecosystem || finding?.stack || finding?.technology;
  if (typeof explicit === 'string' && explicit.trim()) {
    return explicit.trim();
  }

  const checkId = String(finding?.checkId || finding?.name || '').toLowerCase();
  if (checkId.includes('node') || checkId.includes('express')) return 'Node.js / Express';
  if (checkId.includes('nextjs') || checkId.includes('react')) return 'Next.js / React';
  if (checkId.includes('laravel') || checkId.includes('php')) return 'PHP / Laravel';
  if (checkId.includes('apache')) return 'Apache HTTPd';
  if (checkId.includes('nginx')) return 'Nginx';
  if (checkId.includes('graphql')) return 'GraphQL';
  if (checkId.includes('jwt') || checkId.includes('oauth')) return 'Auth / Identity';
  if (checkId.includes('ssl') || checkId.includes('tls')) return 'TLS / PKI';
  if (scanEcosystems.length > 0) return scanEcosystems[0];
  return 'Web / API';
}

function extractCves(finding) {
  const out = new Set();
  if (Array.isArray(finding?.cveIds)) {
    for (const id of finding.cveIds) {
      if (typeof id === 'string' && id.trim()) out.add(id.trim().toUpperCase());
    }
  }
  if (typeof finding?.cve === 'string' && finding.cve.trim()) {
    out.add(finding.cve.trim().toUpperCase());
  }
  return Array.from(out);
}

function lookupFindingTriage(finding, fallbackTarget, triageMap, triageNowMs) {
  if (!(triageMap instanceof Map) || triageMap.size === 0 || !finding || typeof finding !== 'object') {
    return null;
  }
  const candidate = !finding.target && !finding.url && fallbackTarget
    ? { ...finding, target: fallbackTarget }
    : finding;
  let extraFp = null;
  try {
    extraFp = fingerprintFinding(candidate);
  } catch {
    extraFp = null;
  }
  return matchFindingTriage(candidate, triageMap, {
    ...(triageNowMs !== undefined ? { nowMs: triageNowMs } : {}),
    extraFingerprints: extraFp ? [extraFp] : []
  });
}

function isTriageStatusActive(matchedTriage, targetStatus, triageNowMs) {
  if (!matchedTriage || matchedTriage.status !== targetStatus) return false;
  return isSuppressionActive(matchedTriage, triageNowMs ?? Date.now());
}

/**
 * Computes executive trend, MTTR, SLA breach, compliance readiness,
 * ecosystem, and recurring check analytics from scan history records.
 *
 * @param {Array<object>} [scanHistory=[]]
 * @param {object} [options={}]
 * @returns {object}
 */
export function computeExecutiveMetrics(scanHistory = [], options = {}) {
  const slaDays = {
    CRITICAL: Number(options?.slaDays?.CRITICAL ?? DEFAULT_SLA_DAYS.CRITICAL),
    HIGH: Number(options?.slaDays?.HIGH ?? DEFAULT_SLA_DAYS.HIGH),
    MEDIUM: Number(options?.slaDays?.MEDIUM ?? DEFAULT_SLA_DAYS.MEDIUM),
    LOW: Number(options?.slaDays?.LOW ?? DEFAULT_SLA_DAYS.LOW)
  };

  let triageNowMs;
  if (options.nowMs !== undefined && options.nowMs !== null && Number.isFinite(Number(options.nowMs))) {
    triageNowMs = Number(options.nowMs);
  } else if (options.now !== undefined && options.now !== null) {
    triageNowMs = parseTimeMs(options.now, Date.now());
  }

  const triageMap = options.triageRecords
    ? normalizeTriageLookupMap(options.triageRecords, {
        ...(options.tenantId !== undefined && options.tenantId !== null ? { tenantId: options.tenantId } : {}),
        ...(triageNowMs !== undefined ? { nowMs: triageNowMs } : {})
      })
    : new Map();

  const validScans = (Array.isArray(scanHistory) ? scanHistory : [])
    .filter(s => s && typeof s === 'object')
    .map((s, idx) => ({
      scan: s,
      idx,
      timeMs: parseTimeMs(s.timestamp, idx * 1000)
    }))
    .sort((a, b) => (a.timeMs !== b.timeMs ? a.timeMs - b.timeMs : a.idx - b.idx));

  const targetSet = new Set();
  const trendSeries = [];
  const openTrackers = new Map();
  const falsePositiveOpen = new Map();
  const resolvedRecords = [];
  const checkStats = new Map();

  for (const { scan, timeMs } of validScans) {
    const timestamp = typeof scan.timestamp === 'string' && scan.timestamp
      ? scan.timestamp
      : new Date(timeMs).toISOString();
    const scanTargets = new Set();
    let hasExplicitScanTargets = false;
    if (Array.isArray(scan.targets)) {
      for (const t of scan.targets) {
        if (typeof t === 'string' && t.trim()) {
          const clean = t.trim();
          targetSet.add(clean);
          scanTargets.add(clean.toLowerCase());
          hasExplicitScanTargets = true;
        }
      }
    }

    const results = Array.isArray(scan.results) ? scan.results : [];
    const fallbackTarget = Array.isArray(scan.targets) && scan.targets[0] ? String(scan.targets[0]) : '';
    const scanEcosystems = extractEcosystemsFromScan(scan);
    const seenInScan = new Map();
    const seenFalsePositivesInScan = new Set();
    const effectiveResults = [];

    let vulnerableCount = 0;
    let suspiciousCount = 0;

    for (const f of results) {
      if (!f || typeof f !== 'object') continue;
      if (typeof f.target === 'string' && f.target.trim()) {
        const ft = f.target.trim();
        if (!hasExplicitScanTargets) {
          targetSet.add(ft);
        }
        scanTargets.add(ft.toLowerCase());
      }

      const status = normalizeStatus(f.status);
      const key = buildFindingKey(f, fallbackTarget);
      const matchedTriage = lookupFindingTriage(f, fallbackTarget, triageMap, triageNowMs);
      const isFalsePositive = isTriageStatusActive(matchedTriage, 'false_positive', triageNowMs);
      const isAcceptedRisk = isTriageStatusActive(matchedTriage, 'accepted_risk', triageNowMs);

      if (isFalsePositive) {
        const fpTrackKey = matchedTriage.fingerprint || key;
        const fTargetLower = String(f.target || fallbackTarget || 'default').trim().toLowerCase();
        if (isActiveStatus(status)) {
          falsePositiveOpen.set(fpTrackKey, fTargetLower);
          seenFalsePositivesInScan.add(fpTrackKey);
        } else if (status === 'SAFE') {
          falsePositiveOpen.delete(fpTrackKey);
        }
        continue;
      }

      effectiveResults.push(f);
      if (status === 'VULNERABLE') vulnerableCount += 1;
      else if (status === 'SUSPICIOUS') suspiciousCount += 1;

      const prevInScan = seenInScan.get(key);
      const sev = normalizeSeverity(f.severity);
      if (!prevInScan || (isActiveStatus(status) && !isActiveStatus(prevInScan.status)) ||
        (SEVERITY_RANK[sev] > SEVERITY_RANK[prevInScan.severity])) {
        seenInScan.set(key, {
          finding: f,
          status,
          severity: sev,
          acceptedRisk: isAcceptedRisk
        });
      }
    }

    const computedRisk = results.length > 0
      ? calculateRisk(effectiveResults)
      : (scan.risk && typeof scan.risk === 'object' ? scan.risk : { score: 0, grade: 'A+', level: 'LOW' });

    trendSeries.push({
      timestamp,
      riskScore: Number(computedRisk.score ?? scan.risk?.score ?? 0),
      grade: String(computedRisk.grade ?? scan.risk?.grade ?? 'A+'),
      vulnerableCount,
      suspiciousCount
    });

    for (const [key, entry] of seenInScan.entries()) {
      const { finding, status, severity, acceptedRisk } = entry;
      const checkId = String(finding.checkId || finding.name || 'unknown');
      const title = String(finding.title || finding.name || checkId);
      const target = String(finding.target || fallbackTarget || 'default');
      const cwe = String(finding.cwe || 'CWE-16');
      const cves = extractCves(finding);
      const ecosystem = inferFindingEcosystem(finding, scanEcosystems);

      if (isActiveStatus(status)) {
        const recCheck = checkStats.get(checkId.toLowerCase()) || {
          checkId,
          title,
          occurrences: 0,
          maxSeverity: severity,
          affectedTargets: new Set()
        };
        recCheck.occurrences += 1;
        if (SEVERITY_RANK[severity] > SEVERITY_RANK[recCheck.maxSeverity]) {
          recCheck.maxSeverity = severity;
        }
        recCheck.affectedTargets.add(target);
        checkStats.set(checkId.toLowerCase(), recCheck);

        const existing = openTrackers.get(key);
        if (!existing) {
          openTrackers.set(key, {
            key,
            checkId,
            title,
            target,
            severity,
            status,
            cwe,
            cves,
            ecosystem,
            acceptedRisk: Boolean(acceptedRisk),
            firstSeenMs: timeMs,
            firstSeenAt: timestamp,
            lastSeenMs: timeMs,
            lastSeenAt: timestamp,
            scanCount: 1
          });
        } else {
          existing.lastSeenMs = timeMs;
          existing.lastSeenAt = timestamp;
          existing.scanCount += 1;
          existing.status = status;
          existing.severity = severity;
          existing.acceptedRisk = Boolean(acceptedRisk);
          if (title) existing.title = title;
          if (cwe) existing.cwe = cwe;
          if (cves.length > 0) existing.cves = cves;
        }
      } else if (status === 'SAFE' && openTrackers.has(key)) {
        const opened = openTrackers.get(key);
        const durationHours = Math.max(0, (timeMs - opened.firstSeenMs) / (1000 * 60 * 60));
        resolvedRecords.push({
          key,
          severity: opened.severity,
          openedAt: opened.firstSeenAt,
          closedAt: timestamp,
          durationHours
        });
        openTrackers.delete(key);
      }
    }

    // Findings for targets covered in this scan that no longer appear are resolved
    if (scanTargets.size > 0) {
      for (const [key, opened] of openTrackers.entries()) {
        const targetLower = opened.target.toLowerCase();
        if (scanTargets.has(targetLower) && !seenInScan.has(key)) {
          const durationHours = Math.max(0, (timeMs - opened.firstSeenMs) / (1000 * 60 * 60));
          resolvedRecords.push({
            key,
            severity: opened.severity,
            openedAt: opened.firstSeenAt,
            closedAt: timestamp,
            durationHours
          });
          openTrackers.delete(key);
        }
      }
      for (const [fpTrackKey, targetLower] of falsePositiveOpen.entries()) {
        if (scanTargets.has(targetLower) && !seenFalsePositivesInScan.has(fpTrackKey)) {
          falsePositiveOpen.delete(fpTrackKey);
        }
      }
    }
  }

  const latestPoint = trendSeries.length > 0 ? trendSeries[trendSeries.length - 1] : null;
  const firstPoint = trendSeries.length > 0 ? trendSeries[0] : null;
  const latestGrade = latestPoint ? latestPoint.grade : 'A+';
  const latestRiskScore = latestPoint ? latestPoint.riskScore : 0;

  let riskTrend = 'STABLE';
  if (trendSeries.length >= 2) {
    const delta = latestPoint.riskScore - firstPoint.riskScore;
    if (delta < 0) riskTrend = 'IMPROVING';
    else if (delta > 0) riskTrend = 'DEGRADING';
  }

  const openFindings = Array.from(openTrackers.values());
  const openBySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of openFindings) {
    openBySeverity[f.severity] = (openBySeverity[f.severity] || 0) + 1;
  }

  const latestScanMs = validScans.length > 0 ? validScans[validScans.length - 1].timeMs : Date.now();
  const referenceNowMs = options.now !== undefined && options.now !== null
    ? parseTimeMs(options.now, latestScanMs)
    : latestScanMs;

  const slaBreaches = [];
  for (const f of openFindings) {
    const windowDays = slaDays[f.severity] ?? DEFAULT_SLA_DAYS.LOW;
    const ageDays = Math.max(0, (referenceNowMs - f.firstSeenMs) / (1000 * 60 * 60 * 24));
    if (ageDays > windowDays) {
      slaBreaches.push({
        key: f.key,
        checkId: f.checkId,
        title: f.title,
        target: f.target,
        severity: f.severity,
        status: f.status,
        cves: f.cves,
        firstSeenAt: f.firstSeenAt,
        lastSeenAt: f.lastSeenAt,
        ageDays: Math.round(ageDays * 10) / 10,
        slaDays: windowDays,
        overdueDays: Math.round((ageDays - windowDays) * 10) / 10
      });
    }
  }

  slaBreaches.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    return sevDiff !== 0 ? sevDiff : b.overdueDays - a.overdueDays;
  });

  const slaCompliancePct = openFindings.length === 0
    ? 100
    : Math.round(((openFindings.length - slaBreaches.length) / openFindings.length) * 1000) / 10;

  const mttrBuckets = { CRITICAL: [], HIGH: [], MEDIUM: [], LOW: [] };
  for (const rec of resolvedRecords) {
    if (Object.hasOwn(mttrBuckets, rec.severity)) {
      mttrBuckets[rec.severity].push(rec.durationHours);
    }
  }

  const mttrHoursBySeverity = {};
  const allMttrDurations = [];
  for (const sev of SEVERITIES) {
    const list = mttrBuckets[sev];
    if (list.length === 0) {
      mttrHoursBySeverity[sev] = null;
    } else {
      const avg = list.reduce((sum, v) => sum + v, 0) / list.length;
      mttrHoursBySeverity[sev] = Math.round(avg * 100) / 100;
      allMttrDurations.push(...list);
    }
  }

  const overallMttrHours = allMttrDurations.length === 0
    ? null
    : Math.round((allMttrDurations.reduce((s, v) => s + v, 0) / allMttrDurations.length) * 100) / 100;

  // Compliance readiness across the 5 enterprise frameworks
  const frameworkState = new Map(
    FRAMEWORKS.map(fw => [
      fw.key,
      {
        key: fw.key,
        framework: fw.label,
        penalty: 0,
        openFindingsCount: 0,
        impactedControls: new Set()
      }
    ])
  );

  for (const f of openFindings) {
    const mapped = mapCweToCompliance(f.cwe, f.checkId);
    const weight = COMPLIANCE_PENALTY[f.severity] || 2;
    for (const fw of FRAMEWORKS) {
      const control = mapped[fw.key];
      if (!control) continue;
      const st = frameworkState.get(fw.key);
      st.openFindingsCount += 1;
      st.penalty += weight;
      st.impactedControls.add(control);
    }
  }

  const complianceFrameworks = Array.from(frameworkState.values()).map(st => {
    const readinessPct = Math.max(0, Math.min(100, 100 - st.penalty));
    const status = readinessPct >= 85 ? 'READY' : readinessPct >= 60 ? 'ATTENTION' : 'AT_RISK';
    return {
      key: st.key,
      framework: st.framework,
      readinessPct,
      status,
      openFindingsCount: st.openFindingsCount,
      impactedControls: Array.from(st.impactedControls)
    };
  });

  const overallComplianceReadinessPct = complianceFrameworks.length === 0
    ? 100
    : Math.round(
      (complianceFrameworks.reduce((sum, c) => sum + c.readinessPct, 0) / complianceFrameworks.length) * 10
    ) / 10;

  const ecoMap = new Map();
  for (const f of openFindings) {
    const eco = ecoMap.get(f.ecosystem) || {
      ecosystem: f.ecosystem,
      count: 0,
      criticalCount: 0,
      highCount: 0
    };
    eco.count += 1;
    if (f.severity === 'CRITICAL') eco.criticalCount += 1;
    if (f.severity === 'HIGH') eco.highCount += 1;
    ecoMap.set(f.ecosystem, eco);
  }

  const topVulnerableEcosystems = Array.from(ecoMap.values())
    .sort((a, b) => b.count - a.count || b.criticalCount - a.criticalCount || a.ecosystem.localeCompare(b.ecosystem))
    .slice(0, 8);

  const topRecurringChecks = Array.from(checkStats.values())
    .map(item => ({
      checkId: item.checkId,
      title: item.title,
      occurrences: item.occurrences,
      maxSeverity: item.maxSeverity,
      affectedTargets: Array.from(item.affectedTargets)
    }))
    .sort((a, b) => b.occurrences - a.occurrences || (SEVERITY_RANK[b.maxSeverity] - SEVERITY_RANK[a.maxSeverity]))
    .slice(0, 10);

  const acceptedRiskCount = openFindings.filter(f => f.acceptedRisk === true).length;
  const falsePositiveSuppressedCount = falsePositiveOpen.size;

  return {
    generatedAt: new Date().toISOString(),
    totalScans: validScans.length,
    uniqueTargets: targetSet.size,
    targets: Array.from(targetSet),
    latestGrade,
    latestRiskScore,
    riskTrend,
    trendSeries,
    openBySeverity,
    openFindingsCount: openFindings.length,
    acceptedRiskCount,
    falsePositiveSuppressedCount,
    slaDays,
    slaBreaches,
    slaCompliancePct,
    mttrHoursBySeverity,
    overallMttrHours,
    resolvedCount: resolvedRecords.length,
    complianceReadiness: {
      overallReadinessPct: overallComplianceReadinessPct,
      frameworks: complianceFrameworks
    },
    topVulnerableEcosystems,
    topRecurringChecks
  };
}

function getGradeModifierClass(grade) {
  const g = String(grade || '').toUpperCase();
  if (g === 'A+' || g === 'A') return 'badge--success';
  if (g === 'B' || g === 'C') return 'badge--warning';
  return 'badge--danger';
}

function getTrendModifierClass(trend) {
  if (trend === 'IMPROVING') return 'badge--success';
  if (trend === 'DEGRADING') return 'badge--danger';
  return 'badge--neutral';
}

function getSeverityBadgeClass(severity) {
  const s = String(severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'badge--danger';
  if (s === 'MEDIUM') return 'badge--warning';
  return 'badge--neutral';
}

function getReadinessMeterClass(pct) {
  if (pct >= 85) return 'readiness-meter--good';
  if (pct >= 60) return 'readiness-meter--warn';
  return 'readiness-meter--risk';
}

function getTrendBarHeightClass(score, maxScore) {
  const safeMax = Math.max(1, maxScore);
  const ratio = Math.max(0, Math.min(1, Number(score || 0) / safeMax));
  const step = Math.round(ratio * 10) * 10;
  return `trend-bar--h${step}`;
}

function formatMttr(hours) {
  if (hours === null || hours === undefined || !Number.isFinite(Number(hours))) {
    return 'N/A';
  }
  const h = Number(hours);
  if (h < 24) return `${h.toFixed(1)}h`;
  return `${(h / 24).toFixed(1)}d (${h.toFixed(1)}h)`;
}

/**
 * Renders a self-contained, printable / PDF-ready HTML5 executive report
 * strictly conforming to `/web-standards` (light-mode tokens, zero inline styles,
 * mobile-first `min-width` media queries, WCAG 2.2 AA contrast, semantic HTML5).
 *
 * @param {object} metrics
 * @param {object} [options={}]
 * @returns {string}
 */
export function renderExecutiveHtmlReport(metrics = {}, options = {}) {
  const orgName = String(options.orgName || options.organization || 'Enterprise Security Program');
  const reportTitle = String(options.title || 'Executive Security Posture & SLA Report');
  const generatedAt = String(metrics.generatedAt || new Date().toISOString());
  const totalScans = Number(metrics.totalScans ?? 0);
  const uniqueTargets = Number(metrics.uniqueTargets ?? 0);
  const latestGrade = String(metrics.latestGrade ?? 'A+');
  const latestRiskScore = Number(metrics.latestRiskScore ?? 0);
  const riskTrend = String(metrics.riskTrend ?? 'STABLE');
  const slaCompliancePct = Number(metrics.slaCompliancePct ?? 100);
  const openBySeverity = metrics.openBySeverity || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const mttr = metrics.mttrHoursBySeverity || { CRITICAL: null, HIGH: null, MEDIUM: null, LOW: null };
  const slaBreaches = Array.isArray(metrics.slaBreaches) ? metrics.slaBreaches : [];
  const trendSeries = Array.isArray(metrics.trendSeries) ? metrics.trendSeries : [];
  const compliance = metrics.complianceReadiness || { overallReadinessPct: 100, frameworks: [] };
  const ecosystems = Array.isArray(metrics.topVulnerableEcosystems) ? metrics.topVulnerableEcosystems : [];
  const recurring = Array.isArray(metrics.topRecurringChecks) ? metrics.topRecurringChecks : [];
  const acceptedRiskCount = Number(metrics.acceptedRiskCount ?? 0);
  const falsePositiveSuppressedCount = Number(metrics.falsePositiveSuppressedCount ?? 0);

  const maxTrendScore = Math.max(10, ...trendSeries.map(pt => Number(pt.riskScore || 0)));

  const trendBarsHtml = trendSeries.length === 0
    ? '<p class="empty-state">No historical scan series available yet.</p>'
    : `<div class="trend-chart" role="list" aria-label="Historical risk score trend">
        ${trendSeries.map(pt => {
    const heightCls = getTrendBarHeightClass(pt.riskScore, maxTrendScore);
    const shortDate = String(pt.timestamp || '').slice(0, 10);
    return `<div class="trend-column" role="listitem">
            <span class="trend-value">${escapeHtml(pt.riskScore)}</span>
            <div class="trend-track">
              <div class="trend-bar ${heightCls}"></div>
            </div>
            <span class="trend-label">${escapeHtml(shortDate)}</span>
          </div>`;
  }).join('\n        ')}
      </div>`;

  const trendRowsHtml = trendSeries.length === 0
    ? '<tr><td colspan="5" class="empty-cell">No scan records recorded.</td></tr>'
    : trendSeries.map(pt => `<tr>
          <td>${escapeHtml(pt.timestamp)}</td>
          <td><span class="badge ${getGradeModifierClass(pt.grade)}">${escapeHtml(pt.grade)}</span></td>
          <td class="num-cell">${escapeHtml(pt.riskScore)}</td>
          <td class="num-cell">${escapeHtml(pt.vulnerableCount)}</td>
          <td class="num-cell">${escapeHtml(pt.suspiciousCount)}</td>
        </tr>`).join('\n        ');

  const breachDetailsHtml = slaBreaches.length === 0
    ? '<p class="status-banner status-banner--success">All open findings are within configured remediation SLA windows.</p>'
    : slaBreaches.map(b => {
      const cveLabel = Array.isArray(b.cves) && b.cves.length > 0 ? b.cves.join(', ') : 'N/A';
      return `<details class="breach-item">
          <summary class="breach-summary">
            <span class="badge ${getSeverityBadgeClass(b.severity)}">${escapeHtml(b.severity)}</span>
            <span class="breach-title">${escapeHtml(b.title)}</span>
            <span class="breach-meta">${escapeHtml(b.overdueDays)}d overdue (${escapeHtml(b.ageDays)}d / ${escapeHtml(b.slaDays)}d SLA)</span>
          </summary>
          <div class="breach-body">
            <dl class="breach-dl">
              <div><dt>Target</dt><dd>${escapeHtml(b.target)}</dd></div>
              <div><dt>Check ID</dt><dd><code>${escapeHtml(b.checkId)}</code></dd></div>
              <div><dt>CVE</dt><dd>${escapeHtml(cveLabel)}</dd></div>
              <div><dt>First Seen</dt><dd>${escapeHtml(b.firstSeenAt)}</dd></div>
              <div><dt>Last Seen</dt><dd>${escapeHtml(b.lastSeenAt)}</dd></div>
            </dl>
          </div>
        </details>`;
    }).join('\n        ');

  const complianceCardsHtml = (Array.isArray(compliance.frameworks) ? compliance.frameworks : []).map(fw => {
    const pct = Number(fw.readinessPct ?? 100);
    const meterCls = getReadinessMeterClass(pct);
    const badgeCls = pct >= 85 ? 'badge--success' : pct >= 60 ? 'badge--warning' : 'badge--danger';
    const controls = Array.isArray(fw.impactedControls) ? fw.impactedControls : [];
    return `<article class="panel-card">
          <div class="panel-card-header">
            <h3 class="panel-card-title">${escapeHtml(fw.framework)}</h3>
            <span class="badge ${badgeCls}">${escapeHtml(pct)}% READY</span>
          </div>
          <progress class="readiness-meter ${meterCls}" value="${escapeHtml(pct)}" max="100" aria-label="${escapeHtml(fw.framework)} readiness percentage"></progress>
          <p class="panel-card-meta">${escapeHtml(fw.openFindingsCount)} open mapped finding(s) · Status: ${escapeHtml(fw.status)}</p>
          ${controls.length > 0
      ? `<details class="control-details">
              <summary class="control-summary">Impacted Controls (${escapeHtml(controls.length)})</summary>
              <ul class="control-list">
                ${controls.map(c => `<li>${escapeHtml(c)}</li>`).join('')}
              </ul>
            </details>`
      : '<p class="panel-card-clean">No active control gaps detected.</p>'}
        </article>`;
  }).join('\n        ');

  const ecoHtml = ecosystems.length === 0
    ? '<p class="empty-state">No open ecosystem vulnerabilities.</p>'
    : `<ul class="ranked-list">
        ${ecosystems.map(e => `<li class="ranked-item">
          <span class="ranked-name">${escapeHtml(e.ecosystem)}</span>
          <span class="ranked-stat">${escapeHtml(e.count)} open (${escapeHtml(e.criticalCount)} crit / ${escapeHtml(e.highCount)} high)</span>
        </li>`).join('\n        ')}
      </ul>`;

  const recurringHtml = recurring.length === 0
    ? '<p class="empty-state">No recurring checks recorded across scans.</p>'
    : `<ul class="ranked-list">
        ${recurring.map(c => `<li class="ranked-item">
          <span class="ranked-name"><code>${escapeHtml(c.checkId)}</code> — ${escapeHtml(c.title)}</span>
          <span class="ranked-stat"><span class="badge ${getSeverityBadgeClass(c.maxSeverity)}">${escapeHtml(c.maxSeverity)}</span> ${escapeHtml(c.occurrences)}x</span>
        </li>`).join('\n        ')}
      </ul>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(reportTitle)} — ${escapeHtml(orgName)}</title>
  <style>
    :root {
      color-scheme: light;
      --color-primary: #2563eb;
      --color-primary-hover: #1d4ed8;
      --color-primary-light: #eff6ff;
      --color-text-on-primary: #ffffff;
      --color-canvas-bg: #ffffff;
      --color-canvas-subtle: #f8fafc;
      --color-surface-card: #ffffff;
      --color-border-subtle: #e2e8f0;
      --color-border-strong: #cbd5e1;
      --color-border-input: #64748b;
      --color-text-primary: #0f172a;
      --color-text-muted: #475569;
      --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --color-success: #047857;
      --color-success-bg: #ecfdf5;
      --color-warning: #b45309;
      --color-warning-bg: #fffbeb;
      --color-danger: #b91c1c;
      --color-danger-bg: #fef2f2;
      --color-focus-ring: #2563eb;
      --container-max: 75rem;
      --shadow-sm: 0 1px 2px 0 rgb(15 23 42 / 0.05);
      --shadow-md: 0 4px 6px -1px rgb(15 23 42 / 0.07), 0 2px 4px -2px rgb(15 23 42 / 0.05);
      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 16px;
      --radius-full: 9999px;
    }

    *, *::before, *::after {
      box-sizing: border-box;
      margin: 0;
    }

    body {
      background-color: var(--color-canvas-bg);
      color: var(--color-text-primary);
      font-family: var(--font-sans);
      line-height: 1.5;
      overflow-wrap: break-word;
      -webkit-font-smoothing: antialiased;
    }

    img, picture, video, canvas, svg {
      display: block;
      max-width: 100%;
      height: auto;
    }

    input, button, textarea, select {
      font: inherit;
      color: inherit;
    }

    code {
      font-family: var(--font-mono);
      font-size: 0.875em;
    }

    :focus-visible {
      outline: 2px solid var(--color-focus-ring);
      outline-offset: 2px;
    }

    .skip-link {
      position: absolute;
      left: -9999px;
      top: 0;
      min-height: 2.75rem;
      padding: 0.625rem 1rem;
      background-color: var(--color-primary);
      color: var(--color-text-on-primary);
      font-weight: 600;
      z-index: 100;
    }

    .skip-link:focus {
      left: 1rem;
      top: 1rem;
      border-radius: var(--radius-sm);
    }

    .container {
      width: 100%;
      max-width: var(--container-max);
      margin-inline: auto;
      padding-inline: clamp(1rem, 4vw, 2.5rem);
    }

    .report-header {
      background-color: var(--color-canvas-subtle);
      border-bottom: 1px solid var(--color-border-subtle);
      padding-block: 1.5rem;
    }

    .header-layout {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }

    .org-eyebrow {
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--color-primary-hover);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .report-title {
      font-size: clamp(1.375rem, 1.1rem + 1.2vw, 2rem);
      font-weight: 700;
      line-height: 1.2;
      color: var(--color-text-primary);
      margin-top: 0.25rem;
    }

    .report-subtitle {
      font-size: 0.9375rem;
      color: var(--color-text-muted);
      margin-top: 0.375rem;
    }

    .btn-primary {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 2.75rem;
      min-width: 2.75rem;
      padding: 0.625rem 1.25rem;
      background-color: var(--color-primary);
      color: var(--color-text-on-primary);
      border: 1px solid var(--color-primary);
      border-radius: var(--radius-sm);
      font-weight: 600;
      cursor: pointer;
    }

    .btn-primary:hover {
      background-color: var(--color-primary-hover);
      border-color: var(--color-primary-hover);
    }

    .report-main {
      padding-block: 1.5rem 3rem;
      display: flex;
      flex-direction: column;
      gap: 2rem;
    }

    .report-section {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }

    .section-heading {
      font-size: clamp(1.125rem, 1rem + 0.5vw, 1.375rem);
      font-weight: 700;
      color: var(--color-text-primary);
      border-bottom: 1px solid var(--color-border-subtle);
      padding-bottom: 0.5rem;
    }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr));
      gap: 1rem;
    }

    .metric-card {
      background-color: var(--color-surface-card);
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-md);
      padding: 1rem 1.25rem;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 0.375rem;
    }

    .metric-label {
      font-size: 0.875rem;
      color: var(--color-text-muted);
      font-weight: 500;
    }

    .metric-value {
      font-size: 1.625rem;
      font-weight: 700;
      color: var(--color-text-primary);
    }

    .metric-note {
      font-size: 0.8125rem;
      color: var(--color-text-muted);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      padding: 0.1875rem 0.625rem;
      border-radius: var(--radius-full);
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      border: 1px solid transparent;
    }

    .badge--success {
      background-color: var(--color-success-bg);
      color: var(--color-success);
      border-color: var(--color-border-subtle);
    }

    .badge--warning {
      background-color: var(--color-warning-bg);
      color: var(--color-warning);
      border-color: var(--color-border-subtle);
    }

    .badge--danger {
      background-color: var(--color-danger-bg);
      color: var(--color-danger);
      border-color: var(--color-border-subtle);
    }

    .badge--neutral {
      background-color: var(--color-primary-light);
      color: var(--color-primary-hover);
      border-color: var(--color-border-subtle);
    }

    .panel-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
      gap: 1rem;
    }

    .panel-card {
      background-color: var(--color-surface-card);
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-md);
      padding: 1.125rem;
      box-shadow: var(--shadow-sm);
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }

    .panel-card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
    }

    .panel-card-title {
      font-size: 1rem;
      font-weight: 700;
      color: var(--color-text-primary);
    }

    .panel-card-meta,
    .panel-card-clean,
    .empty-state {
      font-size: 0.875rem;
      color: var(--color-text-muted);
    }

    .readiness-meter {
      width: 100%;
      height: 0.75rem;
      border-radius: var(--radius-full);
      border: 1px solid var(--color-border-subtle);
      background-color: var(--color-canvas-subtle);
      overflow: hidden;
    }

    .readiness-meter--good {
      accent-color: var(--color-success);
    }

    .readiness-meter--warn {
      accent-color: var(--color-warning);
    }

    .readiness-meter--risk {
      accent-color: var(--color-danger);
    }

    .table-scroll {
      width: 100%;
      overflow-x: auto;
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-md);
    }

    .data-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.875rem;
      text-align: left;
    }

    .data-table th,
    .data-table td {
      padding: 0.75rem 1rem;
      border-bottom: 1px solid var(--color-border-subtle);
      vertical-align: top;
    }

    .data-table th {
      background-color: var(--color-canvas-subtle);
      color: var(--color-text-primary);
      font-weight: 600;
    }

    .data-table tr:last-child td {
      border-bottom: none;
    }

    .num-cell {
      font-variant-numeric: tabular-nums;
      font-weight: 600;
    }

    .trend-chart {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(44px, 1fr));
      gap: 0.75rem;
      align-items: end;
      padding: 1rem;
      background-color: var(--color-canvas-subtle);
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-md);
    }

    .trend-column {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 0.375rem;
    }

    .trend-value {
      font-size: 0.75rem;
      font-weight: 700;
      color: var(--color-text-primary);
    }

    .trend-track {
      width: 100%;
      max-width: 2.25rem;
      height: 5.5rem;
      background-color: var(--color-canvas-bg);
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-sm);
      display: flex;
      align-items: flex-end;
      overflow: hidden;
    }

    .trend-bar {
      width: 100%;
      background-color: var(--color-primary);
    }

    .trend-bar--h0 { height: 4%; }
    .trend-bar--h10 { height: 10%; }
    .trend-bar--h20 { height: 20%; }
    .trend-bar--h30 { height: 30%; }
    .trend-bar--h40 { height: 40%; }
    .trend-bar--h50 { height: 50%; }
    .trend-bar--h60 { height: 60%; }
    .trend-bar--h70 { height: 70%; }
    .trend-bar--h80 { height: 80%; }
    .trend-bar--h90 { height: 90%; }
    .trend-bar--h100 { height: 100%; }

    .trend-label {
      font-size: 0.75rem;
      color: var(--color-text-muted);
    }

    .status-banner {
      padding: 0.875rem 1rem;
      border-radius: var(--radius-md);
      border: 1px solid var(--color-border-subtle);
      font-size: 0.9375rem;
      font-weight: 600;
    }

    .status-banner--success {
      background-color: var(--color-success-bg);
      color: var(--color-success);
    }

    .breach-item,
    .control-details {
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-md);
      background-color: var(--color-surface-card);
    }

    .breach-summary,
    .control-summary {
      min-height: 2.75rem;
      padding: 0.625rem 1rem;
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.625rem;
      cursor: pointer;
      font-weight: 600;
      font-size: 0.9375rem;
    }

    .breach-title {
      flex: 1 1 200px;
      color: var(--color-text-primary);
    }

    .breach-meta {
      font-size: 0.8125rem;
      color: var(--color-danger);
      font-weight: 600;
    }

    .breach-body {
      padding: 0.875rem 1rem;
      border-top: 1px solid var(--color-border-subtle);
      background-color: var(--color-canvas-subtle);
    }

    .breach-dl {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 180px), 1fr));
      gap: 0.75rem;
      font-size: 0.875rem;
    }

    .breach-dl dt {
      font-size: 0.75rem;
      color: var(--color-text-muted);
      text-transform: uppercase;
      font-weight: 600;
    }

    .breach-dl dd {
      color: var(--color-text-primary);
      font-weight: 500;
    }

    .control-list {
      padding: 0.625rem 1rem 0.875rem 2rem;
      font-size: 0.8125rem;
      color: var(--color-text-muted);
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }

    .ranked-list {
      list-style: none;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
    }

    .ranked-item {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      padding: 0.625rem 0.875rem;
      background-color: var(--color-canvas-subtle);
      border: 1px solid var(--color-border-subtle);
      border-radius: var(--radius-sm);
      font-size: 0.875rem;
      flex-wrap: wrap;
    }

    .ranked-name {
      color: var(--color-text-primary);
      font-weight: 500;
    }

    .ranked-stat {
      color: var(--color-text-muted);
      font-weight: 600;
    }

    .report-footer {
      border-top: 1px solid var(--color-border-subtle);
      background-color: var(--color-canvas-subtle);
      padding-block: 1.5rem;
      font-size: 0.8125rem;
      color: var(--color-text-muted);
    }

    @media (min-width: 640px) {
      .header-layout {
        flex-direction: row;
        justify-content: space-between;
        align-items: center;
      }
    }

    @media (min-width: 1024px) {
      .two-col-desktop {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 1.25rem;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        transition-duration: 0.01ms !important;
        scroll-behavior: auto !important;
      }
    }

    @media print {
      @page {
        margin: 1.5cm;
      }
      body {
        background-color: #ffffff;
        color: #0f172a;
        print-color-adjust: exact;
        -webkit-print-color-adjust: exact;
      }
      .no-print {
        display: none;
      }
      .metric-card,
      .panel-card,
      .breach-item,
      .data-table tr {
        break-inside: avoid;
        box-shadow: none;
      }
      .table-scroll {
        overflow: visible;
      }
    }
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link no-print">Skip to main content</a>
  <header class="report-header">
    <div class="container header-layout">
      <div>
        <p class="org-eyebrow">${escapeHtml(orgName)}</p>
        <h1 class="report-title">${escapeHtml(reportTitle)}</h1>
        <p class="report-subtitle">Generated at ${escapeHtml(generatedAt)} · ${escapeHtml(totalScans)} scan(s) across ${escapeHtml(uniqueTargets)} target(s)</p>
      </div>
      <div class="no-print">
        <button type="button" class="btn-primary js-print-report">Print / Export PDF</button>
      </div>
    </div>
  </header>

  <main id="main-content" class="container report-main">
    <section class="report-section" aria-labelledby="heading-kpis">
      <h2 id="heading-kpis" class="section-heading">Executive Posture &amp; SLA KPIs</h2>
      <div class="kpi-grid">
        <article class="metric-card">
          <span class="metric-label">Current Security Grade</span>
          <div class="metric-value"><span class="badge ${getGradeModifierClass(latestGrade)}">${escapeHtml(latestGrade)}</span></div>
          <span class="metric-note">Latest Risk Score: ${escapeHtml(latestRiskScore)}</span>
        </article>
        <article class="metric-card">
          <span class="metric-label">Risk Posture Trend</span>
          <div class="metric-value"><span class="badge ${getTrendModifierClass(riskTrend)}">${escapeHtml(riskTrend)}</span></div>
          <span class="metric-note">${escapeHtml(totalScans)} historical scan(s)</span>
        </article>
        <article class="metric-card">
          <span class="metric-label">SLA Compliance</span>
          <div class="metric-value">${escapeHtml(slaCompliancePct)}%</div>
          <span class="metric-note">${escapeHtml(slaBreaches.length)} active SLA breach(es)</span>
        </article>
        <article class="metric-card">
          <span class="metric-label">Compliance Readiness</span>
          <div class="metric-value">${escapeHtml(compliance.overallReadinessPct ?? 100)}%</div>
          <span class="metric-note">Across 5 enterprise frameworks</span>
        </article>
        ${(acceptedRiskCount > 0 || falsePositiveSuppressedCount > 0) ? `<article class="metric-card">
          <span class="metric-label">Triage &amp; Risk Acceptance</span>
          <div class="metric-value">${escapeHtml(acceptedRiskCount)} / ${escapeHtml(falsePositiveSuppressedCount)}</div>
          <span class="metric-note">${escapeHtml(acceptedRiskCount)} accepted risk · ${escapeHtml(falsePositiveSuppressedCount)} false positive(s) excluded</span>
        </article>` : ''}
      </div>
    </section>

    <section class="report-section" aria-labelledby="heading-severity-mttr">
      <h2 id="heading-severity-mttr" class="section-heading">Open Findings &amp; MTTR by Severity</h2>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Open Findings</th>
              <th scope="col">SLA Target (Days)</th>
              <th scope="col">Mean Time To Remediate (MTTR)</th>
            </tr>
          </thead>
          <tbody>
            ${SEVERITIES.map(sev => `<tr>
              <td><span class="badge ${getSeverityBadgeClass(sev)}">${escapeHtml(sev)}</span></td>
              <td class="num-cell">${escapeHtml(openBySeverity[sev] ?? 0)}</td>
              <td class="num-cell">${escapeHtml(metrics.slaDays?.[sev] ?? DEFAULT_SLA_DAYS[sev])}d</td>
              <td class="num-cell">${escapeHtml(formatMttr(mttr[sev]))}</td>
            </tr>`).join('\n            ')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="report-section" aria-labelledby="heading-trend">
      <h2 id="heading-trend" class="section-heading">Historical Risk Trend</h2>
      ${trendBarsHtml}
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Scan Timestamp</th>
              <th scope="col">Grade</th>
              <th scope="col">Risk Score</th>
              <th scope="col">Vulnerable</th>
              <th scope="col">Suspicious</th>
            </tr>
          </thead>
          <tbody>
            ${trendRowsHtml}
          </tbody>
        </table>
      </div>
    </section>

    <section class="report-section" aria-labelledby="heading-sla">
      <h2 id="heading-sla" class="section-heading">SLA Breach Breakdown</h2>
      ${breachDetailsHtml}
    </section>

    <section class="report-section" aria-labelledby="heading-compliance">
      <h2 id="heading-compliance" class="section-heading">Compliance Framework Readiness</h2>
      <div class="panel-grid">
        ${complianceCardsHtml}
      </div>
    </section>

    <section class="report-section" aria-labelledby="heading-ecosystems">
      <h2 id="heading-ecosystems" class="section-heading">Top Vulnerable Ecosystems &amp; Recurring Checks</h2>
      <div class="two-col-desktop">
        <article class="panel-card">
          <h3 class="panel-card-title">Top Vulnerable Ecosystems</h3>
          ${ecoHtml}
        </article>
        <article class="panel-card">
          <h3 class="panel-card-title">Top Recurring Checks</h3>
          ${recurringHtml}
        </article>
      </div>
    </section>
  </main>

  <footer class="report-footer">
    <div class="container">
      <p>SecScan Executive Security &amp; SLA Report · ${escapeHtml(orgName)} · Generated ${escapeHtml(generatedAt)}</p>
    </div>
  </footer>

  <script>
    (function () {
      var printBtn = document.querySelector('.js-print-report');
      if (printBtn) {
        printBtn.addEventListener('click', function () {
          window.print();
        });
      }
    })();
  </script>
</body>
</html>`;
}

export { computeExecutiveMetrics as buildExecutiveSummary };

/**
 * Generates an HTML5 executive report from either precomputed metrics or raw scan history.
 *
 * @param {object|Array<object>} [metricsOrHistory={}]
 * @param {object} [options={}]
 * @returns {string}
 */
export function generateExecutiveReport(metricsOrHistory = {}, options = {}) {
  const metrics = Array.isArray(metricsOrHistory)
    ? computeExecutiveMetrics(metricsOrHistory, options)
    : metricsOrHistory;
  return renderExecutiveHtmlReport(metrics, options);
}
