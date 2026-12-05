export class ScanPolicyError extends Error {
  constructor(message, code = 'SCAN_POLICY_ERROR') {
    super(message);
    this.name = 'ScanPolicyError';
    this.code = code;
  }
}

const DAY_MAP = Object.freeze({
  sun: 0,
  sunday: 0,
  mon: 1,
  monday: 1,
  tue: 2,
  tues: 2,
  tuesday: 2,
  wed: 3,
  wednesday: 3,
  thu: 4,
  thur: 4,
  thurs: 4,
  thursday: 4,
  fri: 5,
  friday: 5,
  sat: 6,
  saturday: 6
});

const ALL_DAYS = Object.freeze([0, 1, 2, 3, 4, 5, 6]);

function parseDaySpec(dayToken) {
  const clean = String(dayToken || '').trim().toLowerCase();
  if (!clean) {
    throw new ScanPolicyError('Missing day specification in blackout window', 'INVALID_BLACKOUT_DAY');
  }
  if (clean === 'daily' || clean === 'everyday' || clean === 'all') {
    return [...ALL_DAYS];
  }
  if (clean.includes('-')) {
    const parts = clean.split('-');
    if (parts.length !== 2) {
      throw new ScanPolicyError(`Invalid day range "${dayToken}" in blackout window`, 'INVALID_BLACKOUT_DAY');
    }
    const startDay = DAY_MAP[parts[0].trim()];
    const endDay = DAY_MAP[parts[1].trim()];
    if (startDay === undefined || endDay === undefined) {
      throw new ScanPolicyError(`Unknown day name in range "${dayToken}"`, 'INVALID_BLACKOUT_DAY');
    }
    const days = [];
    let cur = startDay;
    for (let i = 0; i < 7; i++) {
      days.push(cur);
      if (cur === endDay) break;
      cur = (cur + 1) % 7;
    }
    return days;
  }

  const single = DAY_MAP[clean];
  if (single === undefined) {
    throw new ScanPolicyError(`Unknown day "${dayToken}" in blackout window`, 'INVALID_BLACKOUT_DAY');
  }
  return [single];
}

function parseTimeToken(token, { allow2400 = false } = {}) {
  const match = String(token || '').trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!match) {
    throw new ScanPolicyError(`Invalid time format "${token}" (expected HH:MM)`, 'INVALID_BLACKOUT_TIME');
  }
  const hour = Number(match[1]);
  const minute = Number(match[2]);
  if (allow2400 && hour === 24 && minute === 0) {
    return 1440;
  }
  if (!Number.isInteger(hour) || hour < 0 || hour > 23 || !Number.isInteger(minute) || minute < 0 || minute > 59) {
    throw new ScanPolicyError(`Out-of-range time "${token}" in blackout window`, 'INVALID_BLACKOUT_TIME');
  }
  return hour * 60 + minute;
}

/**
 * Parses UTC blackout window specifications such as:
 * "Mon-Fri 13:00-17:00, Sat 00:00-04:00" or "daily 09:00-18:00".
 *
 * @param {string | string[] | null | undefined} raw
 * @returns {Array<{ raw: string, days: number[], startMinutes: number, endMinutes: number }>}
 */
export function parseBlackoutWindows(raw) {
  if (raw === null || raw === undefined) return [];

  let segments;
  if (Array.isArray(raw)) {
    segments = raw.map(item => String(item ?? '').trim()).filter(Boolean);
    if (segments.length === 0) return [];
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    segments = trimmed.split(',').map(s => s.trim()).filter(Boolean);
    if (segments.length === 0) {
      throw new ScanPolicyError('Blackout specification cannot contain only separators', 'INVALID_BLACKOUT_SPEC');
    }
  } else {
    throw new ScanPolicyError('Blackout windows specification must be a string or array of strings', 'INVALID_BLACKOUT_SPEC');
  }

  const windows = [];
  for (const seg of segments) {
    const tokens = seg.split(/\s+/).filter(Boolean);
    if (tokens.length !== 2) {
      throw new ScanPolicyError(
        `Malformed blackout window "${seg}" (expected "<days> <HH:MM-HH:MM>", e.g. "Mon-Fri 13:00-17:00")`,
        'INVALID_BLACKOUT_SPEC'
      );
    }

    const [daySpec, timeRange] = tokens;
    const days = parseDaySpec(daySpec);
    const timeParts = timeRange.split('-');
    if (timeParts.length !== 2) {
      throw new ScanPolicyError(`Malformed time range "${timeRange}" in "${seg}"`, 'INVALID_BLACKOUT_TIME');
    }

    const startMinutes = parseTimeToken(timeParts[0], { allow2400: false });
    const endMinutes = parseTimeToken(timeParts[1], { allow2400: true });
    if (startMinutes >= endMinutes) {
      throw new ScanPolicyError(
        `Invalid blackout time range "${timeRange}" in "${seg}": start time must be strictly before end time`,
        'INVALID_BLACKOUT_TIME'
      );
    }

    windows.push({
      raw: seg,
      days,
      startMinutes,
      endMinutes
    });
  }

  return windows;
}

function findActiveWindowAtUtcMs(windows, utcMs) {
  const d = new Date(utcMs);
  const utcDay = d.getUTCDay();
  const minuteOfDay = d.getUTCHours() * 60 + d.getUTCMinutes();

  for (const w of windows) {
    if (w.days.includes(utcDay) && minuteOfDay >= w.startMinutes && minuteOfDay < w.endMinutes) {
      return { window: w, minuteOfDay, dayStartMs: Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) };
    }
  }
  return null;
}

/**
 * Evaluates whether `nowDate` falls inside any configured UTC blackout window.
 *
 * @param {Array<{ raw: string, days: number[], startMinutes: number, endMinutes: number }>} windows
 * @param {Date | string | number} [nowDate=new Date()]
 * @returns {{ blocked: boolean, activeWindow: string | null, nextAllowedAt: string | null }}
 */
export function isInsideBlackoutWindow(windows, nowDate = new Date()) {
  if (!Array.isArray(windows) || windows.length === 0) {
    return { blocked: false, activeWindow: null, nextAllowedAt: null };
  }

  const date = nowDate instanceof Date ? nowDate : new Date(nowDate);
  if (Number.isNaN(date.getTime())) {
    throw new ScanPolicyError('Invalid date supplied to isInsideBlackoutWindow', 'INVALID_DATE');
  }

  const initialMatch = findActiveWindowAtUtcMs(windows, date.getTime());
  if (!initialMatch) {
    return { blocked: false, activeWindow: null, nextAllowedAt: null };
  }

  // Advance across any contiguous/overlapping blackout windows up to 7 days + 1 step
  const maxCursorMs = date.getTime() + 7 * 24 * 60 * 60 * 1000;
  let cursorMs = initialMatch.dayStartMs + initialMatch.window.endMinutes * 60 * 1000;
  let guardSteps = 0;

  while (cursorMs <= maxCursorMs && guardSteps < 200) {
    guardSteps++;
    const nextMatch = findActiveWindowAtUtcMs(windows, cursorMs);
    if (!nextMatch) {
      return {
        blocked: true,
        activeWindow: initialMatch.window.raw,
        nextAllowedAt: new Date(cursorMs).toISOString()
      };
    }
    const nextEnd = nextMatch.dayStartMs + nextMatch.window.endMinutes * 60 * 1000;
    cursorMs = nextEnd > cursorMs ? nextEnd : cursorMs + 60 * 1000;
  }

  return {
    blocked: true,
    activeWindow: initialMatch.window.raw,
    nextAllowedAt: null
  };
}

function resolveHostKey(hostOrUrl) {
  if (!hostOrUrl || typeof hostOrUrl !== 'string') return 'default';
  const trimmed = hostOrUrl.trim();
  if (!trimmed) return 'default';
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      return new URL(trimmed).hostname.toLowerCase() || 'default';
    } catch {
      return trimmed.toLowerCase();
    }
  }
  return trimmed.toLowerCase();
}

function parseRetryAfterMs(retryAfterHeader, maxDelayMs) {
  if (retryAfterHeader === null || retryAfterHeader === undefined) return 0;
  const raw = String(retryAfterHeader).trim();
  if (!raw) return 0;
  if (/^\d+(?:\.\d+)?$/.test(raw)) {
    const secs = Number(raw);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(maxDelayMs, Math.round(secs * 1000));
    }
  }
  const dateMs = Date.parse(raw);
  if (!Number.isNaN(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(maxDelayMs, delta);
  }
  return 0;
}

function computeP95(values) {
  if (!Array.isArray(values) || values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.max(0, Math.ceil(0.95 * sorted.length) - 1);
  return sorted[idx];
}

const THROTTLE_STATUS_CODES = new Set([429, 502, 503, 504]);
const TRIP_STATUS_CODES = new Set([429, 503]);

/**
 * Per-host sliding-window adaptive throttle & circuit-breaker guard.
 */
export class AdaptiveThrottleGuard {
  constructor(options = {}) {
    this.baseDelayMs = Math.max(0, Number(options.baseDelayMs) || 0);
    this.minBackoffMs = Math.max(50, Number(options.minBackoffMs) || 250);
    this.maxDelayMs = Math.max(this.minBackoffMs, Number(options.maxDelayMs) || 10_000);
    this.windowSize = Math.max(1, Math.floor(Number(options.windowSize) || 20));
    this.tripThreshold = Math.max(1, Math.floor(Number(options.tripThreshold) || 5));
    this.latencySpikeMs = Math.max(100, Number(options.latencySpikeMs) || 5000);
    this._hosts = new Map();
  }

  _getOrCreateEntry(hostKey) {
    if (!this._hosts.has(hostKey)) {
      this._hosts.set(hostKey, {
        host: hostKey,
        window: [],
        currentDelayMs: this.baseDelayMs,
        consecutiveThrottleHits: 0,
        consecutiveSuccesses: 0,
        shouldPause: false,
        pauseReason: null
      });
    }
    return this._hosts.get(hostKey);
  }

  _buildState(entry) {
    const latencies = entry.window
      .map(item => item.latencyMs)
      .filter(v => Number.isFinite(v) && v >= 0);
    const p95LatencyMs = computeP95(latencies);
    const windowCounts = { 429: 0, 502: 0, 503: 0, 504: 0 };
    let windowErrorCount = 0;

    for (const item of entry.window) {
      if (THROTTLE_STATUS_CODES.has(item.status)) {
        windowCounts[item.status] = (windowCounts[item.status] || 0) + 1;
        windowErrorCount++;
      }
    }

    return {
      host: entry.host,
      currentDelayMs: entry.currentDelayMs,
      shouldPause: entry.shouldPause,
      pauseReason: entry.pauseReason,
      consecutiveThrottleHits: entry.consecutiveThrottleHits,
      consecutiveSuccesses: entry.consecutiveSuccesses,
      p95LatencyMs,
      windowErrorCount,
      windowCounts,
      sampleCount: entry.window.length
    };
  }

  recordResponse({ status, latencyMs = 0, retryAfterHeader = null, host = null, url = null } = {}) {
    const hostKey = resolveHostKey(host || url);
    const entry = this._getOrCreateEntry(hostKey);
    const numStatus = Number(status) || 0;
    const numLatency = Number.isFinite(Number(latencyMs)) && Number(latencyMs) >= 0 ? Number(latencyMs) : 0;

    entry.window.push({ status: numStatus, latencyMs: numLatency, ts: Date.now() });
    if (entry.window.length > this.windowSize) {
      entry.window.shift();
    }

    const latencies = entry.window
      .map(item => item.latencyMs)
      .filter(v => Number.isFinite(v) && v >= 0);
    const p95LatencyMs = computeP95(latencies);

    if (THROTTLE_STATUS_CODES.has(numStatus)) {
      entry.consecutiveSuccesses = 0;
      if (TRIP_STATUS_CODES.has(numStatus)) {
        entry.consecutiveThrottleHits += 1;
      }

      const nextBackoff = entry.currentDelayMs <= this.baseDelayMs
        ? this.minBackoffMs
        : Math.min(this.maxDelayMs, entry.currentDelayMs * 2);
      const retryAfterMs = parseRetryAfterMs(retryAfterHeader, this.maxDelayMs);
      entry.currentDelayMs = Math.min(this.maxDelayMs, Math.max(nextBackoff, retryAfterMs));
    } else if (numStatus >= 200 && numStatus < 400) {
      entry.consecutiveThrottleHits = 0;
      entry.consecutiveSuccesses += 1;
      if (entry.currentDelayMs > this.baseDelayMs) {
        const steppedDown = Math.floor(entry.currentDelayMs / 2);
        entry.currentDelayMs = steppedDown < Math.max(50, this.minBackoffMs / 2)
          ? this.baseDelayMs
          : Math.max(this.baseDelayMs, steppedDown);
      }
      // Also bump delay moderately if p95 latency spiked without 429/503
      if (p95LatencyMs > this.latencySpikeMs && entry.currentDelayMs < this.minBackoffMs) {
        entry.currentDelayMs = Math.min(this.maxDelayMs, this.minBackoffMs);
      }
    }

    const trippedByErrors = entry.consecutiveThrottleHits >= this.tripThreshold;
    const trippedByLatency = p95LatencyMs > this.latencySpikeMs;
    entry.shouldPause = trippedByErrors || trippedByLatency;
    entry.pauseReason = trippedByErrors
      ? `Consecutive ${numStatus || '429/503'} throttle hits (${entry.consecutiveThrottleHits}/${this.tripThreshold})`
      : trippedByLatency
        ? `p95 latency spike (${p95LatencyMs}ms > ${this.latencySpikeMs}ms)`
        : null;

    return this._buildState(entry);
  }

  getState(hostOrUrl = null) {
    const hostKey = resolveHostKey(hostOrUrl);
    const entry = this._hosts.get(hostKey);
    if (!entry) {
      return {
        host: hostKey,
        currentDelayMs: this.baseDelayMs,
        shouldPause: false,
        pauseReason: null,
        consecutiveThrottleHits: 0,
        consecutiveSuccesses: 0,
        p95LatencyMs: 0,
        windowErrorCount: 0,
        windowCounts: { 429: 0, 502: 0, 503: 0, 504: 0 },
        sampleCount: 0
      };
    }
    return this._buildState(entry);
  }

  async waitIfNeeded(hostOrUrl = null) {
    const state = this.getState(hostOrUrl);
    if (state.currentDelayMs > 0) {
      await new Promise(resolve => {
        const timer = setTimeout(resolve, state.currentDelayMs);
        timer.unref?.();
      });
      return { waitedMs: state.currentDelayMs, host: state.host };
    }
    return { waitedMs: 0, host: state.host };
  }

  reset(hostOrUrl = null) {
    if (hostOrUrl) {
      this._hosts.delete(resolveHostKey(hostOrUrl));
    } else {
      this._hosts.clear();
    }
  }
}
