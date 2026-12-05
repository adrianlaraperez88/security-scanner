const DEFAULT_MAX_ENTRIES = 2000;
const DEFAULT_MAX_BYTES = 32 * 1024 * 1024; // 32 MiB
const DEFAULT_MAX_ENTRY_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_SWEEP_INTERVAL_MS = 30_000;
const MAX_FALLBACK_ESTIMATE_DEPTH = 16;
const MAX_FALLBACK_ESTIMATE_NODES = 2048;

/**
 * Estimate byte length for arbitrary values safely without crashing on cycles or BigInt.
 *
 * @param {string} key
 * @param {unknown} value
 * @param {number} maxEntryBytes
 * @returns {number}
 */
function estimateEntryBytes(key, value, maxEntryBytes) {
  const keyBytes = Buffer.byteLength(key, 'utf8');
  const valueBytes = estimateValueBytes(value, maxEntryBytes);
  return keyBytes + valueBytes;
}

/**
 * @param {unknown} value
 * @param {number} capBytes
 * @returns {number}
 */
function estimateValueBytes(value, capBytes) {
  if (value === null) return 4;
  const type = typeof value;
  if (type === 'string') return Buffer.byteLength(value, 'utf8');
  if (type === 'boolean') return 4;
  if (type === 'number') return 8;
  if (type === 'bigint') return Buffer.byteLength(value.toString(), 'utf8');
  if (type === 'symbol') return 16;
  if (type === 'function') return 64;

  if (Buffer.isBuffer(value) || ArrayBuffer.isView(value)) {
    return value.byteLength;
  }
  if (value instanceof ArrayBuffer) {
    return value.byteLength;
  }

  try {
    const serialized = JSON.stringify(value);
    if (typeof serialized === 'string') {
      return Buffer.byteLength(serialized, 'utf8');
    }
  } catch {
    // Fall through to bounded traversal for circular / BigInt structures.
  }

  return estimateFallbackObjectBytes(value, capBytes);
}

/**
 * @param {unknown} root
 * @param {number} capBytes
 * @returns {number}
 */
function estimateFallbackObjectBytes(root, capBytes) {
  const visited = new WeakSet();
  const stack = [{ val: root, depth: 0 }];
  let total = 0;
  let nodes = 0;

  while (stack.length > 0) {
    if (total > capBytes) return total;
    if (++nodes > MAX_FALLBACK_ESTIMATE_NODES) return capBytes + 1;

    const { val, depth } = stack.pop();
    if (val === null || val === undefined) {
      total += 4;
      continue;
    }

    const t = typeof val;
    if (t === 'string') {
      total += Buffer.byteLength(val, 'utf8');
      continue;
    }
    if (t === 'number' || t === 'boolean') {
      total += 8;
      continue;
    }
    if (t === 'bigint') {
      total += Buffer.byteLength(val.toString(), 'utf8');
      continue;
    }
    if (t !== 'object') {
      total += 16;
      continue;
    }

    if (Buffer.isBuffer(val) || ArrayBuffer.isView(val) || val instanceof ArrayBuffer) {
      total += val.byteLength;
      continue;
    }

    if (visited.has(val)) {
      total += 8;
      continue;
    }
    visited.add(val);

    if (depth >= MAX_FALLBACK_ESTIMATE_DEPTH) {
      total += 64;
      continue;
    }

    if (Array.isArray(val)) {
      total += 2;
      for (let i = 0; i < val.length; i++) {
        stack.push({ val: val[i], depth: depth + 1 });
      }
      continue;
    }

    if (val instanceof Map) {
      total += 16;
      for (const [mk, mv] of val.entries()) {
        stack.push({ val: mk, depth: depth + 1 });
        stack.push({ val: mv, depth: depth + 1 });
      }
      continue;
    }

    if (val instanceof Set) {
      total += 16;
      for (const sv of val.values()) {
        stack.push({ val: sv, depth: depth + 1 });
      }
      continue;
    }

    total += 2;
    const keys = Object.keys(val);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      total += Buffer.byteLength(k, 'utf8') + 2;
      stack.push({ val: val[k], depth: depth + 1 });
    }
  }

  return total;
}

function validateBoundInteger(value, fallback, name, min = 0) {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < min) {
    throw new RangeError(`${name} must be a finite number >= ${min}`);
  }
  return Math.floor(value);
}

/**
 * In-memory L1 LRU cache bounded by both entry count and approximate UTF-8/JSON byte size.
 * Uses Map internally to prevent prototype-pollution risks.
 */
export class BoundedLruCache {
  #map = new Map();
  #maxEntries;
  #maxBytes;
  #maxEntryBytes;
  #defaultTtlMs;
  #sweepIntervalMs;
  #now;
  #totalBytes = 0;
  #hits = 0;
  #misses = 0;
  #evictions = 0;
  #expirations = 0;
  #rejections = 0;
  #lastSweepAt;
  #opsSinceSweep = 0;
  #sweepTimer = null;

  /**
   * @param {object} [options={}]
   * @param {number} [options.maxEntries=2000]
   * @param {number} [options.maxBytes=33554432]
   * @param {number} [options.maxEntryBytes=2097152]
   * @param {number|null} [options.defaultTtlMs=null]
   * @param {number} [options.sweepIntervalMs=30000]
   * @param {boolean} [options.backgroundSweep=false]
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.#maxEntries = validateBoundInteger(opts.maxEntries, DEFAULT_MAX_ENTRIES, 'maxEntries', 0);
    this.#maxBytes = validateBoundInteger(opts.maxBytes, DEFAULT_MAX_BYTES, 'maxBytes', 0);
    this.#maxEntryBytes = validateBoundInteger(
      opts.maxEntryBytes,
      DEFAULT_MAX_ENTRY_BYTES,
      'maxEntryBytes',
      0
    );
    this.#defaultTtlMs =
      opts.defaultTtlMs === undefined || opts.defaultTtlMs === null
        ? null
        : validateBoundInteger(opts.defaultTtlMs, 0, 'defaultTtlMs', 1);
    this.#sweepIntervalMs = validateBoundInteger(
      opts.sweepIntervalMs,
      DEFAULT_SWEEP_INTERVAL_MS,
      'sweepIntervalMs',
      1
    );
    this.#now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this.#lastSweepAt = this.#now();

    if (opts.backgroundSweep === true) {
      this.startSweep();
    }
  }

  /**
   * Start an unref'd periodic expiration timer.
   *
   * @returns {void}
   */
  startSweep() {
    if (this.#sweepTimer) return;
    this.#sweepTimer = setInterval(() => {
      this.purgeExpired();
    }, this.#sweepIntervalMs);
    if (typeof this.#sweepTimer.unref === 'function') {
      this.#sweepTimer.unref();
    }
  }

  /**
   * Stop the periodic expiration timer if active.
   *
   * @returns {void}
   */
  stopSweep() {
    if (this.#sweepTimer) {
      clearInterval(this.#sweepTimer);
      this.#sweepTimer = null;
    }
  }

  /**
   * Close cache resources (stops background sweep timer).
   *
   * @returns {void}
   */
  close() {
    this.stopSweep();
  }

  /**
   * Purge expired entries.
   *
   * @param {number} [nowMs=this.#now()]
   * @param {number} [maxScan=Infinity]
   * @returns {number} Number of expired entries removed
   */
  purgeExpired(nowMs = this.#now(), maxScan = Infinity) {
    let removed = 0;
    let scanned = 0;
    for (const [key, entry] of this.#map.entries()) {
      if (scanned++ >= maxScan) break;
      if (entry.expiresAt !== null && nowMs >= entry.expiresAt) {
        this.#map.delete(key);
        this.#totalBytes = Math.max(0, this.#totalBytes - entry.bytes);
        this.#expirations++;
        removed++;
      }
    }
    this.#lastSweepAt = nowMs;
    this.#opsSinceSweep = 0;
    return removed;
  }

  #maybeOpportunisticSweep(nowMs) {
    this.#opsSinceSweep++;
    if (this.#opsSinceSweep >= 64 || nowMs - this.#lastSweepAt >= this.#sweepIntervalMs) {
      this.purgeExpired(nowMs, 256);
    }
  }

  /**
   * Store a value in the LRU cache with optional per-entry TTL.
   * Rejects single entries exceeding maxEntryBytes (or maxBytes) without flushing existing entries.
   *
   * @param {string} key
   * @param {unknown} value
   * @param {number|null} [ttlMs]
   * @returns {boolean} True if stored, false if rejected/expired/disabled
   */
  set(key, value, ttlMs) {
    if (typeof key !== 'string' || key.length === 0) {
      throw new TypeError('Cache key must be a non-empty string');
    }

    if (value === undefined) {
      this.del(key);
      return false;
    }

    let effectiveTtl = ttlMs === undefined ? this.#defaultTtlMs : ttlMs;
    if (effectiveTtl !== null) {
      if (typeof effectiveTtl !== 'number' || !Number.isFinite(effectiveTtl)) {
        throw new RangeError('ttlMs must be a finite number or null');
      }
      if (effectiveTtl <= 0) {
        this.del(key);
        return false;
      }
    }

    if (this.#maxEntries === 0 || this.#maxBytes === 0 || this.#maxEntryBytes === 0) {
      this.#rejections++;
      return false;
    }

    const maxAllowedBytes = Math.min(this.#maxEntryBytes, this.#maxBytes);
    const entryBytes = estimateEntryBytes(key, value, maxAllowedBytes);
    if (entryBytes > maxAllowedBytes) {
      this.#rejections++;
      return false;
    }

    const nowMs = this.#now();
    this.#maybeOpportunisticSweep(nowMs);

    const existing = this.#map.get(key);
    if (existing) {
      this.#map.delete(key);
      this.#totalBytes = Math.max(0, this.#totalBytes - existing.bytes);
    }

    let purgedAllExpired = false;
    while (
      this.#map.size >= this.#maxEntries ||
      this.#totalBytes + entryBytes > this.#maxBytes
    ) {
      if (!purgedAllExpired) {
        this.purgeExpired(nowMs);
        purgedAllExpired = true;
        if (
          this.#map.size < this.#maxEntries &&
          this.#totalBytes + entryBytes <= this.#maxBytes
        ) {
          break;
        }
      }

      const oldestKey = this.#map.keys().next().value;
      if (oldestKey === undefined) break;
      const oldestEntry = this.#map.get(oldestKey);
      this.#map.delete(oldestKey);
      if (oldestEntry) {
        this.#totalBytes = Math.max(0, this.#totalBytes - oldestEntry.bytes);
      }
      this.#evictions++;
    }

    const expiresAt = effectiveTtl !== null ? nowMs + effectiveTtl : null;
    this.#map.set(key, { value, bytes: entryBytes, expiresAt });
    this.#totalBytes += entryBytes;
    return true;
  }

  /**
   * Retrieve a value from cache, performing lazy expiration and updating LRU recency.
   *
   * @param {string} key
   * @returns {unknown} Cached value, or undefined on miss/expiration
   */
  get(key) {
    if (typeof key !== 'string' || key.length === 0) {
      this.#misses++;
      return undefined;
    }

    const entry = this.#map.get(key);
    if (!entry) {
      this.#misses++;
      return undefined;
    }

    const nowMs = this.#now();
    if (entry.expiresAt !== null && nowMs >= entry.expiresAt) {
      this.#map.delete(key);
      this.#totalBytes = Math.max(0, this.#totalBytes - entry.bytes);
      this.#expirations++;
      this.#misses++;
      return undefined;
    }

    // Refresh LRU order (delete + re-insert moves key to Map tail).
    this.#map.delete(key);
    this.#map.set(key, entry);
    this.#hits++;
    return entry.value;
  }

  /**
   * Check whether a non-expired entry exists in cache.
   *
   * @param {string} key
   * @returns {boolean}
   */
  has(key) {
    if (typeof key !== 'string' || key.length === 0) {
      return false;
    }

    const entry = this.#map.get(key);
    if (!entry) return false;

    const nowMs = this.#now();
    if (entry.expiresAt !== null && nowMs >= entry.expiresAt) {
      this.#map.delete(key);
      this.#totalBytes = Math.max(0, this.#totalBytes - entry.bytes);
      this.#expirations++;
      return false;
    }

    return true;
  }

  /**
   * Delete a specific key from cache.
   *
   * @param {string} key
   * @returns {boolean} True if key existed
   */
  del(key) {
    if (typeof key !== 'string' || key.length === 0) {
      return false;
    }

    const entry = this.#map.get(key);
    if (!entry) return false;

    this.#map.delete(key);
    this.#totalBytes = Math.max(0, this.#totalBytes - entry.bytes);
    return true;
  }

  /**
   * Delete all keys matching a string prefix.
   *
   * @param {string} prefix
   * @returns {number} Number of entries deleted
   */
  deleteByPrefix(prefix) {
    if (typeof prefix !== 'string' || prefix.length === 0) {
      return 0;
    }

    let deleted = 0;
    for (const [key, entry] of this.#map.entries()) {
      if (key.startsWith(prefix)) {
        this.#map.delete(key);
        this.#totalBytes = Math.max(0, this.#totalBytes - entry.bytes);
        deleted++;
      }
    }
    return deleted;
  }

  /**
   * Remove all entries from cache.
   *
   * @returns {void}
   */
  clear() {
    this.#map.clear();
    this.#totalBytes = 0;
  }

  /**
   * Return current cache utilization and telemetry counters.
   *
   * @returns {{
   *   entries: number,
   *   bytes: number,
   *   hits: number,
   *   misses: number,
   *   evictions: number,
   *   expirations: number,
   *   rejections: number,
   *   maxEntries: number,
   *   maxBytes: number,
   *   maxEntryBytes: number
   * }}
   */
  stats() {
    this.purgeExpired();
    return {
      entries: this.#map.size,
      bytes: this.#totalBytes,
      hits: this.#hits,
      misses: this.#misses,
      evictions: this.#evictions,
      expirations: this.#expirations,
      rejections: this.#rejections,
      maxEntries: this.#maxEntries,
      maxBytes: this.#maxBytes,
      maxEntryBytes: this.#maxEntryBytes
    };
  }
}
