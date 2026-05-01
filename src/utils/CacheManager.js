/**
 * Generic TTL cache with optional LRU eviction.
 *
 * Generic TTL cache with LRU eviction, usable by any component needing caching.
 */
export class CacheManager {
  /**
   * @param {Object} [options]
   * @param {number} [options.ttl=300000] - Entry lifetime in ms (default 5 min)
   * @param {number} [options.maxSize] - Max entries before LRU eviction (unlimited if omitted)
   * @param {boolean} [options.trackAccess=false] - Record accessCount and lastAccess per entry
   * @param {function} [options.onEvict] - Called with (value) when an entry is evicted/expired
   */
  constructor(options = {}) {
    this.ttl = options.ttl ?? 5 * 60 * 1000;
    this.maxSize = options.maxSize;
    this.trackAccess = options.trackAccess ?? false;
    this._onEvict = options.onEvict;
    this._store = new Map();
  }

  /** @returns {number} */
  get size() {
    return this._store.size;
  }

  /**
   * Retrieve a non-expired entry. Returns undefined if missing or expired.
   * @param {string} key
   * @returns {*|undefined}
   */
  get(key) {
    const entry = this._store.get(key);
    if (!entry) return undefined;
    if (this._isExpired(entry)) {
      this._evictEntry(key, entry);
      return undefined;
    }
    if (this.trackAccess) {
      entry.accessCount = (entry.accessCount || 0) + 1;
      entry.lastAccess = Date.now();
    }
    return entry.value;
  }

  /**
   * Store a value. Evicts LRU entry if maxSize is exceeded.
   * @param {string} key
   * @param {*} value
   */
  set(key, value) {
    if (this.maxSize && this._store.size >= this.maxSize) {
      this._evictLRU();
    }
    this._store.set(key, {
      value,
      timestamp: Date.now(),
      lastAccess: Date.now(),
      accessCount: 0,
    });
  }

  /** @param {string} key */
  delete(key) {
    return this._evictEntry(key);
  }

  /** @param {string} key */
  has(key) {
    const entry = this._store.get(key);
    if (!entry) return false;
    if (this._isExpired(entry)) {
      this._evictEntry(key, entry);
      return false;
    }
    return true;
  }

  clear() {
    for (const [key, entry] of this._store.entries()) {
      this._evictEntry(key, entry);
    }
  }

  /**
   * @returns {{ size: number, ttl: number, oldestTimestamp: number|null, totalAccesses?: number }}
   */
  getStats() {
    const entries = Array.from(this._store.values());
    const stats = {
      size: this._store.size,
      ttl: this.ttl,
      oldestTimestamp: entries.length > 0 ? Math.min(...entries.map((e) => e.timestamp)) : null,
    };
    if (this.trackAccess) {
      stats.totalAccesses = entries.reduce((sum, e) => sum + (e.accessCount || 0), 0);
    }
    return stats;
  }

  /** @param {string} key @returns {boolean} */
  isExpired(key) {
    const entry = this._store.get(key);
    return entry ? this._isExpired(entry) : true;
  }

  // ── Private ──────────────────────────────────────────────────────────────

  _isExpired(entry) {
    return Date.now() - entry.timestamp > this.ttl;
  }

  _evictLRU() {
    let lruKey = null;
    let lruTime = Infinity;
    for (const [key, entry] of this._store.entries()) {
      if ((entry.lastAccess || entry.timestamp) < lruTime) {
        lruTime = entry.lastAccess || entry.timestamp;
        lruKey = key;
      }
    }
    if (lruKey) {
      this._evictEntry(lruKey);
    }
  }

  _evictEntry(key, entry = this._store.get(key)) {
    if (!entry) return false;
    this._store.delete(key);
    this._onEvict?.(entry.value);
    return true;
  }
}
