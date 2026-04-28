/**
 * ProviderPool - Cache provider instances with TTL
 * 
 * Optimizes repeated signing operations by caching provider instances
 * and reusing them across multiple sign() calls.
 * 
 * Expected improvement: 50-100ms faster for repeated operations
 */

import crypto from 'crypto';

export class ProviderPool {
    constructor(options = {}) {
        this.ttl = options.ttl || 5 * 60 * 1000; // 5 minutes default
        this.maxSize = options.maxSize || 10; // Max cached providers
        this.cache = new Map(); // key → { provider, timestamp, accessCount }
    }

    /**
     * Get or create a provider instance
     * @param {string} type - Provider type (p12, pem, aws-kms, etc.)
     * @param {object} config - Provider configuration
     * @param {function} factory - Factory function to create provider if not cached
     * @returns {Promise<BaseProvider>}
     */
    async get(type, config, factory) {
        const key = this._getCacheKey(type, config);
        
        // Check if cached and not expired
        if (this.cache.has(key)) {
            const entry = this.cache.get(key);
            if (!this._isExpired(entry)) {
                entry.accessCount++;
                entry.lastAccess = Date.now();
                return entry.provider;
            } else {
                // Expired, destroy and remove it
                this._destroyEntry(entry);
                this.cache.delete(key);
            }
        }

        // Create new provider instance
        const provider = await factory();
        
        // Manage cache size (LRU eviction if needed)
        if (this.cache.size >= this.maxSize) {
            this._evictLRU();
        }

        // Store in cache
        this.cache.set(key, {
            provider,
            timestamp: Date.now(),
            lastAccess: Date.now(),
            accessCount: 1,
        });

        return provider;
    }

    /**
     * Clear the entire cache
     */
    clear() {
        for (const entry of this.cache.values()) {
            this._destroyEntry(entry);
        }
        this.cache.clear();
    }

    /**
     * Get cache statistics
     * @returns {object}
     */
    getStats() {
        const entries = Array.from(this.cache.values());
        return {
            size: this.cache.size,
            totalAccesses: entries.reduce((sum, e) => sum + e.accessCount, 0),
            oldestEntry: entries.length > 0 ? Math.min(...entries.map(e => e.timestamp)) : null,
            ttl: this.ttl,
        };
    }

    /**
     * Internal: Destroy a cached provider instance.
     * Safely calls destroy() if the provider supports it.
     * @private
     */
    _destroyEntry(entry) {
        if (entry?.provider && typeof entry.provider.destroy === 'function') {
            entry.provider.destroy().catch(() => {});
        }
    }

    /**
     * Internal: Generate cache key from type and config
     * @private
     */
    _getCacheKey(type, config) {
        // Hash the full config (including sensitive fields) to prevent cache
        // collisions where different keys/passwords would return the wrong provider.
        // Binary Buffers can't be JSON.stringify'd, so serialize them as hex.
        const safeConfig = {};
        for (const [key, value] of Object.entries({ type, ...config })) {
            safeConfig[key] = Buffer.isBuffer(value) ? value.toString('hex') : value;
        }
        const configStr = JSON.stringify(safeConfig);
        const hash = crypto.createHash('sha256').update(configStr).digest('hex');
        return `${type}:${hash}`;
    }

    /**
     * Internal: Check if cache entry is expired
     * @private
     */
    _isExpired(entry) {
        const age = Date.now() - entry.timestamp;
        return age > this.ttl;
    }

    /**
     * Internal: Evict least recently used entry
     * @private
     */
    _evictLRU() {
        let lruKey = null;
        let lruTime = Infinity;

        for (const [key, entry] of this.cache.entries()) {
            if (entry.lastAccess < lruTime) {
                lruTime = entry.lastAccess;
                lruKey = key;
            }
        }

        if (lruKey) {
            const entry = this.cache.get(lruKey);
            this._destroyEntry(entry);
            this.cache.delete(lruKey);
        }
    }
}

