/**
 * ProviderPool - Cache provider instances with TTL
 *
 * Optimizes repeated signing operations by caching provider instances
 * and reusing them across multiple sign() calls.
 *
 * Expected improvement: 50-100ms faster for repeated operations
 */

import crypto from 'crypto';
import { CacheManager } from '../utils/CacheManager.js';

export class ProviderPool {
    constructor(options = {}) {
        this.ttl = options.ttl || 5 * 60 * 1000;
        this.maxSize = options.maxSize || 10;
        this.cache = new CacheManager({
            ttl: this.ttl,
            maxSize: this.maxSize,
            trackAccess: true,
            onEvict: (provider) => {
                if (provider && typeof provider.destroy === 'function') {
                    provider.destroy().catch(() => {});
                }
            },
        });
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

        const cached = this.cache.get(key);
        if (cached !== undefined) {
            return cached;
        }

        const provider = await factory();
        this.cache.set(key, provider);
        return provider;
    }

    /**
     * Clear the entire cache
     */
    clear() {
        this.cache.clear();
    }

    /**
     * Get cache statistics
     * @returns {object}
     */
    getStats() {
        const stats = this.cache.getStats();
        return {
            size: stats.size,
            totalAccesses: stats.totalAccesses || 0,
            oldestEntry: stats.oldestTimestamp,
            ttl: stats.ttl,
        };
    }

    // ── Private ──────────────────────────────────────────────────────────────

    _getCacheKey(type, config) {
        const safeConfig = {};
        for (const [key, value] of Object.entries({ type, ...config })) {
            safeConfig[key] = Buffer.isBuffer(value) ? value.toString('hex') : value;
        }
        const configStr = JSON.stringify(safeConfig);
        const hash = crypto.createHash('sha256').update(configStr).digest('hex');
        return `${type}:${hash}`;
    }
}
