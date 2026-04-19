/**
 * OCSPBatcher - Batch and parallelize OCSP requests
 * 
 * Optimizes multi-signature LTV workflows by:
 * - Batching multiple OCSP requests
 * - Making parallel HTTP requests
 * - Caching responses by certificate hash
 * 
 * Expected improvement: 2-3x faster for multi-signature LTV
 */

import crypto from 'crypto';
import { CertificateUtils } from './CertificateUtils.js';

export class OCSPBatcher {
    constructor(options = {}) {
        this.timeout = options.timeout || 30000; // 30 seconds
        this.maxParallel = options.maxParallel || 5; // Max concurrent requests
        this.responseCache = new Map(); // certHash → { response, timestamp }
        this.cacheTTL = options.cacheTTL || 60 * 60 * 1000; // 1 hour
        this.ocspChecker = options.ocspChecker; // Injected OCSPChecker instance
    }

    /**
     * Get OCSP responses for multiple certificates
     * @param {object[]} certificates - Array of { cert: pkijs.Certificate, issuerCert: pkijs.Certificate }
     * @returns {Promise<object[]>} Array of { cert, issuerCert, ocspResponse: Buffer }
     */
    async getResponses(certificates) {
        if (!certificates || certificates.length === 0) {
            return [];
        }

        // Separate cached and uncached certificates
        const uncached = [];
        const cached = [];

        for (const certData of certificates) {
            const hash = this._getCertHash(certData.cert);
            const cacheEntry = this.responseCache.get(hash);

            if (cacheEntry && !this._isCacheExpired(cacheEntry)) {
                cached.push({
                    ...certData,
                    ocspResponse: cacheEntry.response,
                    fromCache: true,
                });
            } else {
                uncached.push({ ...certData, hash });
            }
        }

        // Fetch uncached responses in parallel batches
        const fetched = await this._fetchInBatches(uncached);

        // Cache the fetched responses
        for (const result of fetched) {
            this.responseCache.set(result.hash, {
                response: result.ocspResponse,
                timestamp: Date.now(),
            });
        }

        // Combine cached and fetched results
        return [...cached, ...fetched];
    }

    /**
     * Clear the response cache
     */
    clearCache() {
        this.responseCache.clear();
    }

    /**
     * Get cache statistics
     * @returns {object}
     */
    getStats() {
        return {
            cachedResponses: this.responseCache.size,
            cacheTTL: this.cacheTTL,
            maxParallel: this.maxParallel,
        };
    }

    /**
     * Internal: Fetch responses in parallel batches
     * @private
     */
    async _fetchInBatches(certificates) {
        const results = [];

        for (let i = 0; i < certificates.length; i += this.maxParallel) {
            const batch = certificates.slice(i, i + this.maxParallel);
            const batchResults = await Promise.all(
                batch.map(certData => this._fetchOCSPResponse(certData))
            );
            results.push(...batchResults);
        }

        return results;
    }

    /**
     * Internal: Fetch OCSP response for a single certificate
     * @private
     */
    async _fetchOCSPResponse(certData) {
        try {
            let ocspResponse;

            // Use injected OCSPChecker if available, otherwise mock
            if (this.ocspChecker && typeof this.ocspChecker.check === 'function') {
                ocspResponse = await this.ocspChecker.check(certData.cert, certData.issuerCert);
            } else {
                // Fallback: return empty buffer (for testing without real OCSP server)
                ocspResponse = Buffer.alloc(0);
            }

            return {
                ...certData,
                ocspResponse,
                fromCache: false,
            };
        } catch (error) {
            // Return error result, let caller decide how to handle
            return {
                ...certData,
                ocspResponse: Buffer.alloc(0),
                error: error.message,
                fromCache: false,
            };
        }
    }

    /**
     * Internal: Get hash of certificate for caching
     * @private
     */
    _getCertHash(cert) {
        let der;
        if (Buffer.isBuffer(cert)) {
            der = cert;
        } else if (cert && typeof cert.toSchema === 'function') {
            // pkijs.Certificate - serialize to DER for a stable cache key
            der = CertificateUtils.toDer(cert);
        } else {
            throw new Error('OCSPBatcher._getCertHash: expected Buffer or pkijs.Certificate');
        }
        return crypto.createHash('sha256').update(der).digest('hex');
    }

    /**
     * Internal: Check if cache entry is expired
     * @private
     */
    _isCacheExpired(entry) {
        return Date.now() - entry.timestamp > this.cacheTTL;
    }
}

// Factory function
export function createOCSPBatcher(options = {}) {
    return new OCSPBatcher(options);
}
