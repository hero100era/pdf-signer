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
import { CacheManager } from './CacheManager.js';

export class OCSPBatcher {
    constructor(options = {}) {
        this.timeout = options.timeout || 30000;
        this.maxParallel = options.maxParallel || 5;
        this.cacheTTL = options.cacheTTL || 60 * 60 * 1000;
        this.ocspChecker = options.ocspChecker;
        this.cache = new CacheManager({ ttl: this.cacheTTL });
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

        const uncached = [];
        const cached = [];

        for (const certData of certificates) {
            const hash = this._getCertHash(certData.cert);
            const cachedResponse = this.cache.get(hash);

            if (cachedResponse !== undefined) {
                cached.push({
                    ...certData,
                    ocspResponse: cachedResponse,
                    fromCache: true,
                });
            } else {
                uncached.push({ ...certData, hash });
            }
        }

        const fetched = await this._fetchInBatches(uncached);

        for (const result of fetched) {
            this.cache.set(result.hash, result.ocspResponse);
        }

        return [...cached, ...fetched];
    }

    clearCache() {
        this.cache.clear();
    }

    getStats() {
        return {
            cachedResponses: this.cache.size,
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

}

// Factory function
export function createOCSPBatcher(options = {}) {
    return new OCSPBatcher(options);
}
