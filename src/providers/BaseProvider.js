// src/providers/BaseProvider.js

import { PdfSignerError, ValidationError } from "../utils/Errors.js";

/**
 * Abstract base class for all signing providers
 * All providers must implement these methods
 */
export class BaseProvider {
    constructor(config) {
        if (new.target === BaseProvider) {
            throw new PdfSignerError(
                "BaseProvider is abstract and cannot be instantiated directly",
                "ABSTRACT_CLASS_ERROR",
            );
        }
        this.config = config;
        this.initialized = false;
    }

    /**
     * Initialize the provider (connect to HSM, load keys, etc.)
     * @returns {Promise<void>}
     */
    async initialize() {
        throw new PdfSignerError("initialize() must be implemented by subclass", "NOT_IMPLEMENTED");
    }

    /**
     * Sign data using the provider's private key
     * @param {Buffer} dataToSign - The hash/data to sign
     * @param {string} algorithm - Signing algorithm (e.g., 'SHA256withRSA')
     * @returns {Promise<Buffer>} - The signature bytes
     */
    async sign(dataToSign, algorithm) {
        throw new PdfSignerError("sign() must be implemented by subclass", "NOT_IMPLEMENTED");
    }

    /**
     * Get the signing certificate chain
     * @returns {Promise<string[]>} - Array of PEM certificates (leaf first)
     */
    async getCertificateChain() {
        throw new PdfSignerError(
            "getCertificateChain() must be implemented by subclass",
            "NOT_IMPLEMENTED",
        );
    }

    /**
     * Get the signing certificate
     * @returns {Promise<string>} - PEM certificate
     */
    async getCertificate() {
        throw new PdfSignerError("getCertificate() must be implemented by subclass", "NOT_IMPLEMENTED");
    }

    /**
     * Cleanup resources (close connections, sessions, etc.)
     * @returns {Promise<void>}
     */
    async destroy() {
        // Optional cleanup - override if needed
        this.initialized = false;
    }

    /**
     * Check if provider is ready
     * @returns {boolean}
     */
    isReady() {
        return this.initialized;
    }

    /**
     * Validate provider is initialized before operations
     */
    ensureInitialized() {
        if (!this.initialized) {
            throw new ValidationError(
                `Provider ${this.constructor.name} is not initialized. Call initialize() first.`,
            );
        }
    }
}
