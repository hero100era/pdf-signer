// src/providers/BaseProvider.js

import { PdfSignerError, ValidationError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";

/**
 * Abstract base class for all signing providers
 */
export class BaseProvider {
    constructor(config = {}) {
        if (new.target === BaseProvider) {
            throw new PdfSignerError(
                "BaseProvider is abstract and cannot be instantiated directly",
                "ABSTRACT_CLASS_ERROR",
            );
        }
        this.config = config;
        this.logger = config.logger || defaultLogger;
        this.initialized = false;
        
        // Shared state
        this.certificatePem = null;
        this.certificateChainPems = [];
    }

    /**
     * Initialize the provider
     */
    async initialize() {
        throw new PdfSignerError("initialize() must be implemented by subclass", "NOT_IMPLEMENTED");
    }

    /**
     * Sign data using the provider's private key
     */
    async sign(dataToSign, algorithm) {
        throw new PdfSignerError("sign() must be implemented by subclass", "NOT_IMPLEMENTED");
    }

    /**
     * Get the signing certificate chain as PEM array
     */
    async getCertificateChain() {
        this.ensureInitialized();
        return this.certificateChainPems;
    }

    /**
     * Get the leaf signing certificate as PEM
     */
    async getCertificate() {
        this.ensureInitialized();
        return this.certificatePem || this.certificateChainPems[0];
    }

    /**
     * Set the certificate chain and perform basic validation
     */
    setCertificates(leafPem, chainPems = []) {
        if (!leafPem) throw new ValidationError("Leaf certificate PEM is required");
        this.certificatePem = leafPem;
        this.certificateChainPems = chainPems.length > 0 ? chainPems : [leafPem];
    }

    /**
     * Cleanup resources
     */
    async destroy() {
        this.initialized = false;
        this.certificatePem = null;
        this.certificateChainPems = [];
    }

    isReady() {
        return this.initialized;
    }

    ensureInitialized() {
        if (!this.initialized) {
            throw new ValidationError(
                `Provider ${this.constructor.name} is not initialized. Call initialize() first.`,
            );
        }
    }
}
