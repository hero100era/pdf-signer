// src/providers/BaseProvider.js

import { PdfSignerError, ValidationError, ProviderError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { CertificateValidator } from "../utils/CertificateValidator.js";

/**
 * Abstract base class for all signing providers.
 * 
 * Provides the interface for different signing backends:
 * - PemProvider: PEM-formatted certificates and keys
 * - P12Provider: PKCS#12 (.p12/.pfx) files
 * - SoftHSMProvider: PKCS#11 HSM integration
 * - KMSProvider (aws-driver): AWS Key Management Service
 * - KMSProvider (cloud-kms-driver): Google Cloud KMS
 * - KMSProvider (azure-kv-driver): Azure Key Vault
 * 
 * @abstract
 * @example
 * class MyProvider extends BaseProvider {
 *     async initialize() {
 *         // Load certificates and keys
 *         this.setCertificates(leafPem, chainPems);
 *         this.initialized = true;
 *     }
 *     
 *     async sign(dataToSign, algorithm) {
 *         this.ensureInitialized();
 *         // Return signature as Buffer
 *     }
 * }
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
        this.isQSCD = config.isQSCD || false;
        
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
    async sign(_dataToSign, _algorithm) {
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

    /**
     * Validate that the signing certificate is suitable for PDF signing.
     * Checks:
     * 1. Certificate is not a CA (end-entity only)
     * 2. Key Usage allows digital signatures
     *
     * @param {pkijs.Certificate} cert - The certificate to validate
     * @throws {ValidationError} If certificate is invalid for signing
     */
    validateSigningCertificate(cert) {
        CertificateValidator.validateForSigning(cert, { logger: this.logger });
    }

    /**
     * Validate a certificate chain's integrity and signatures.
     * @param {pkijs.Certificate[]} pkijsChain
     * @throws {ValidationError} If the chain is invalid
     */
    async _validateCertificateChain(pkijsChain) {
        const verifySignatures = this.config.verifyChain !== false;
        const trustedRoots = CertificateUtils.parsePemChain(
            this.config.trustedRoots || "",
        );
        const result = await CertificateUtils.validateChain(pkijsChain, {
            verifySignatures,
            trustedRoots,
        });
        if (!result.valid) {
            throw new ValidationError(
                `Certificate chain validation failed: ${result.reason}`,
            );
        }
    }

    /**
     * Clear sensitive configuration data after initialization
     */
    clearSensitiveData() {
        if (this.config) {
            this.config.keyPassphrase = null;
            this.config.keyPem = null;
            this.config.certPem = null;
            this.config.password = null;
            this.config.p12Buffer = null;
        }
    }

    /**
     * Wrap provider operation errors consistently.
     * Re-throws known error types, wraps unknown errors in ProviderError.
     *
     * @param {Error} error - The caught error
     * @param {string} operation - Operation name for error context
     * @throws {ProviderError|ValidationError|CryptoError}
     */
    _wrapError(error, operation) {
        if (error instanceof ValidationError || error instanceof PdfSignerError) {
            throw error;
        }
        throw new ProviderError(
            `${this.constructor.name} ${operation} failed: ${error.message}`,
            this.constructor.name,
            error,
        );
    }
}
