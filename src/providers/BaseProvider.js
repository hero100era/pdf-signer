// src/providers/BaseProvider.js

import * as asn1js from "asn1js";
import { PdfSignerError, ValidationError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { EXTENSION_OIDS } from "../utils/CertificateAttributes.js";

/**
 * Abstract base class for all signing providers.
 * 
 * Provides the interface for different signing backends:
 * - PemProvider: PEM-formatted certificates and keys
 * - P12Provider: PKCS#12 (.p12/.pfx) files
 * - SoftHSMProvider: PKCS#11 HSM integration
 * - AWSKMSProvider: AWS Key Management Service
 * - CloudKMSProvider: Google Cloud KMS
 * - AzureKeyVaultProvider: Azure Key Vault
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
        if (CertificateUtils.isCA(cert)) {
            throw new ValidationError(
                "The leaf certificate is marked as a CA certificate. " +
                "PDF signing requires an end-entity certificate.",
            );
        }

        const ext = cert.extensions?.find(e => e.extnID === EXTENSION_OIDS.KEY_USAGE);
        if (ext) {
            try {
                const kuAsn1 = asn1js.fromBER(ext.extnValue.valueBlock.valueHex);
                if (kuAsn1.offset === -1) return;

                const ku = kuAsn1.result;
                if (ku.valueBlock && ku.valueBlock.valueHex && ku.valueBlock.valueHex.byteLength > 0) {
                    const bits = new Uint8Array(ku.valueBlock.valueHex)[0];
                    if (!(bits & 0x80) && !(bits & 0x40)) {
                        throw new ValidationError(
                            "The certificate key usage does not allow digital signatures. " +
                            "Expected digitalSignature or nonRepudiation/contentCommitment.",
                        );
                    }
                }
            } catch (e) {
                if (e instanceof ValidationError) throw e;
            }
        }
    }

    /**
     * Clear sensitive configuration data after initialization
     */
    clearSensitiveData() {
        if (this.config) {
            this.config.keyPassphrase = "";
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
