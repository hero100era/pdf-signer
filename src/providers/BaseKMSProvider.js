/**
 * Abstract base class for all KMS-based signing providers.
 * 
 * Provides common functionality for cloud key management services:
 * - AWS KMS
 * - Google Cloud KMS
 * - Azure Key Vault
 * 
 * Eliminates code duplication across KMS providers by centralizing:
 * - Hash computation
 * - Certificate management
 * - Error handling
 * - Initialization patterns
 * 
 * @abstract
 * @extends {BaseProvider}
 */
import { BaseProvider } from "./BaseProvider.js";
import crypto from "crypto";
import {
    createInitError,
    createSignError,
    createMissingConfigError,
    ProviderError,
    ValidationError,
} from "../utils/Errors.js";
import {
    assertSupportedSignatureAlgorithm,
    getNodeHashName,
} from "../core/algorithms.js";

export class BaseKMSProvider extends BaseProvider {
    constructor(config) {
        super(config);
        if (new.target === BaseKMSProvider) {
            throw new ProviderError(
                "BaseKMSProvider is abstract and cannot be instantiated directly",
                "ABSTRACT_CLASS_ERROR"
            );
        }
    }

    /**
     * Compute the cryptographic digest of data using the specified algorithm.
     * This is used by KMS services that sign pre-computed digests.
     * 
     * @param {Buffer} data - Data to hash
     * @param {string} algorithm - Signature algorithm (e.g., "SHA256withRSA")
     * @returns {Buffer} Hash digest
     */
    computeDigest(data, algorithm) {
        return crypto
            .createHash(getNodeHashName(algorithm))
            .update(data)
            .digest();
    }

    /**
     * Initialize certificates from configuration.
     * Common pattern for all KMS providers - they receive certificates
     * as PEM strings since the private key is managed by the KMS.
     * 
     * @throws {ValidationError} If certificatePem is not provided
     */
    initializeCertificates() {
        if (!this.config.certificatePem) {
            throw createMissingConfigError(this.constructor.name, "certificatePem");
        }

        this.setCertificates(
            this.config.certificatePem,
            this.config.certificateChainPems || [this.config.certificatePem]
        );
    }

    /**
     * Wrap initialization errors with provider context.
     * Subclasses should call this in their initialize() catch block.
     * 
     * @param {Error} error - The caught error
     * @throws {ProviderError|ValidationError}
     */
    handleInitError(error) {
        if (error instanceof ValidationError || error instanceof ProviderError) {
            throw error;
        }
        throw createInitError(this.constructor.name, error.message, error);
    }

    /**
     * Wrap signing errors with provider context.
     * Subclasses should call this in their sign() catch block.
     * 
     * @param {Error} error - The caught error
     * @param {string} operation - Operation description (optional)
     * @throws {ProviderError}
     */
    handleSignError(error) {
        if (error instanceof ValidationError || error instanceof ProviderError) {
            throw error;
        }
        throw createSignError(this.constructor.name, error.message, error);
    }

    /**
     * Abstract method that must be implemented by KMS providers.
     * Should perform the actual remote signing operation.
     * 
     * @abstract
     * @param {Buffer} dataToSign - Data to sign (already hashed for digest-based KMS)
     * @param {string} algorithm - Signature algorithm
     * @returns {Promise<Buffer>} Signature
     */
    async performSign(_dataToSign, _algorithm) {
        throw new ProviderError(
            "performSign() must be implemented by subclass",
            "NOT_IMPLEMENTED"
        );
    }

    /**
     * Template method for signing that handles common logic.
     * Subclasses can override performSign() instead of sign() for customization.
     * 
     * @param {Buffer} dataToSign - Data to sign
     * @param {string} algorithm - Signature algorithm (default: "SHA256withRSA")
     * @returns {Promise<Buffer>} Signature
     */
    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            return await this.performSign(dataToSign, algorithm);
        } catch (error) {
            this.handleSignError(error);
        }
    }
}
