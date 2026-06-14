// src/providers/BaseProvider.js

import {
    PdfSignerError,
    ValidationError,
    ProviderError,
} from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { CertificateValidator } from "../utils/CertificateValidator.js";

/**
 * Abstract base class for all signing providers.
 *
 * Provides the interface for different signing backends and
 * shared initialization template methods.
 *
 * @abstract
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

        this.certificatePem = null;
        this.certificateChainPems = [];
    }

    /**
     * Initialize the provider
     * @abstract
     */
    async initialize() {
        throw new PdfSignerError(
            "initialize() must be implemented by subclass",
            "NOT_IMPLEMENTED",
        );
    }

    /**
     * Sign data using the provider's private key
     * @abstract
     */
    async sign(_dataToSign, _algorithm) {
        throw new PdfSignerError(
            "sign() must be implemented by subclass",
            "NOT_IMPLEMENTED",
        );
    }

    /**
     * Get the signing certificate chain as PEM array
     */
    async getCertificateChain() {
        this.ensureInitialized();
        return this.certificateChainPems;
    }

    /**
     * Set the certificate chain and perform basic validation
     */
    setCertificates(leafPem, chainPems = []) {
        if (!leafPem)
            throw new ValidationError("Leaf certificate PEM is required");
        this.certificatePem = leafPem;
        this.certificateChainPems =
            chainPems.length > 0 ? chainPems : [leafPem];
    }

    /**
     * Cleanup resources
     */
    async destroy() {
        this.initialized = false;
        this.certificatePem = null;
        this.certificateChainPems = [];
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
     */
    validateSigningCertificate(cert) {
        CertificateValidator.validateForSigning(cert, { logger: this.logger });
    }

    /**
     * Validate a certificate chain's integrity and signatures.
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
     * Finalize certificates: validate leaf, validate chain, set certificates, clear secrets.
     * Template method that PemProvider, P12Provider, and KMSProvider all follow.
     *
     * @param {pkijs.Certificate[]} sortedChain - Certificate chain with leaf first
     * @param {object} [opts]
     * @param {boolean} [opts.skipValidation] - Skip cert/chain validation
     */
    async finalizeCertificates(sortedChain, opts = {}) {
        await CertificateUtils.initProviderCertificates(
            this,
            sortedChain,
            opts,
        );
    }

    /**
     * Mark provider as initialized and log.
     * @param {pkijs.Certificate|string|Buffer} [cert] - Certificate or PEM string
     */
    markInitialized(cert) {
        this.initialized = true;
        let cn = "unknown";
        try {
            if (cert && typeof cert === "object" && cert.notBefore) {
                cn = CertificateUtils.getSubjectCN(cert);
            } else if (
                cert &&
                (typeof cert === "string" || Buffer.isBuffer(cert))
            ) {
                const parsed = CertificateUtils.fromPem(
                    typeof cert === "string" ? cert : cert.toString("utf-8"),
                );
                cn = CertificateUtils.getSubjectCN(parsed);
            }
        } catch {
            // Cert may be a fake/invalid value in tests — use "unknown"
        }
        this.logger.info(
            `${this.constructor.name} initialized with cert: ${cn}`,
        );
    }

    /**
     * Clear sensitive configuration data after initialization.
     *
     * Override in subclasses to clear provider-specific sensitive fields.
     * The base implementation is intentionally a no-op — knowing about
     * every subclass's internals would create a fragile coupling.
     */
    clearSensitiveData() {
        // Subclasses should override this with provider-specific fields.
    }

    /**
     * Wrap provider operation errors consistently.
     */
    _wrapError(error, operation) {
        if (
            error instanceof ValidationError ||
            error instanceof PdfSignerError
        ) {
            return error;
        }
        return new ProviderError(
            `${this.constructor.name} ${operation} failed: ${error.message}`,
            this.constructor.name,
            error,
        );
    }
}
