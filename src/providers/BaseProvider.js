// src/providers/BaseProvider.js

import * as asn1js from "asn1js";
import { PdfSignerError, ValidationError, ProviderError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { CERTIFICATE_EXTENSIONS, EXTENDED_KEY_USAGES, EIDAS_POLICY_OIDS, DEPRECATED_ALGORITHMS } from "../core/oids.js";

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
        if (CertificateUtils.isCA(cert)) {
            throw new ValidationError(
                "The leaf certificate is marked as a CA certificate. " +
                "PDF signing requires an end-entity certificate.",
            );
        }

        // Check certificate validity period (eIDAS requirement)
        if (CertificateUtils.isExpired(cert)) {
            throw new ValidationError(
                "The certificate has expired. " +
                "eIDAS requires a valid certificate within its validity period.",
            );
        }

        // Check certificate not yet valid
        const now = new Date();
        if (now < cert.notBefore.value) {
            throw new ValidationError(
                "The certificate is not yet valid. " +
                "eIDAS requires a certificate within its validity period.",
            );
        }

        // Check Key Usage
        const kuExt = cert.extensions?.find(e => e.extnID === CERTIFICATE_EXTENSIONS.KEY_USAGE);
        if (kuExt) {
            try {
                const kuAsn1 = asn1js.fromBER(kuExt.extnValue.valueBlock.valueHex);
                if (kuAsn1.offset === -1) throw new ValidationError("Failed to parse Key Usage extension - certificate may be malformed");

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
                throw new ValidationError("Failed to parse Key Usage extension: " + e.message);
            }
        }

        // Check Extended Key Usage (EKU)
        const ekuExt = cert.extensions?.find(e => e.extnID === CERTIFICATE_EXTENSIONS.EXTENDED_KEY_USAGE);
        if (ekuExt) {
            try {
                const ekuAsn1 = asn1js.fromBER(ekuExt.extnValue.valueBlock.valueHex);
                const ekus = ekuAsn1.result.valueBlock.value.map(v => v.valueBlock.toString());
                
                const hasPdfSigning = ekus.includes(EXTENDED_KEY_USAGES.PDF_SIGNING);
                const hasDocSigning = ekus.includes(EXTENDED_KEY_USAGES.DOCUMENT_SIGNING);
                
                // Note: Many CA certificates don't yet have id-kp-pdfSigning, 
                // but some QTSPs require it. We log a warning if missing but don't throw 
                // unless it is the only purpose of the check.
                if (!hasPdfSigning && !hasDocSigning && ekus.length > 0) {
                    this.logger.warn("Certificate EKU does not explicitly include pdfSigning or documentSigning.");
                }
            } catch (e) {
                this.logger.warn(`Failed to parse EKU: ${e.message}`);
            }
        }

        // Check eIDAS Policies (Policy validation is optional but recommended)
        const policyExt = cert.extensions?.find(e => e.extnID === CERTIFICATE_EXTENSIONS.CERTIFICATE_POLICIES);
        if (policyExt) {
            try {
                const polAsn1 = asn1js.fromBER(policyExt.extnValue.valueBlock.valueHex);
                const policies = polAsn1.result.valueBlock.value.map(p => p.valueBlock.value[0].valueBlock.toString());
                
                const isEidasPolicy = policies.some(p => Object.values(EIDAS_POLICY_OIDS).includes(p));
                if (!isEidasPolicy) {
                    this.logger.info("Certificate does not contain standard eIDAS Policy OIDs.");
                }
            } catch (e) {
                this.logger.warn(`Failed to parse Certificate Policies: ${e.message}`);
            }
        }

        // Check Key Size and Algorithm (eIDAS Requirement: ETSI TS 119 312)
        const keyInfo = CertificateUtils.getPublicKeyInfo(cert);
        if (keyInfo.algorithm === "RSA") {
            if (keyInfo.bitLength < 2048) {
                throw new ValidationError(
                    `Insecure RSA key size (${keyInfo.bitLength} bits). ` +
                    "eIDAS requires a minimum of 2048 bits for compliant signatures.",
                );
            }
        } else if (keyInfo.algorithm === "ECDSA") {
            const allowedCurves = ["P-256", "P-384", "P-521", "Ed25519"];
            if (!allowedCurves.includes(keyInfo.curve)) {
                throw new ValidationError(
                    `Unsupported or insecure EC curve (${keyInfo.curve || "unknown"}). ` +
                    "eIDAS requires P-256, P-384, or P-521.",
                );
            }
        } else {
            this.logger.warn(`Unknown public key algorithm: ${keyInfo.algorithm}. Proceeding with caution.`);
        }

        // Check certificate signature algorithm (eIDAS Requirement: ETSI TS 119 312)
        // The certificate should not be signed with deprecated algorithms
        const certSigAlg = cert.signatureAlgorithm?.algorithmId;
        const deprecatedAlgorithms = [
            DEPRECATED_ALGORITHMS.MD5_WITH_RSA,
            DEPRECATED_ALGORITHMS.MD2_WITH_RSA,
            DEPRECATED_ALGORITHMS.SHA1_WITH_RSA,
        ];
        
        if (deprecatedAlgorithms.includes(certSigAlg)) {
            this.logger.warn(
                `Certificate is signed with deprecated algorithm (${certSigAlg}). ` +
                "This may not be compliant with eIDAS requirements per ETSI TS 119 312."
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
