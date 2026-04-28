import * as asn1js from "asn1js";
import { CertificateUtils } from "./CertificateUtils.js";
import { defaultLogger } from "./Logger.js";
import { ValidationError } from "./Errors.js";
import {
    CERTIFICATE_EXTENSIONS,
    EXTENDED_KEY_USAGES,
    EIDAS_POLICY_OIDS,
    DEPRECATED_ALGORITHMS,
} from "../core/oids.js";

/**
 * Validates X.509 certificates for PDF signing suitability.
 * Checks key usage, key size, algorithms, and eIDAS compliance.
 *
 * Extracted from BaseProvider to keep the provider hierarchy lean
 * and make validation independently testable.
 */
export class CertificateValidator {
    /**
     * Validate that a certificate is suitable for PDF signing.
     *
     * @param {pkijs.Certificate} cert
     * @param {Object} [options]
     * @param {import("./Logger.js").Logger} [options.logger]
     * @throws {ValidationError} if the cert is not valid for signing
     */
    static validateForSigning(cert, options = {}) {
        const log = options.logger || defaultLogger;

        if (CertificateUtils.isCA(cert)) {
            throw new ValidationError(
                "The leaf certificate is marked as a CA certificate. " +
                    "PDF signing requires an end-entity certificate.",
            );
        }

        if (CertificateUtils.isExpired(cert)) {
            log.warn(
                "The certificate has expired. Signing with a signingTime within the validity period is still allowed.",
            );
        }

        CertificateValidator._validateKeyUsage(cert, log);
        CertificateValidator._validateExtendedKeyUsage(cert, log);
        CertificateValidator._validatePolicies(cert, log);
        CertificateValidator._validateKeyStrength(cert);
        CertificateValidator._validateSigningAlgorithm(cert, log);
    }

    // ── Key Usage ──────────────────────────────────────────────────────────

    static _validateKeyUsage(cert) {
        const kuExt = cert.extensions?.find(
            (e) => e.extnID === CERTIFICATE_EXTENSIONS.KEY_USAGE,
        );
        if (!kuExt) return;

        try {
            const kuAsn1 = asn1js.fromBER(kuExt.extnValue.valueBlock.valueHex);
            if (kuAsn1.offset === -1)
                throw new ValidationError(
                    "Failed to parse Key Usage extension - certificate may be malformed",
                );

            const ku = kuAsn1.result;
            if (ku.valueBlock?.valueHex?.byteLength > 0) {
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
            throw new ValidationError(
                "Failed to parse Key Usage extension: " + e.message,
            );
        }
    }

    // ── Extended Key Usage ─────────────────────────────────────────────────

    static _validateExtendedKeyUsage(cert, log) {
        const ekuExt = cert.extensions?.find(
            (e) => e.extnID === CERTIFICATE_EXTENSIONS.EXTENDED_KEY_USAGE,
        );
        if (!ekuExt) return;

        try {
            const ekuAsn1 = asn1js.fromBER(
                ekuExt.extnValue.valueBlock.valueHex,
            );
            const ekus = ekuAsn1.result.valueBlock.value.map((v) =>
                v.valueBlock.toString(),
            );

            const hasPdfSigning = ekus.includes(
                EXTENDED_KEY_USAGES.PDF_SIGNING,
            );
            const hasDocSigning = ekus.includes(
                EXTENDED_KEY_USAGES.DOCUMENT_SIGNING,
            );

            if (!hasPdfSigning && !hasDocSigning && ekus.length > 0) {
                log.warn(
                    "Certificate EKU does not explicitly include pdfSigning or documentSigning.",
                );
            }
        } catch (e) {
            log.warn(`Failed to parse EKU: ${e.message}`);
        }
    }

    // ── Certificate Policies ───────────────────────────────────────────────

    static _validatePolicies(cert, log) {
        const policyExt = cert.extensions?.find(
            (e) => e.extnID === CERTIFICATE_EXTENSIONS.CERTIFICATE_POLICIES,
        );
        if (!policyExt) return;

        try {
            const polAsn1 = asn1js.fromBER(
                policyExt.extnValue.valueBlock.valueHex,
            );
            const policies = polAsn1.result.valueBlock.value.map((p) =>
                p.valueBlock.value[0].valueBlock.toString(),
            );

            const isEidasPolicy = policies.some((p) =>
                Object.values(EIDAS_POLICY_OIDS).includes(p),
            );
            if (!isEidasPolicy) {
                log.info(
                    "Certificate does not contain standard eIDAS Policy OIDs.",
                );
            }
        } catch (e) {
            log.warn(`Failed to parse Certificate Policies: ${e.message}`);
        }
    }

    // ── Key Strength ───────────────────────────────────────────────────────

    static _validateKeyStrength(cert) {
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
            // Don't reject unknown algorithms — future-proofing for post-quantum
        }
    }

    // ── Signing Algorithm ──────────────────────────────────────────────────

    static _validateSigningAlgorithm(cert, log) {
        const certSigAlg = cert.signatureAlgorithm?.algorithmId;
        const deprecated = [
            DEPRECATED_ALGORITHMS.MD5_WITH_RSA,
            DEPRECATED_ALGORITHMS.MD2_WITH_RSA,
            DEPRECATED_ALGORITHMS.SHA1_WITH_RSA,
        ];

        if (deprecated.includes(certSigAlg)) {
            log.warn(
                `Certificate is signed with deprecated algorithm (${certSigAlg}). ` +
                    "This may not be compliant with eIDAS requirements per ETSI TS 119 312.",
            );
        }
    }
}
