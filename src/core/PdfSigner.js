import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { PDFDocument, PDFName, PDFRef } from "pdf-lib";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { CRLChecker } from "../utils/CRLChecker.js";
import { RFC3161Protocol } from "../utils/RFC3161Protocol.js";
import { defaultLogger } from "../utils/Logger.js";
import {
    ValidationError,
    CryptoError,
    ProviderError,
} from "../utils/Errors.js";
import { setupPkijs } from "../utils/pkijs-setup.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import {
    assertSupportedSignatureAlgorithm,
    getHashAlgorithm,
} from "./algorithms.js";
import {
    SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
    SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP,
} from "./constants.js";
import {
    EIDAS_LEVELS,
    createEIDASParameters,
    isPAdESBaselineCompliant,
} from "./eidas.js";
import { CMS_ATTRIBUTES, HASH_ALGORITHMS } from "./oids.js";

setupPkijs();

/**
 * Main class for signing and verifying PDF documents.
 *
 * Supports multiple signature providers (PEM, P12, HSM, cloud KMS) and
 * optional RFC 3161 timestamping for long-term validation.
 *
 * @example
 * const signer = new PdfSigner({ algorithm: "SHA256withRSA" });
 * const signedPdf = await signer.sign(pdfBuffer, provider, {
 *     reason: "Document Approval",
 *     location: "New York",
 *     pageIndex: 0,
 *     rect: [50, 50, 250, 150],
 * });
 */
export class PdfSigner {
    /**
     * Create a new PdfSigner instance.
     *
     * @param {Object} [options] - Signer configuration options
     * @param {string} [options.algorithm="SHA256withRSA"] - Signature algorithm
     *   (SHA256withRSA, SHA384withRSA, SHA512withRSA, SHA256withECDSA, SHA384withECDSA, SHA512withECDSA)
     * @param {boolean} [options.includeTimestamp=false] - Include RFC 3161 timestamp
     * @param {string} [options.tsaUrl] - Time Stamping Authority URL (or set TSA_URL env var)
     * @param {string} [options.tsaUsername] - TSA authentication username
     * @param {string} [options.tsaPassword] - TSA authentication password
     * @param {number} [options.signaturePlaceholderSize] - Bytes reserved for signature
     * @param {boolean} [options.includeLTV=false] - Include LTV (Long-Term Validation) data
     * @param {boolean} [options.verifyChain=true] - Verify certificate chain during verification
     * @param {import("../utils/Logger.js").Logger} [options.logger] - Custom logger instance
     * @param {string} [options.eidasLevel="baseline"] - eIDAS compliance level
     *   (legacy, baseline, t-level, lt-level, lta-level)
     * @param {Object} [deps] - Dependency injection for testing/customization
     * @param {SignatureHandler} [deps.signatureHandler] - Custom signature handler
     * @param {AdvancedCMSBuilder} [deps.cmsBuilder] - Custom CMS builder
     * @param {SignatureExtractor} [deps.extractor] - Custom signature extractor
     * @param {TimestampProvider} [deps.timestampProvider] - Custom timestamp provider
     * @param {OCSPChecker} [deps.ocspChecker] - Custom OCSP checker
     */
    constructor(options = {}, deps = {}) {
        const eidasParams = createEIDASParameters({
            level: options.eidasLevel || EIDAS_LEVELS.BASELINE,
            includeTimestamp: options.includeTimestamp,
        });

        const includeTimestamp =
            options.includeTimestamp ??
            (eidasParams.includeTimestamp ||
                !!(options.tsaUrl || process.env.TSA_URL));
        const includeLTV =
            options.includeLTV ?? eidasParams.includeValidationData ?? false;
        const verifyChain =
            options.verifyChain ?? true;

        this.logger =
            options.logger &&
            typeof options.logger.info === "function" &&
            typeof options.logger.error === "function"
                ? options.logger
                : defaultLogger;

        this.options = {
            algorithm: options.algorithm || "SHA256withRSA",
            includeTimestamp,
            verifyChain,
            tsaUrl: options.tsaUrl || process.env.TSA_URL || null,
            tsaUsername:
                options.tsaUsername || process.env.TSA_USERNAME || null,
            tsaPassword:
                options.tsaPassword || process.env.TSA_PASSWORD || null,
            signaturePlaceholderSize:
                options.signaturePlaceholderSize ||
                (includeTimestamp
                    ? SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP
                    : SIGNATURE_PLACEHOLDER_SIZE_DEFAULT),
            includeLTV,
            strictLTV: options.strictLTV ?? false,
            eidasLevel: eidasParams.level,
            subFilter: options.subFilter || eidasParams.subFilter,
        };

        assertSupportedSignatureAlgorithm(this.options.algorithm);

        // Dependency injection - use provided deps or create defaults
        this.signatureHandler =
            deps.signatureHandler ||
            new SignatureHandler({
                signaturePlaceholderSize: this.options.signaturePlaceholderSize,
                logger: this.logger,
            });
        this.cmsBuilder = deps.cmsBuilder || new AdvancedCMSBuilder();
        this.extractor =
            deps.extractor || new SignatureExtractor({ logger: this.logger });

        if (this.options.includeTimestamp && this.options.tsaUrl) {
            this.timestampProvider =
                deps.timestampProvider ||
                new TimestampProvider({
                    url: this.options.tsaUrl,
                    username: this.options.tsaUsername,
                    password: this.options.tsaPassword,
                    logger: this.logger,
                });
        }

        if (this.options.includeLTV) {
            this.ocspChecker =
                deps.ocspChecker || new OCSPChecker({ logger: this.logger });
            this.crlChecker =
                deps.crlChecker || new CRLChecker({ logger: this.logger });
        }
    }

    /**
     * Sign a PDF document.
     *
     * @param {Buffer} pdfBuffer - The PDF document to sign
     * @param {import("../providers/BaseProvider.js").BaseProvider} provider - Initialized signature provider
     * @param {Object} [signatureMetadata] - Signature appearance and metadata
     * @param {string} [signatureMetadata.reason] - Reason for signing
     * @param {string} [signatureMetadata.location] - Location of signing
     * @param {string} [signatureMetadata.contactInfo] - Contact information
     * @param {number} [signatureMetadata.pageIndex=0] - Page for signature field (0-indexed)
     * @param {number[]} [signatureMetadata.rect] - Signature field coordinates [x1, y1, x2, y2]
     * @param {string} [signatureMetadata.fieldName] - Custom signature field name
     * @param {Date} [signatureMetadata.signingTime] - Custom signing time
     * @param {boolean} [signatureMetadata.invisible] - Create invisible signature
     * @returns {Promise<Buffer>} The signed PDF document
     * @throws {ValidationError} If input validation fails
     * @throws {CryptoError} If cryptographic operations fail
     */
    async sign(pdfBuffer, provider, signatureMetadata = {}) {
        if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
            throw new ValidationError("pdfBuffer must be a Buffer");
        }

        provider.ensureInitialized();

        const certChainPems = await provider.getCertificateChain();
        const leafCert = CertificateUtils.fromPem(certChainPems[0]);
        const signerName = CertificateUtils.getSubjectCN(leafCert);
        const signingTime = signatureMetadata.signingTime || new Date();

        // eIDAS: Validate signing time is within certificate validity period
        if (
            signingTime < leafCert.notBefore.value ||
            signingTime > leafCert.notAfter.value
        ) {
            throw new ValidationError(
                `Signing time ${signingTime.toISOString()} is outside certificate validity period ` +
                    `(${leafCert.notBefore.value.toISOString()} - ${leafCert.notAfter.value.toISOString()}). ` +
                    "eIDAS requires signatures to be created within the certificate's validity period.",
            );
        }

        let ltvData = null;
        if (this.options.includeLTV) {
            this.logger.info("[PdfSigner] Fetching LTV data...");
            ltvData = await this._fetchLTVData(certChainPems);
        }

        this.logger.info("[PdfSigner] Preparing PDF...");
        const { pdfBytes, byteRange, signatureOffset, signatureLength } =
            await this.signatureHandler.preparePDF(pdfBuffer, {
                ...signatureMetadata,
                signerName,
                signingTime,
                ltvData,
                subFilter: this.options.subFilter,
                includeTimestamp: this.options.includeTimestamp,
            });

        const bytesToSign = this.signatureHandler.extractBytesToSign(
            pdfBytes,
            byteRange,
        );
        const hashAlgorithm = getHashAlgorithm(this.options.algorithm);

        const authenticatedAttributesBytes =
            this.cmsBuilder.buildAuthenticatedAttributesBytes({
                contentBuffer: bytesToSign,
                hashAlgorithm,
                signingTime,
                signerCert: leafCert,
                eidasLevel: this.options.eidasLevel,
            });

        this.logger.info("[PdfSigner] Signing...");
        const rawSignature = await provider.sign(
            authenticatedAttributesBytes,
            this.options.algorithm,
        );

        let tsaToken = null;
        if (this.timestampProvider) {
            this.logger.info("[PdfSigner] Timestamping...");
            tsaToken = await this.timestampProvider.getTimestamp(
                rawSignature,
                hashAlgorithm,
            );
        }

        this.logger.info("[PdfSigner] Building CMS...");
        const cmsSignature = await this.cmsBuilder.buildSignedData({
            contentBuffer: bytesToSign,
            signature: rawSignature,
            certChainPems,
            signatureAlgorithm: this.options.algorithm,
            hashAlgorithm,
            signingTime,
            tsaResponse: tsaToken,
            ltvData,
            eidasLevel: this.options.eidasLevel,
        });

        if (cmsSignature.length * 2 > signatureLength) {
            throw new CryptoError(
                `CMS size exceeds placeholder. Increase signaturePlaceholderSize.`,
                "cms_too_large",
            );
        }

        const signedPdf = this.signatureHandler.insertSignature(
            pdfBytes,
            cmsSignature,
            signatureOffset,
            signatureLength,
        );

        // Write per-signature VRI entry now that we have the final CMS bytes and signature hash.
        // This must happen after insertSignature so the signature bytes are known.
        if (this.options.includeLTV && ltvData) {
            this.logger.info("[PdfSigner] Adding VRI entry for PAdES-LT...");
            const sigHash = crypto
                .createHash("sha1")
                .update(cmsSignature)
                .digest("hex");

            const pdfDoc = await PDFDocument.load(signedPdf, {
                ignoreEncryption: true,
            });
            const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

            this.signatureHandler.formHandler.addVRI(pdfDoc, sigHash, ltvData);
            const dssRef = pdfDoc.catalog.get(PDFName.of("DSS"));
            const modifiedRefs = [pdfDoc.catalog.ref];
            if (dssRef instanceof PDFRef) modifiedRefs.push(dssRef);

            const ltvPdf =
                await this.signatureHandler.incrementalUpdater.saveIncremental(
                    pdfDoc,
                    signedPdf,
                    modifiedRefs,
                    originalLargestObjNum,
                );

            // Level LTA requires a Document Timestamp covering the entire document
            // including the signature, DSS dictionary, and VRI entries.
            if (this.options.eidasLevel === EIDAS_LEVELS.LTA) {
                this.logger.info(
                    "[PdfSigner] Appending Document Timestamp for PAdES-LTA...",
                );
                return this.addDocumentTimestamp(ltvPdf);
            }

            return ltvPdf;
        }

        // Level LTA without explicit includeLTV — still needs a Document Timestamp
        if (this.options.eidasLevel === EIDAS_LEVELS.LTA) {
            this.logger.info(
                "[PdfSigner] Appending Document Timestamp for PAdES-LTA...",
            );
            return this.addDocumentTimestamp(signedPdf);
        }

        return signedPdf;
    }

    /**
     * Add a Document Timestamp (PAdES-LTA)
     * This covers the entire document including previous signatures and DSS.
     */
    async addDocumentTimestamp(pdfBuffer) {
        if (!this.timestampProvider) {
            throw new ValidationError("LTA level requires timestampProvider");
        }

        const { pdfBytes, byteRange, signatureOffset, signatureLength } =
            await this.signatureHandler.prepareDocumentTimestamp(
                pdfBuffer,
                this.options,
            );

        const bytesToSign = this.signatureHandler.extractBytesToSign(
            pdfBytes,
            byteRange,
        );

        // Document Timestamps contain a raw RFC 3161 TimeStampToken in /Contents
        const hashAlgorithm = getHashAlgorithm(this.options.algorithm);
        const timestampToken = await this.timestampProvider.getTimestamp(
            bytesToSign,
            hashAlgorithm,
        );

        return this.signatureHandler.insertSignature(
            pdfBytes,
            timestampToken,
            signatureOffset,
            signatureLength,
        );
    }

    async _fetchLTVData(certChainPems) {
        const pkijsChain = certChainPems.map((pem) =>
            CertificateUtils.fromPem(pem),
        );
        const certs = pkijsChain.map((cert) => CertificateUtils.toDer(cert));

        const ocsps = [];
        const crls = [];
        const failedChecks = [];

        // Parallelize revocation data fetching
        const revocationPromises = [];
        for (let i = 0; i < pkijsChain.length - 1; i++) {
            const cert = pkijsChain[i];
            const issuer = pkijsChain[i + 1];

            revocationPromises.push(
                this.ocspChecker
                    .check(cert, issuer)
                    .then(async (res) => {
                        if (res && res.status === "good" && res.responseBytes) {
                            ocsps.push(res.responseBytes);
                        } else if (res && res.status === "revoked") {
                            const msg = `Certificate ${i} (${CertificateUtils.getSubjectCN(cert)}) is REVOKED`;
                            this.logger.error(msg);
                            throw new ValidationError(msg);
                        } else {
                            // Fallback to CRL
                            this.logger.info(
                                `OCSP not available or failed for cert ${i}, trying CRL...`,
                            );
                            const crlRes = await this.crlChecker.check(
                                cert,
                                issuer,
                            );
                            if (
                                crlRes &&
                                crlRes.status === "good" &&
                                crlRes.responseBytes
                            ) {
                                crls.push(crlRes.responseBytes);
                            } else if (crlRes && crlRes.status === "revoked") {
                                const msg = `Certificate ${i} (${CertificateUtils.getSubjectCN(cert)}) is REVOKED (CRL)`;
                                this.logger.error(msg);
                                throw new ValidationError(msg);
                            } else {
                                // Both OCSP and CRL failed
                                const cn = CertificateUtils.getSubjectCN(cert);
                                const msg = `Revocation check failed for cert ${i} (${cn}): OCSP=${res?.reason || "failed"}, CRL=${crlRes?.reason || "failed"}`;
                                failedChecks.push({
                                    certIndex: i,
                                    cn,
                                    reason: msg,
                                });
                                if (this.options.strictLTV) {
                                    throw new ValidationError(msg);
                                }
                            }
                        }
                    })
                    .catch((e) => {
                        // Re-throw ValidationErrors (revoked certs)
                        if (e instanceof ValidationError) throw e;

                        const msg = `Revocation check failed for cert ${i}: ${e.message}`;
                        failedChecks.push({ certIndex: i, reason: msg });
                        this.logger.warn(msg);
                        if (this.options.strictLTV) {
                            throw new ProviderError(msg, "RevocationCheck", e);
                        }
                    }),
            );
        }

        await Promise.all(revocationPromises);

        // Log warnings for failed checks (non-strict mode)
        if (failedChecks.length > 0 && !this.options.strictLTV) {
            this.logger.warn(
                `[PdfSigner] LTV data incomplete: ${failedChecks.length} certificate(s) failed revocation check. ` +
                    "Signature may not remain verifiable long-term.",
            );
        }

        return { certs, ocsps, crls };
    }

    /**
     * Verify the most recent signature in a PDF document.
     *
     * @param {Buffer} pdfBuffer - The signed PDF document to verify
     * @returns {Promise<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string}>}
     *   Verification result with validity status and signer info
     */
    async verify(pdfBuffer) {
        const results = await this.verifyAll(pdfBuffer);
        return (
            results[results.length - 1] || {
                valid: false,
                reason: "No signature found",
            }
        );
    }

    /**
     * Verify all signatures in a PDF document.
     *
     * @param {Buffer} pdfBuffer - The signed PDF document to verify
     * @returns {Promise<Array<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string}>>}
     *   Array of verification results, one per signature
     */
    async verifyAll(pdfBuffer) {
        try {
            const sigInfos = await this.extractor.extractAll(pdfBuffer);
            if (sigInfos.length === 0)
                return [{ valid: false, reason: "No signature found" }];

            // Load pdfDoc once for DSS/LTV detection across all signatures
            let pdfDoc;
            try {
                pdfDoc = await PDFDocument.load(pdfBuffer, {
                    ignoreEncryption: true,
                });
            } catch (e) {
                this.logger.warn(
                    `Failed to load PDF for LTV detection: ${e.message}`,
                );
            }

            const results = [];
            for (const sigInfo of sigInfos) {
                try {
                    const bytesToVerify =
                        this.signatureHandler.extractBytesToSign(
                            pdfBuffer,
                            sigInfo.byteRange,
                        );
                    const cms = pkijs.ContentInfo.fromBER(
                        BufferUtils.toArrayBuffer(sigInfo.signature),
                    );
                    const signedData = new pkijs.SignedData({
                        schema: cms.content,
                    });

                    const checkChain = this.options.verifyChain;
                    const result = await signedData.verify({
                        signer: 0,
                        data: BufferUtils.toArrayBuffer(bytesToVerify),
                        checkChain,
                    });

                    const isValid =
                        result === true || result?.signatureVerify === true;

                    // eIDAS Compliance Verification
                    const signerInfo = signedData.signerInfos[0];
                    const signedAttrs =
                        signerInfo.signedAttrs?.attributes || [];
                    const unsignedAttrs =
                        signerInfo.unsignedAttrs?.attributes || [];

                    const hasSigningCertificateV2 = signedAttrs.some(
                        (attr) =>
                            attr.type === CMS_ATTRIBUTES.SIGNING_CERTIFICATE_V2,
                    );
                    const hasContentType = signedAttrs.some(
                        (attr) => attr.type === CMS_ATTRIBUTES.CONTENT_TYPE,
                    );
                    const hasMessageDigest = signedAttrs.some(
                        (attr) => attr.type === CMS_ATTRIBUTES.MESSAGE_DIGEST,
                    );

                    const tspAttr = unsignedAttrs.find(
                        (attr) => attr.type === CMS_ATTRIBUTES.TIMESTAMP_TOKEN,
                    );
                    const hasTimestamp = !!tspAttr;
                    let timestampValid = false;
                    let timestampError = null;

                    const subFilterStr = sigInfo.subFilter?.toString() || "";
                    const subFilter = subFilterStr.startsWith("/")
                        ? subFilterStr.slice(1)
                        : subFilterStr;
                    const isDocTimeStamp =
                        sigInfo.type === "DocTimeStamp" ||
                        subFilter === "ETSI.RFC3161";

                    if (hasTimestamp) {
                        try {
                            const tspToken = Buffer.from(
                                tspAttr.values[0].toBER(false),
                            );
                            const sigValue = Buffer.from(
                                signerInfo.signature.valueBlock.valueHex,
                            );

                            // Extract hash algorithm from TSTInfo's MessageImprint
                            const hashAlg =
                                this._extractTSTInfoHashAlgorithm(tspToken);
                            const sigHash = crypto
                                .createHash(hashAlg)
                                .update(sigValue)
                                .digest();

                            // Validate MessageImprint and nonce in timestamp
                            await RFC3161Protocol.validateToken(
                                tspToken,
                                sigHash,
                            );
                            timestampValid = true;
                        } catch (e) {
                            timestampError = `Timestamp validation failed for ${sigInfo.fieldName}: ${e.message}`;
                            this.logger.warn(timestampError);
                        }
                    } else if (isDocTimeStamp) {
                        // For Document Timestamps, the entire signature IS the timestamp token
                        try {
                            const tspToken = sigInfo.signature;
                            const hashAlg =
                                this._extractTSTInfoHashAlgorithm(tspToken);
                            const sigHash = crypto
                                .createHash(hashAlg)
                                .update(bytesToVerify)
                                .digest();

                            await RFC3161Protocol.validateToken(
                                tspToken,
                                sigHash,
                            );
                            timestampValid = true;
                        } catch (e) {
                            timestampError = `DocTimeStamp validation failed for ${sigInfo.fieldName}: ${e.message}`;
                            this.logger.warn(timestampError);
                        }
                    }

                    let hasLTV = false;
                    try {
                        if (pdfDoc) {
                            hasLTV = !!pdfDoc.catalog.get(PDFName.of("DSS"));
                        }
                    } catch (e) {
          this.logger.warn(`Failed to detect DSS for LTV: ${e.message}`);
        }

                    const eidasCompliance = {
                        padesBaseline: isDocTimeStamp
                            ? false
                            : isPAdESBaselineCompliant({
                                  subFilter,
                                  hasSigningCertificateV2,
                                  hasContentType,
                                  hasMessageDigest,
                              }),
                        hasTimestamp: hasTimestamp || isDocTimeStamp,
                        timestampValid,
                        timestampError,
                        hasLTV,
                        eidasLevel: "B-Baseline",
                        isQSCD: this._detectQSCDFromCerts(signedData),
                    };

                    // Determine detected eIDAS level
                    if (hasLTV && isDocTimeStamp) {
                        eidasCompliance.eidasLevel = "LTA";
                    } else if (hasLTV) {
                        eidasCompliance.eidasLevel = "LT";
                    } else if (hasTimestamp && timestampValid) {
                        eidasCompliance.eidasLevel = "T";
                    } else if (hasTimestamp && !timestampValid) {
                        // Timestamp present but invalid - still mark as T-level attempt
                        eidasCompliance.eidasLevel = "T";
                    }

                    // eIDAS: For T-level and above, timestamp MUST be valid
                    if (
                        eidasCompliance.eidasLevel === "T" ||
                        eidasCompliance.eidasLevel === "LT" ||
                        eidasCompliance.eidasLevel === "LTA"
                    ) {
                        if (!timestampValid) {
                            results.push({
                                valid: false,
                                reason:
                                    timestampError ||
                                    "Timestamp validation failed for T-level or above",
                                fieldName: sigInfo.fieldName,
                                eidasCompliance,
                            });
                            continue;
                        }
                    }

                    results.push({
                        valid: isValid,
                        signerInfo: sigInfo,
                        fieldName: sigInfo.fieldName,
                        eidasCompliance,
                    });
                } catch (e) {
                    this.logger.error(
                        `Verification of ${sigInfo.fieldName} failed: ${e.message}`,
                    );
                    results.push({
                        valid: false,
                        reason: e.message,
                        fieldName: sigInfo.fieldName,
                    });
                }
            }

            return results;
        } catch (error) {
            this.logger.error(`Verification failed: ${error.message}`);
            return [{ valid: false, reason: error.message }];
        }
    }

    /**
     * Extract the hash algorithm name from a TSTInfo's MessageImprint.
     * Falls back to "sha256" if parsing fails.
     * @private
     */
    _extractTSTInfoHashAlgorithm(tspTokenBuffer) {
        try {
            const asn1 = asn1js.fromBER(
                BufferUtils.toArrayBuffer(tspTokenBuffer),
            );
            const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
            const signedData = new pkijs.SignedData({
                schema: contentInfo.content,
            });
            const tstInfoAsn1 = asn1js.fromBER(
                signedData.encapContentInfo.eContent.valueBlock.valueHex,
            );
            const tstInfo = new pkijs.TSTInfo({ schema: tstInfoAsn1.result });

            const hashAlgOid = tstInfo.messageImprint.hashAlgorithm.algorithmId;

            // Map OID to Node.js hash algorithm name
            const oidToHash = {
                [HASH_ALGORITHMS.SHA1]: "sha1",
                [HASH_ALGORITHMS.SHA256]: "sha256",
                [HASH_ALGORITHMS.SHA384]: "sha384",
                [HASH_ALGORITHMS.SHA512]: "sha512",
            };

            return oidToHash[hashAlgOid] || "sha256";
        } catch {
            return "sha256";
        }
    }

    /**
     * Detect QSCD status from certificates embedded in the CMS SignedData.
     * Checks QC Statements extension for id-etsi-qcs-QcSSCD.
     * @private
     */
    _detectQSCDFromCerts(signedData) {
        try {
            if (
                !signedData.certificates ||
                signedData.certificates.length === 0
            )
                return false;
            const leafCert = signedData.certificates[0];
            return CertificateUtils.getQCStatements(leafCert).onQSCD;
        } catch {
            return false;
        }
    }
}
