import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { PDFDocument, PDFName, PDFArray } from "pdf-lib";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { Logger, defaultLogger } from "../utils/Logger.js";
import { ValidationError, CryptoError, StructureError } from "../utils/Errors.js";
import { setupPkijs } from "../utils/pkijs-setup.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import {
    assertSupportedSignatureAlgorithm,
    getHashAlgorithm,
} from "./algorithms.js";
import {
    SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
    SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP,
} from "./constants.js";

setupPkijs();

export class PdfSigner {
    /**
     * @param {Object} options - Signer configuration options
     * @param {Object} deps - Optional dependency injection for testing/customization
     * @param {SignatureHandler} deps.signatureHandler - Custom signature handler
     * @param {AdvancedCMSBuilder} deps.cmsBuilder - Custom CMS builder
     * @param {SignatureExtractor} deps.extractor - Custom signature extractor
     * @param {TimestampProvider} deps.timestampProvider - Custom timestamp provider
     * @param {OCSPChecker} deps.ocspChecker - Custom OCSP checker
     */
    constructor(options = {}, deps = {}) {
        const includeTimestamp = options.includeTimestamp ?? !!(options.tsaUrl || process.env.TSA_URL);
        const verifyChain = options.verifyChain !== undefined ? options.verifyChain : true;

        this.logger = options.logger instanceof Logger ? options.logger : defaultLogger;
        
        this.options = {
            algorithm: "SHA256withRSA",
            includeTimestamp,
            verifyChain,
            tsaUrl: options.tsaUrl || process.env.TSA_URL || null,
            tsaUsername: options.tsaUsername || process.env.TSA_USERNAME || null,
            tsaPassword: options.tsaPassword || process.env.TSA_PASSWORD || null,
            signaturePlaceholderSize: options.signaturePlaceholderSize || (includeTimestamp ? SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP : SIGNATURE_PLACEHOLDER_SIZE_DEFAULT),
            includeLTV: options.includeLTV || false,
        };

        assertSupportedSignatureAlgorithm(this.options.algorithm);
        
        // Dependency injection - use provided deps or create defaults
        this.signatureHandler = deps.signatureHandler || new SignatureHandler({
            signaturePlaceholderSize: this.options.signaturePlaceholderSize,
            logger: this.logger,
        });
        this.cmsBuilder = deps.cmsBuilder || new AdvancedCMSBuilder();
        this.extractor = deps.extractor || new SignatureExtractor({ logger: this.logger });

        if (this.options.includeTimestamp && this.options.tsaUrl) {
            this.timestampProvider = deps.timestampProvider || new TimestampProvider({
                url: this.options.tsaUrl,
                username: this.options.tsaUsername,
                password: this.options.tsaPassword,
                logger: this.logger,
            });
        }

        if (this.options.includeLTV) {
            this.ocspChecker = deps.ocspChecker || new OCSPChecker({ logger: this.logger });
        }
    }

    async sign(pdfBuffer, provider, signatureMetadata = {}) {
        if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
            throw new ValidationError("pdfBuffer must be a Buffer");
        }

        provider.ensureInitialized();

        const certChainPems = await provider.getCertificateChain();
        const leafCert = CertificateUtils.fromPem(certChainPems[0]);
        const signerName = CertificateUtils.getSubjectCN(leafCert);
        const signingTime = signatureMetadata.signingTime || new Date();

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
            });

        const bytesToSign = this.signatureHandler.extractBytesToSign(pdfBytes, byteRange);
        const hashAlgorithm = getHashAlgorithm(this.options.algorithm);

        const authenticatedAttributesBytes = this.cmsBuilder.buildAuthenticatedAttributesBytes({
            contentBuffer: bytesToSign,
            hashAlgorithm,
            signingTime,
            signerCert: leafCert,
        });

        this.logger.info("[PdfSigner] Signing...");
        const rawSignature = await provider.sign(authenticatedAttributesBytes, this.options.algorithm);

        let tsaToken = null;
        if (this.timestampProvider) {
            this.logger.info("[PdfSigner] Timestamping...");
            tsaToken = await this.timestampProvider.getTimestamp(rawSignature);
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
        });

        if (cmsSignature.length * 2 > signatureLength) {
            throw new CryptoError(`CMS size exceeds placeholder. Increase signaturePlaceholderSize.`, "cms_too_large");
        }

        return this.signatureHandler.insertSignature(pdfBytes, cmsSignature, signatureOffset, signatureLength);
    }

    async _fetchLTVData(certChainPems) {
        const pkijsChain = certChainPems.map(pem => CertificateUtils.fromPem(pem));
        const certs = pkijsChain.map(cert => CertificateUtils.toDer(cert));
        
        // Parallelize OCSP requests
        const ocspPromises = [];
        for (let i = 0; i < pkijsChain.length - 1; i++) {
            const cert = pkijsChain[i];
            const issuer = pkijsChain[i + 1];
            ocspPromises.push(
                this.ocspChecker.check(cert, issuer)
                    .then(res => res?.responseBytes)
                    .catch(e => {
                        this.logger.warn(`OCSP failed for cert ${i}: ${e.message}`);
                        return null;
                    })
            );
        }

        const ocspResults = await Promise.all(ocspPromises);
        const ocsps = ocspResults.filter(Boolean);

        return { certs, ocsps };
    }

    async verify(pdfBuffer) {
        const results = await this.verifyAll(pdfBuffer);
        return results[results.length - 1] || { valid: false, reason: "No signature found" };
    }

    async verifyAll(pdfBuffer) {
        try {
            const sigInfos = await this.extractor.extractAll(pdfBuffer);
            if (sigInfos.length === 0) return [{ valid: false, reason: "No signature found" }];

            const results = [];
            for (const sigInfo of sigInfos) {
                try {
                    const bytesToVerify = this.signatureHandler.extractBytesToSign(pdfBuffer, sigInfo.byteRange);
                    const cms = pkijs.ContentInfo.fromBER(sigInfo.signature.buffer.slice(sigInfo.signature.byteOffset, sigInfo.signature.byteOffset + sigInfo.signature.byteLength));
                    const signedData = new pkijs.SignedData({ schema: cms.content });

                    const checkChain = this.options.verifyChain;
                    const result = await signedData.verify({
                        signer: 0,
                        data: bytesToVerify.buffer.slice(bytesToVerify.byteOffset, bytesToVerify.byteOffset + bytesToVerify.byteLength),
                        checkChain,
                    });

                    const isValid = result === true || result?.signatureVerify === true;
                    results.push({
                        valid: isValid,
                        signerInfo: sigInfo,
                        fieldName: sigInfo.fieldName,
                    });
                } catch (e) {
                    this.logger.error(`Verification of ${sigInfo.fieldName} failed: ${e.message}`);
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
}
