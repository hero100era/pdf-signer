import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { PDFDocument, PDFName, PDFArray } from "pdf-lib";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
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
            const sigInfos = await this._extractAllSignatureInfo(pdfBuffer);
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

    async _extractSignatureInfo(pdfBuffer) {
        const infos = await this._extractAllSignatureInfo(pdfBuffer);
        return infos[infos.length - 1] || null;
    }

    async _extractAllSignatureInfo(pdfBuffer) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });

        if (pdfDoc.security?.isEncrypted) {
            this.logger.warn("PDF is encrypted. Verification may be limited.");
        }

        const structuredResults = this._extractAllSignaturesFromStructure(pdfDoc, pdfBuffer);
        if (structuredResults.length > 0) {
            return structuredResults;
        }

        return this._extractSignatureInfoFallbackAll(pdfBuffer);
    }

    _extractAllSignaturesFromStructure(pdfDoc, pdfBuffer) {
        const catalog = pdfDoc.context.lookup(pdfDoc.catalog);
        if (!catalog) {
            this.logger.trace("No catalog found");
            return [];
        }

        const acroForm = catalog.get(PDFName.of("AcroForm"));
        if (!acroForm) {
            this.logger.trace("No AcroForm found");
            return [];
        }

        const acroFormObj = pdfDoc.context.lookup(acroForm);
        if (!acroFormObj) {
            this.logger.trace("Failed to lookup AcroForm");
            return [];
        }

        const fieldsRef = acroFormObj.get(PDFName.of("Fields"));
        if (!fieldsRef) {
            this.logger.trace("No Fields in AcroForm");
            return [];
        }

        const fieldsArray = pdfDoc.context.lookup(fieldsRef);
        if (!(fieldsArray instanceof PDFArray)) {
            this.logger.trace("Fields is not a PDFArray");
            return [];
        }

        const results = [];
        for (let i = 0; i < fieldsArray.size(); i++) {
            const fieldRef = fieldsArray.get(i);
            const field = pdfDoc.context.lookup(fieldRef);
            if (!field) {
                this.logger.trace(`Field at index ${i} could not be looked up`);
                continue;
            }

            const vRef = field.get(PDFName.of("V"));
            if (!vRef) {
                this.logger.trace(`Field at index ${i} has no V entry (not a value-bearing field)`);
                continue;
            }

            const sigDict = pdfDoc.context.lookup(vRef);
            if (!sigDict) {
                this.logger.trace(`Field at index ${i} V entry could not be looked up`);
                continue;
            }

            const fieldType = field.get(PDFName.of("FT"));
            const fieldTypeName = fieldType?.toString();
            if (fieldTypeName !== "/Sig") {
                this.logger.trace(`Field at index ${i} is not a signature field (FT=${fieldTypeName})`);
                continue;
            }

            const fieldName = field.get(PDFName.of("T"))?.value || "Unknown";
            const sigInfo = this._extractSignatureFromDict(pdfDoc, sigDict, pdfBuffer);
            if (sigInfo) {
                this.logger.trace(`Successfully extracted signature from field: ${fieldName}`);
                results.push({ ...sigInfo, fieldName });
            } else {
                this.logger.trace(`Failed to extract signature info from field: ${fieldName}`);
            }
        }

        return results;
    }

    _extractSignatureFromDict(pdfDoc, sigDict, pdfBuffer) {
        // Extract ByteRange
        const byteRangeRef = sigDict.get(PDFName.of("ByteRange"));
        if (!byteRangeRef) {
            this.logger.trace("No ByteRange in signature dict");
            return null;
        }

        const byteRangeArray = pdfDoc.context.lookup(byteRangeRef);
        if (!(byteRangeArray instanceof PDFArray) || byteRangeArray.size() !== 4) {
            this.logger.trace("Invalid ByteRange format");
            return null;
        }

        const byteRange = [];
        for (let i = 0; i < 4; i++) {
            const val = byteRangeArray.get(i);
            byteRange.push(typeof val === "object" ? val.asNumber() : Number(val));
        }

        // Extract Contents (the actual signature)
        const contentsRef = sigDict.get(PDFName.of("Contents"));
        if (!contentsRef) {
            this.logger.trace("No Contents in signature dict");
            return null;
        }

        const lookupContents = pdfDoc.context.lookup(contentsRef);
        let contentsBuffer;
        
        if (lookupContents && typeof lookupContents.asString === "function") {
            const hexString = lookupContents.asString();
            contentsBuffer = Buffer.from(hexString, "hex");
        } else {
            const hexString = lookupContents.toString();
            if (hexString.startsWith("<") && hexString.endsWith(">")) {
                contentsBuffer = Buffer.from(hexString.slice(1, -1), "hex");
            } else {
                this.logger.trace("Contents is not a hex string");
                return null;
            }
        }

        // Trim padding (null bytes) from signature buffer
        let signature = contentsBuffer;
        try {
            const asn1 = asn1js.fromBER(signature.buffer.slice(signature.byteOffset, signature.byteOffset + signature.byteLength));
            if (asn1.offset > 0) {
                signature = signature.subarray(0, asn1.offset);
            }
        } catch (e) {
            let end = signature.length;
            while (end > 0 && signature[end - 1] === 0) end--;
            signature = signature.subarray(0, end);
        }

        return { byteRange, signature };
    }

    _extractSignatureInfoFallbackAll(pdfBuffer) {
        const pdfStr = pdfBuffer.toString("latin1");
        const byteRangeMatches = [...pdfStr.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
        if (byteRangeMatches.length === 0) return [];

        const contentsMatches = [...pdfStr.matchAll(/\/Contents\s*<([0-9a-fA-F]+)>/g)];
        
        const results = [];
        for (let i = 0; i < byteRangeMatches.length; i++) {
            const byteRange = [1, 2, 3, 4].map(j => parseInt(byteRangeMatches[i][j]));
            
            // Try to find corresponding Contents. This is a bit weak in regex mode.
            // Usually they come in pairs.
            if (contentsMatches[i]) {
                const sigBuffer = Buffer.from(contentsMatches[i][1], "hex");
                let signature = sigBuffer;
                try {
                    const asn1 = asn1js.fromBER(sigBuffer.buffer.slice(sigBuffer.byteOffset, sigBuffer.byteOffset + sigBuffer.byteLength));
                    if (asn1.offset > 0) {
                        signature = sigBuffer.subarray(0, asn1.offset);
                    }
                } catch (e) {
                    let end = sigBuffer.length;
                    while (end > 0 && sigBuffer[end - 1] === 0) end--;
                    signature = sigBuffer.subarray(0, end);
                }
                results.push({ byteRange, signature, fieldName: `SigFallback${i}` });
            }
        }
        return results;
    }

}
