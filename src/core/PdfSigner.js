import forge from "node-forge";
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { PDFDocument } from "pdf-lib";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { Logger, defaultLogger } from "../utils/Logger.js";
import { ValidationError, SignatureError, StructureError } from "../utils/Errors.js";
import { setupPkijs } from "../utils/pkijs-setup.js";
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
    constructor(options = {}) {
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
        this.signatureHandler = new SignatureHandler({
            signaturePlaceholderSize: this.options.signaturePlaceholderSize,
            logger: this.logger,
        });
        this.cmsBuilder = new AdvancedCMSBuilder();

        if (this.options.includeTimestamp && this.options.tsaUrl) {
            this.timestampProvider = new TimestampProvider({
                url: this.options.tsaUrl,
                username: this.options.tsaUsername,
                password: this.options.tsaPassword,
                logger: this.logger,
            });
        }

        if (this.options.includeLTV) {
            this.ocspChecker = new OCSPChecker({ logger: this.logger });
        }
    }

    async sign(pdfBuffer, provider, signatureMetadata = {}) {
        if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
            throw new ValidationError("pdfBuffer must be a Buffer");
        }

        provider.ensureInitialized();

        const certChainPems = await provider.getCertificateChain();
        const leafCert = forge.pki.certificateFromPem(certChainPems[0]);
        const signerName = leafCert.subject.getField("CN")?.value || "Unknown";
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
            signerCert: this.cmsBuilder.certToPkijs(certChainPems[0]),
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
            throw new SignatureError(`CMS size exceeds placeholder. Increase signaturePlaceholderSize.`);
        }

        return this.signatureHandler.insertSignature(pdfBytes, cmsSignature, signatureOffset, signatureLength);
    }

    async _fetchLTVData(certChainPems) {
        const forgeChain = certChainPems.map(pem => forge.pki.certificateFromPem(pem));
        const ocsps = [];
        const certs = [];

        for (let i = 0; i < forgeChain.length; i++) {
            const cert = forgeChain[i];
            const issuer = forgeChain[i + 1] || cert;

            if (i < forgeChain.length - 1) {
                try {
                    const ocspRes = await this.ocspChecker.check(cert, issuer);
                    if (ocspRes?.responseBytes) ocsps.push(ocspRes.responseBytes);
                } catch (e) {
                    this.logger.warn(`OCSP failed for cert ${i}: ${e.message}`);
                }
            }

            certs.push(Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes(), "binary"));
        }

        return { certs, ocsps };
    }

    async verify(pdfBuffer) {
        try {
            const sigInfo = await this._extractSignatureInfo(pdfBuffer);
            if (!sigInfo) return { valid: false, reason: "No signature found" };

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

            return {
                valid: isValid,
                signerInfo: sigInfo,
            };
        } catch (error) {
            this.logger.error(`Verification failed: ${error.message}`);
            return { valid: false, reason: error.message };
        }
    }

    /**
     * Extract signature information from PDF using proper PDF dictionary traversal.
     * Uses pdf-lib to parse the PDF structure and locate AcroForm signature fields,
     * avoiding brittle regex-based extraction.
     * Falls back to regex-based extraction if structured parsing fails for compatibility.
     *
     * @param {Buffer} pdfBuffer - The PDF buffer
     * @returns {Object|null} - Signature info with byteRange and signature buffer, or null if not found
     * @throws {StructureError} - If PDF structure is corrupted or invalid
     */
    async _extractSignatureInfo(pdfBuffer) {
        try {
            const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });

            // Check if PDF is encrypted and log warning
            if (pdfDoc.security?.isEncrypted) {
                this.logger.warn(
                    "PDF is encrypted. Verification may be limited. " +
                    "Ensure proper permissions for document modification."
                );
            }

            // Try structured extraction first (safer, more robust)
            const structuredResult = this._extractSignatureFromStructure(pdfDoc, pdfBuffer);
            if (structuredResult) {
                this.logger.trace("Signature extracted using structured parsing");
                return structuredResult;
            }

            // Fall back to regex extraction for compatibility
            this.logger.trace("Falling back to regex-based extraction");
            return this._extractSignatureInfoFallback(pdfBuffer);
        } catch (error) {
            if (error instanceof StructureError) throw error;
            
            // If structured parsing completely fails, try fallback
            this.logger.trace(`Structured extraction failed, attempting fallback: ${error.message}`);
            try {
                return this._extractSignatureInfoFallback(pdfBuffer);
            } catch (fallbackError) {
                throw new StructureError(
                    `Failed to extract signature info from PDF: ${error.message}`,
                    "pdf_parsing_error",
                    error
                );
            }
        }
    }

    /**
     * Extract signature from PDF structure using pdf-lib dictionary traversal.
     *
     * @private
     * @param {PDFDocument} pdfDoc - The PDF document
     * @param {Buffer} pdfBuffer - The raw PDF buffer (for reference)
     * @returns {Object|null} - Signature info with byteRange and signature buffer
     */
    _extractSignatureFromStructure(pdfDoc, pdfBuffer) {
        try {
            // Navigate to AcroForm in the document catalog
            const catalog = pdfDoc.context.lookup(pdfDoc.catalog);
            if (!catalog) {
                this.logger.trace("No catalog found in PDF");
                return null;
            }

            const acroForm = catalog.get("AcroForm");
            if (!acroForm) {
                this.logger.trace("No AcroForm found in PDF");
                return null;
            }

            const acroFormObj = pdfDoc.context.lookup(acroForm);
            if (!acroFormObj) {
                this.logger.trace("AcroForm object is invalid");
                return null;
            }

            // Extract fields array from AcroForm
            const fieldsRef = acroFormObj.get("Fields");
            if (!fieldsRef) {
                this.logger.trace("No Fields array in AcroForm");
                return null;
            }

            const fieldsArray = pdfDoc.context.lookup(fieldsRef);
            if (!Array.isArray(fieldsArray)) {
                this.logger.trace("AcroForm Fields is not an array");
                return null;
            }

            // Search for signature fields (last one first for consistency)
            for (let i = fieldsArray.length - 1; i >= 0; i--) {
                const fieldRef = fieldsArray[i];
                const field = pdfDoc.context.lookup(fieldRef);

                if (!field) continue;

                // Check if this is a signature field by looking for /V (signature dict)
                const vRef = field.get("V");
                if (!vRef) continue;

                const sigDict = pdfDoc.context.lookup(vRef);
                if (!sigDict) continue;

                // Extract signature info from the signature dictionary
                const sigInfo = this._extractSignatureFromDict(pdfDoc, sigDict, pdfBuffer);
                if (sigInfo) {
                    return sigInfo;
                }
            }

            this.logger.trace("No valid signature fields found in AcroForm");
            return null;
        } catch (error) {
            if (error instanceof StructureError) throw error;
            throw new StructureError(
                `Failed to extract signature info from PDF: ${error.message}`,
                "pdf_parsing_error",
                error
            );
        }
    }

    /**
     * Extract signature data from a signature dictionary object.
     * Handles ByteRange, Contents, and SubFilter fields.
     *
     * @private
     * @param {PDFDocument} pdfDoc - The PDF document
     * @param {PDFDict} sigDict - The signature dictionary
     * @param {Buffer} pdfBuffer - The raw PDF buffer (for reference)
     * @returns {Object|null} - Signature info with byteRange and signature buffer
     */
    _extractSignatureFromDict(pdfDoc, sigDict, pdfBuffer) {
        try {
            // Extract ByteRange
            const byteRangeRef = sigDict.get("ByteRange");
            if (!byteRangeRef) {
                this.logger.trace("No ByteRange in signature dict");
                return null;
            }

            let byteRangeArray = byteRangeRef;
            if (typeof byteRangeRef === "object" && byteRangeRef.asNumber !== undefined) {
                // Single number ref, need to look up
                byteRangeArray = pdfDoc.context.lookup(byteRangeRef);
            }

            if (!Array.isArray(byteRangeArray) || byteRangeArray.length !== 4) {
                this.logger.trace("Invalid ByteRange format");
                return null;
            }

            const byteRange = byteRangeArray.map(v => {
                const num = pdfDoc.context.lookup(v);
                return typeof num === "object" ? num.asNumber : Number(num);
            });

            // Extract Contents (the actual signature)
            const contentsRef = sigDict.get("Contents");
            if (!contentsRef) {
                this.logger.trace("No Contents in signature dict");
                return null;
            }

            let contentsBuffer = contentsRef;
            if (typeof contentsRef === "object" && contentsRef.asString !== undefined) {
                // It's a hex string reference
                const hexString = pdfDoc.context.lookup(contentsRef)?.asString || contentsRef.asString;
                if (!hexString) {
                    this.logger.trace("Contents is not a hex string");
                    return null;
                }
                contentsBuffer = Buffer.from(hexString, "hex");
            } else if (typeof contentsRef === "string") {
                contentsBuffer = Buffer.from(contentsRef, "hex");
            }

            // Trim padding (null bytes) from signature buffer
            let signature = contentsBuffer;
            try {
                const asn1 = asn1js.fromBER(signature.buffer.slice(signature.byteOffset, signature.byteOffset + signature.byteLength));
                if (asn1.offset > 0) {
                    signature = signature.subarray(0, asn1.offset);
                }
            } catch (e) {
                // If ASN.1 parsing fails, trim null padding manually
                let end = signature.length;
                while (end > 0 && signature[end - 1] === 0) end--;
                signature = signature.subarray(0, end);
            }

            return {
                byteRange,
                signature,
            };
        } catch (error) {
            this.logger.trace(`Error extracting signature from dict: ${error.message}`);
            return null;
        }
    }

    /**
     * Fallback: Extract signature using regex if PDF parsing fails.
     * This is used as a last resort for compatibility.
     *
     * @private
     */
    _extractSignatureInfoFallback(pdfBuffer) {
        try {
            const pdfStr = pdfBuffer.toString("latin1");
            const byteRangeMatches = [...pdfStr.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
            if (byteRangeMatches.length === 0) return null;

            const byteRangeMatch = byteRangeMatches[byteRangeMatches.length - 1];
            const byteRange = [1, 2, 3, 4].map(i => parseInt(byteRangeMatch[i]));

            const contentsMatches = [...pdfStr.matchAll(/\/Contents\s*<([0-9a-fA-F]+)>/g)];
            if (contentsMatches.length === 0) return null;
            const contentsMatch = contentsMatches[contentsMatches.length - 1];

            const sigBuffer = Buffer.from(contentsMatch[1], "hex");
            try {
                const asn1 = asn1js.fromBER(sigBuffer.buffer.slice(sigBuffer.byteOffset, sigBuffer.byteOffset + sigBuffer.byteLength));
                if (asn1.offset > 0) {
                    return {
                        byteRange,
                        signature: sigBuffer.subarray(0, asn1.offset),
                    };
                }
            } catch (e) {
                let end = sigBuffer.length;
                while (end > 0 && sigBuffer[end - 1] === 0) end--;
                return {
                    byteRange,
                    signature: sigBuffer.subarray(0, end),
                };
            }

            return {
                byteRange,
                signature: sigBuffer,
            };
        } catch (error) {
            this.logger.trace(`Fallback extraction failed: ${error.message}`);
            return null;
        }
    }
}
