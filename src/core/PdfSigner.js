import forge from "node-forge";
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { Logger, defaultLogger } from "../utils/Logger.js";
import { ValidationError, SignatureError } from "../utils/Errors.js";
import { setupPkijs } from "../utils/pkijs-setup.js";
import {
    assertSupportedSignatureAlgorithm,
    getHashAlgorithm,
} from "./algorithms.js";

// Initialize pkijs engine
setupPkijs();

export class PdfSigner {
    constructor(options = {}) {
        const includeTimestamp = options.includeTimestamp ?? !!(options.tsaUrl || process.env.TSA_URL);

        this.logger = options.logger instanceof Logger ? options.logger : defaultLogger;
        this.options = {
            algorithm: "SHA256withRSA",
            includeTimestamp,
            tsaUrl: options.tsaUrl || process.env.TSA_URL || null,
            tsaUsername: options.tsaUsername || process.env.TSA_USERNAME || null,
            tsaPassword: options.tsaPassword || process.env.TSA_PASSWORD || null,
            signaturePlaceholderSize: options.signaturePlaceholderSize || (includeTimestamp ? 65536 : 32768),
            includeLTV: options.includeLTV || false,
            ...options,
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
        const sigInfo = this._extractSignatureInfo(pdfBuffer);
        if (!sigInfo) return { valid: false, reason: "No signature found" };

        try {
            const bytesToVerify = this.signatureHandler.extractBytesToSign(pdfBuffer, sigInfo.byteRange);
            const cms = pkijs.ContentInfo.fromBER(sigInfo.signature.buffer.slice(sigInfo.signature.byteOffset, sigInfo.signature.byteOffset + sigInfo.signature.byteLength));
            const signedData = new pkijs.SignedData({ schema: cms.content });

            const result = await signedData.verify({
                signer: 0,
                data: bytesToVerify.buffer.slice(bytesToVerify.byteOffset, bytesToVerify.byteOffset + bytesToVerify.byteLength),
                checkChain: false,
            });

            return {
                valid: result === true || result?.signatureVerify === true,
                signerInfo: sigInfo,
            };
        } catch (error) {
            this.logger.error(`Verification failed: ${error.message}`);
            return { valid: false, reason: error.message };
        }
    }

    _extractSignatureInfo(pdfBuffer) {
        const pdfStr = pdfBuffer.toString("latin1");
        const byteRangeMatches = [...pdfStr.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
        if (byteRangeMatches.length === 0) return null;

        const byteRangeMatch = byteRangeMatches[byteRangeMatches.length - 1]; // take the last signature
        const byteRange = [1, 2, 3, 4].map(i => parseInt(byteRangeMatch[i]));

        // Find contents for the same offset roughly (or just find last)
        const contentsMatches = [...pdfStr.matchAll(/\/Contents\s*<([0-9a-fA-F]+)>/g)];
        if (contentsMatches.length === 0) return null;
        const contentsMatch = contentsMatches[contentsMatches.length - 1];

        // More robust padding removal: Find the end of the ASN.1 structure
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
    }
}
