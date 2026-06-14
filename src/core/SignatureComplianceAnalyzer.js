import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { PDFName, PDFDict, PDFArray } from "pdf-lib";
import { RFC3161Protocol } from "../utils/RFC3161Protocol.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { CryptoError } from "../utils/Errors.js";
import { isPAdESBaselineCompliant, EIDAS_LEVELS } from "./eidas.js";
import { CMS_ATTRIBUTES } from "./oids.js";
import { computeVriHash, OID_TO_NODE_HASH } from "./algorithms.js";

/**
 * Analyzes PAdES/eIDAS-related evidence for an already verified CMS signature.
 */
export class SignatureComplianceAnalyzer {
    static normalizeSubFilter(subFilter) {
        const str = subFilter?.toString() || "";
        return str.startsWith("/") ? str.slice(1) : str;
    }

    async analyze(sigInfo, signedData, bytesToVerify, pdfDoc) {
        const signerInfo = signedData.signerInfos[0];
        const signedAttrs = signerInfo.signedAttrs?.attributes || [];
        const unsignedAttrs = signerInfo.unsignedAttrs?.attributes || [];

        const hasSigningCertificateV2 = signedAttrs.some(
            (attr) => attr.type === CMS_ATTRIBUTES.SIGNING_CERTIFICATE_V2,
        );
        const hasContentType = signedAttrs.some(
            (attr) => attr.type === CMS_ATTRIBUTES.CONTENT_TYPE,
        );
        const hasMessageDigest = signedAttrs.some(
            (attr) => attr.type === CMS_ATTRIBUTES.MESSAGE_DIGEST,
        );

        const { timestampValid, timestampError, hasTimestamp, isDocTimeStamp } =
            await this._validateTimestamps(
                sigInfo,
                signerInfo,
                unsignedAttrs,
                bytesToVerify,
            );

        let hasLTV = false;
        let hasDss = false;
        try {
            if (pdfDoc) {
                const ltvEvidence = this._detectLtvEvidence(
                    pdfDoc,
                    sigInfo,
                    isDocTimeStamp,
                );
                hasDss = ltvEvidence.hasDss;
                hasLTV = ltvEvidence.hasLtvEvidence;
            }
        } catch (e) {
            this.logger.warn(`Failed to detect DSS for LTV: ${e.message}`);
        }

        const subFilter = SignatureComplianceAnalyzer.normalizeSubFilter(
            sigInfo.subFilter,
        );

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
            hasDss,
            eidasLevel: EIDAS_LEVELS.BASELINE,
            isQSCD: this._detectQSCDFromCerts(signedData),
        };

        if (hasLTV && isDocTimeStamp && timestampValid) {
            eidasCompliance.eidasLevel = EIDAS_LEVELS.LTA;
        } else if (hasLTV && timestampValid) {
            eidasCompliance.eidasLevel = EIDAS_LEVELS.LT;
        } else if (hasTimestamp && timestampValid) {
            eidasCompliance.eidasLevel = EIDAS_LEVELS.T;
        }

        return eidasCompliance;
    }

    async _validateTimestamps(
        sigInfo,
        signerInfo,
        unsignedAttrs,
        bytesToVerify,
    ) {
        const tspAttr = unsignedAttrs.find(
            (attr) => attr.type === CMS_ATTRIBUTES.TIMESTAMP_TOKEN,
        );
        const hasTimestamp = !!tspAttr;

        const subFilter = SignatureComplianceAnalyzer.normalizeSubFilter(
            sigInfo.subFilter,
        );
        const isDocTimeStamp =
            sigInfo.type === "DocTimeStamp" || subFilter === "ETSI.RFC3161";

        if (hasTimestamp) {
            const tspToken = Buffer.from(tspAttr.values[0].toBER(false));
            const sigValue = Buffer.from(
                signerInfo.signature.valueBlock.valueHex,
            );
            const result = await this._validateTspToken(
                tspToken,
                sigValue,
                sigInfo.fieldName,
                "Timestamp",
            );
            return { ...result, hasTimestamp, isDocTimeStamp };
        }

        if (isDocTimeStamp) {
            const tspToken = sigInfo.signature;
            const result = await this._validateTspToken(
                tspToken,
                bytesToVerify,
                sigInfo.fieldName,
                "DocTimeStamp",
            );
            return { ...result, hasTimestamp, isDocTimeStamp };
        }

        return {
            timestampValid: false,
            timestampError: null,
            hasTimestamp,
            isDocTimeStamp,
        };
    }

    async _validateTspToken(tspToken, content, fieldName, label) {
        try {
            const hashAlg = this._extractTSTInfoHashAlgorithm(tspToken);
            if (!hashAlg)
                throw new CryptoError(
                    `Could not determine hash algorithm from ${label} TSTInfo`,
                    "tsa_validation",
                );

            const hash = crypto.createHash(hashAlg).update(content).digest();
            await RFC3161Protocol.validateToken(tspToken, hash, undefined, {
                verifySignature: true,
                signedContent: content,
            });
            return { timestampValid: true, timestampError: null };
        } catch (e) {
            const timestampError = `${label} validation failed for ${fieldName}: ${e.message}`;
            this.logger.warn(timestampError);
            return { timestampValid: false, timestampError };
        }
    }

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

            return OID_TO_NODE_HASH[hashAlgOid] || "sha256";
        } catch (e) {
            throw new CryptoError(
                `Failed to extract hash algorithm from TSTInfo: ${e.message}`,
                "tsa_validation",
                e,
            );
        }
    }

    _detectQSCDFromCerts(signedData) {
        try {
            if (
                !signedData.certificates ||
                signedData.certificates.length === 0
            )
                return false;
            const leafCert = signedData.certificates[0];
            return CertificateUtils.getQCStatements(leafCert).onQSCD;
        } catch (e) {
            this.logger.trace(
                `[SignatureComplianceAnalyzer] Failed to detect QSCD from certs: ${e.message}`,
            );
            return false;
        }
    }

    _detectLtvEvidence(pdfDoc, sigInfo, isDocTimeStamp) {
        const dssDict = pdfDoc.catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
        if (!dssDict) {
            return { hasDss: false, hasLtvEvidence: false };
        }

        const vriDict = dssDict.lookupMaybe(PDFName.of("VRI"), PDFDict);
        if (!(vriDict instanceof PDFDict)) {
            return { hasDss: true, hasLtvEvidence: false };
        }

        if (isDocTimeStamp) {
            return {
                hasDss: true,
                hasLtvEvidence: this._hasAnyValidationRelatedInfo(vriDict),
            };
        }

        const signatureHash = computeVriHash(sigInfo.signature);
        const vriEntry = vriDict.lookupMaybe(
            PDFName.of(signatureHash),
            PDFDict,
        );

        return {
            hasDss: true,
            hasLtvEvidence: this._vriEntryHasValidationMaterial(vriEntry),
        };
    }

    _hasAnyValidationRelatedInfo(vriDict) {
        for (const [, value] of vriDict.entries()) {
            if (this._vriEntryHasValidationMaterial(value)) {
                return true;
            }
        }

        return false;
    }

    _vriEntryHasValidationMaterial(vriEntry) {
        if (!(vriEntry instanceof PDFDict)) {
            return false;
        }

        return ["OCSP", "CRL"].some((key) => {
            const entry = vriEntry.lookupMaybe(PDFName.of(key), PDFArray);
            return entry instanceof PDFArray && entry.size() > 0;
        });
    }
}
