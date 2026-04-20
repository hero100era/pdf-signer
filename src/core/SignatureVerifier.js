import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { PDFDocument, PDFName } from "pdf-lib";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { SignatureHandler } from "./SignatureHandler.js";
import { RFC3161Protocol } from "../utils/RFC3161Protocol.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { isPAdESBaselineCompliant } from "./eidas.js";
import { CMS_ATTRIBUTES, HASH_ALGORITHMS } from "./oids.js";

/**
 * Verifies digital signatures in PDF documents.
 * Extracted from PdfSigner to improve testability and separation of concerns.
 */
export class SignatureVerifier {
  /**
   * @param {Object} [options]
   * @param {boolean} [options.verifyChain=true] - Verify certificate chain
   * @param {import("../utils/Logger.js").Logger} [options.logger] - Custom logger
   * @param {Object} [deps] - Dependency injection for testing
   * @param {SignatureExtractor} [deps.extractor] - Custom signature extractor
   * @param {SignatureHandler} [deps.signatureHandler] - Custom signature handler
   */
  constructor(options = {}, deps = {}) {
    this.verifyChain = options.verifyChain ?? true;
    this.logger = options.logger || defaultLogger;
    this.extractor = deps.extractor || new SignatureExtractor({ logger: this.logger });
    this.signatureHandler = deps.signatureHandler || new SignatureHandler({ logger: this.logger });
  }

  /**
   * Verify the most recent signature in a PDF document.
   * @param {Buffer} pdfBuffer - The signed PDF document to verify
   * @returns {Promise<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string}>}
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
   * @param {Buffer} pdfBuffer - The signed PDF document to verify
   * @returns {Promise<Array<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string}>>}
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
          const result = await this._verifySignature(sigInfo, pdfBuffer, pdfDoc);
          results.push(result);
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
   * Verify a single signature.
   * @private
   */
  async _verifySignature(sigInfo, pdfBuffer, pdfDoc) {
    const bytesToVerify = this.signatureHandler.extractBytesToSign(
      pdfBuffer,
      sigInfo.byteRange,
    );
    const cms = pkijs.ContentInfo.fromBER(
      BufferUtils.toArrayBuffer(sigInfo.signature),
    );
    const signedData = new pkijs.SignedData({
      schema: cms.content,
    });

    const checkChain = this.verifyChain;
    const result = await signedData.verify({
      signer: 0,
      data: BufferUtils.toArrayBuffer(bytesToVerify),
      checkChain,
    });

    const isValid =
      result === true || result?.signatureVerify === true;

    const eidasCompliance = await this._checkEidasCompliance(sigInfo, signedData, bytesToVerify, pdfDoc);

    // eIDAS: For T-level and above, timestamp MUST be valid
    if (
      eidasCompliance.eidasLevel === "T" ||
      eidasCompliance.eidasLevel === "LT" ||
      eidasCompliance.eidasLevel === "LTA"
    ) {
      if (!eidasCompliance.timestampValid) {
        return {
          valid: false,
          reason:
            eidasCompliance.timestampError ||
            "Timestamp validation failed for T-level or above",
          fieldName: sigInfo.fieldName,
          eidasCompliance,
        };
      }
    }

    return {
      valid: isValid,
      signerInfo: sigInfo,
      fieldName: sigInfo.fieldName,
      eidasCompliance,
    };
  }

  /**
   * Check eIDAS compliance for a signature.
   * @private
   */
  async _checkEidasCompliance(sigInfo, signedData, bytesToVerify, pdfDoc) {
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
      await this._validateTimestamps(sigInfo, signerInfo, unsignedAttrs, bytesToVerify);

    let hasLTV = false;
    try {
      if (pdfDoc) {
        hasLTV = !!pdfDoc.catalog.get(PDFName.of("DSS"));
      }
    } catch (e) {
      this.logger.warn(`Failed to detect DSS for LTV: ${e.message}`);
    }

    const subFilterStr = sigInfo.subFilter?.toString() || "";
    const subFilter = subFilterStr.startsWith("/")
      ? subFilterStr.slice(1)
      : subFilterStr;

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
      eidasCompliance.eidasLevel = "T";
    }

    return eidasCompliance;
  }

  /**
   * Validate timestamps for a signature (both embedded and DocTimeStamp).
   * @private
   */
  async _validateTimestamps(sigInfo, signerInfo, unsignedAttrs, bytesToVerify) {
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
      sigInfo.type === "DocTimeStamp" || subFilter === "ETSI.RFC3161";

    if (hasTimestamp) {
      try {
        const tspToken = Buffer.from(tspAttr.values[0].toBER(false));
        const sigValue = Buffer.from(
          signerInfo.signature.valueBlock.valueHex,
        );

        const hashAlg = this._extractTSTInfoHashAlgorithm(tspToken);
        const sigHash = crypto.createHash(hashAlg).update(sigValue).digest();

        await RFC3161Protocol.validateToken(tspToken, sigHash);
        timestampValid = true;
      } catch (e) {
        timestampError = `Timestamp validation failed for ${sigInfo.fieldName}: ${e.message}`;
        this.logger.warn(timestampError);
      }
    } else if (isDocTimeStamp) {
      try {
        const tspToken = sigInfo.signature;
        const hashAlg = this._extractTSTInfoHashAlgorithm(tspToken);
        const sigHash = crypto.createHash(hashAlg).update(bytesToVerify).digest();

        await RFC3161Protocol.validateToken(tspToken, sigHash);
        timestampValid = true;
      } catch (e) {
        timestampError = `DocTimeStamp validation failed for ${sigInfo.fieldName}: ${e.message}`;
        this.logger.warn(timestampError);
      }
    }

    return { timestampValid, timestampError, hasTimestamp, isDocTimeStamp };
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
    } catch (e) {
      this.logger.warn(`[SignatureVerifier] Failed to extract hash algorithm from TSTInfo, defaulting to sha256: ${e.message}`);
      return "sha256";
    }
  }

  /**
   * Detect QSCD status from certificates embedded in the CMS SignedData.
   * @private
   */
  _detectQSCDFromCerts(signedData) {
    try {
      if (!signedData.certificates || signedData.certificates.length === 0)
        return false;
      const leafCert = signedData.certificates[0];
      return CertificateUtils.getQCStatements(leafCert).onQSCD;
    } catch (e) {
      this.logger.trace(`[SignatureVerifier] Failed to detect QSCD from certs: ${e.message}`);
      return false;
    }
  }
}
