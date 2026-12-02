import * as pkijs from "pkijs";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { SignatureComplianceAnalyzer } from "./SignatureComplianceAnalyzer.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { defaultLogger } from "../utils/Logger.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { EIDAS_LEVELS } from "./eidas.js";
import { CMS_CONTENT_TYPES } from "./oids.js";

/**
 * Verifies digital signatures in PDF documents.
 */
export class SignatureVerifier {
  /**
   * @param {Object} [options]
   * @param {boolean} [options.verifyChain=true] - Verify certificate chain
   * @param {string|string[]|pkijs.Certificate[]} [options.trustedCerts] - Trusted root/CA certificates
   * @param {string|string[]|pkijs.Certificate[]} [options.trustedTsaCerts] - Trusted TSA root/CA certificates
   * @param {Date} [options.checkDate] - Reference date for certificate validity checks
   * @param {import("../utils/Logger.js").Logger} [options.logger] - Custom logger
   * @param {Object} [options.deps] - Dependency injection for testing
   * @param {SignatureExtractor} [options.deps.extractor] - Custom signature extractor
   */
  constructor(options = {}) {
    this.verifyChain = options.verifyChain ?? true;
    this.trustedCerts = CertificateUtils.normalizeCertificates(options.trustedCerts);
    this.trustedTsaCerts = CertificateUtils.normalizeCertificates(options.trustedTsaCerts);
    this.checkDate = options.checkDate || null;
    this.logger = options.logger || defaultLogger;
    this.extractor = options.deps?.extractor || new SignatureExtractor({ logger: this.logger });
    this.complianceAnalyzer =
      options.deps?.complianceAnalyzer ||
      new SignatureComplianceAnalyzer({
        logger: this.logger,
        trustedTsaCerts: this.trustedTsaCerts,
      });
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
   * @returns {Promise<Array<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string, coversWholeDocument?: boolean}>>}
   */
  async verifyAll(pdfBuffer) {
    try {
      const bundle = await this.extractor.extractAll(pdfBuffer);
      const sigInfos = SignatureExtractor.sortByRevision(bundle.signatures);
      if (sigInfos.length === 0) return [{ valid: false, reason: "No signature found" }];

      // Reuse the PDFDocument already loaded by the extractor
      const pdfDoc = bundle.pdfDoc;

      const settled = await Promise.allSettled(
        sigInfos.map((sigInfo) => this._verifySignature(sigInfo, pdfBuffer, pdfDoc)),
      );

      const results = settled.map((result, i) => {
        if (result.status === "fulfilled") return result.value;
        const sigInfo = sigInfos[i];
        this.logger.error(
          `Verification of ${sigInfo.fieldName} failed: ${result.reason?.message || result.reason}`,
        );
        return {
          valid: false,
          reason: result.reason?.message || String(result.reason),
          fieldName: sigInfo.fieldName,
        };
      });

      return results;
    } catch (error) {
      this.logger.error(`Verification failed: ${error.message}`);
      return [{ valid: false, reason: error.message }];
    }
  }

  /**
   * Validate ByteRange bounds against the PDF buffer.
   * @private
   */
  _validateByteRange(byteRange, pdfBuffer) {
    if (!Array.isArray(byteRange) || byteRange.length !== 4) {
      return { valid: false, reason: "Invalid ByteRange: expected 4 integers" };
    }
    const [offset1, length1, offset2, length2] = byteRange;
    if (!byteRange.every((n) => Number.isSafeInteger(n) && n >= 0)) {
      return {
        valid: false,
        reason: "Invalid ByteRange: offsets and lengths must be non-negative integers",
      };
    }
    if (offset1 !== 0) {
      return { valid: false, reason: `Invalid ByteRange: first offset must be 0, got ${offset1}` };
    }
    const gapStart = offset1 + length1;
    const endOffset = offset2 + length2;
    if (gapStart >= offset2) {
      return { valid: false, reason: "Invalid ByteRange: overlapping or empty signature gap" };
    }
    if (endOffset > pdfBuffer.length) {
      return { valid: false, reason: "Invalid ByteRange: range exceeds PDF length" };
    }
    return {
      valid: true,
      coversWholeDocument: endOffset === pdfBuffer.length,
    };
  }

  /**
   * Verify a single signature.
   * @private
   */
  async _verifySignature(sigInfo, pdfBuffer, pdfDoc) {
    const rangeCheck = this._validateByteRange(sigInfo.byteRange, pdfBuffer);
    if (!rangeCheck.valid) {
      return {
        valid: false,
        reason: rangeCheck.reason,
        fieldName: sigInfo.fieldName,
        coversWholeDocument: false,
      };
    }

    const bytesToVerify = ByteRangeManager.extractBytesToSign(pdfBuffer, sigInfo.byteRange);
    const cms = pkijs.ContentInfo.fromBER(BufferUtils.toArrayBuffer(sigInfo.signature));
    if (cms.contentType !== CMS_CONTENT_TYPES.SIGNED_DATA) {
      return {
        valid: false,
        reason: `Unsupported CMS content type: ${cms.contentType}`,
        fieldName: sigInfo.fieldName,
        coversWholeDocument: rangeCheck.coversWholeDocument,
      };
    }

    const signedData = new pkijs.SignedData({
      schema: cms.content,
    });

    if (!signedData.signerInfos || signedData.signerInfos.length === 0) {
      return {
        valid: false,
        reason: "CMS SignedData contains no SignerInfo",
        fieldName: sigInfo.fieldName,
        coversWholeDocument: rangeCheck.coversWholeDocument,
      };
    }

    const subFilter = SignatureComplianceAnalyzer.normalizeSubFilter(sigInfo.subFilter);
    const isDocTimeStamp = sigInfo.type === "DocTimeStamp" || subFilter === "ETSI.RFC3161";

    let isValid = false;
    let failureReason = null;

    if (!isDocTimeStamp) {
      const verifyParams = {
        signer: 0,
        data: BufferUtils.toArrayBuffer(bytesToVerify),
        checkChain: this.verifyChain,
      };
      if (this.trustedCerts.length > 0) {
        verifyParams.trustedCerts = this.trustedCerts;
      }
      if (this.checkDate) {
        verifyParams.checkDate = this.checkDate;
      }

      const result = await signedData.verify(verifyParams);
      isValid =
        result === true || (result != null && typeof result === "object" && result.result === true);
      if (!isValid) {
        failureReason = result?.resultMessage || "CMS signature verification failed";
      }
    }

    const eidasCompliance = await this.complianceAnalyzer.analyze(
      sigInfo,
      signedData,
      bytesToVerify,
      pdfDoc,
    );

    if (isDocTimeStamp) {
      isValid = eidasCompliance.timestampValid;
      if (!isValid) {
        failureReason = eidasCompliance.timestampError || "Document timestamp verification failed";
      }
    }

    // eIDAS: For T-level and above, timestamp MUST be valid
    if (
      eidasCompliance.eidasLevel === EIDAS_LEVELS.T ||
      eidasCompliance.eidasLevel === EIDAS_LEVELS.LT ||
      eidasCompliance.eidasLevel === EIDAS_LEVELS.LTA
    ) {
      if (!eidasCompliance.timestampValid) {
        return {
          valid: false,
          reason:
            eidasCompliance.timestampError || "Timestamp validation failed for T-level or above",
          fieldName: sigInfo.fieldName,
          coversWholeDocument: rangeCheck.coversWholeDocument,
          eidasCompliance,
        };
      }
    }

    return {
      valid: isValid,
      ...(isValid ? {} : { reason: failureReason }),
      signerInfo: sigInfo,
      fieldName: sigInfo.fieldName,
      coversWholeDocument: rangeCheck.coversWholeDocument,
      eidasCompliance,
    };
  }
}
