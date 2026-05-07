import * as pkijs from "pkijs";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { SignatureComplianceAnalyzer } from "./SignatureComplianceAnalyzer.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { defaultLogger } from "../utils/Logger.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { EIDAS_LEVELS } from "./eidas.js";

/**
 * Verifies digital signatures in PDF documents.
 */
export class SignatureVerifier {
  static _normalizeSubFilter(subFilter) {
    return SignatureComplianceAnalyzer.normalizeSubFilter(subFilter);
  }
  /**
   * @param {Object} [options]
   * @param {boolean} [options.verifyChain=true] - Verify certificate chain
   * @param {import("../utils/Logger.js").Logger} [options.logger] - Custom logger
   * @param {Object} [options.deps] - Dependency injection for testing
   * @param {SignatureExtractor} [options.deps.extractor] - Custom signature extractor
   */
  constructor(options = {}) {
    this.verifyChain = options.verifyChain ?? true;
    this.logger = options.logger || defaultLogger;
    this.extractor = options.deps?.extractor || new SignatureExtractor({ logger: this.logger });
    this.complianceAnalyzer =
      options.deps?.complianceAnalyzer || new SignatureComplianceAnalyzer({ logger: this.logger });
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
   * Verify a single signature.
   * @private
   */
  async _verifySignature(sigInfo, pdfBuffer, pdfDoc) {
    const bytesToVerify = ByteRangeManager.extractBytesToSign(pdfBuffer, sigInfo.byteRange);
    const cms = pkijs.ContentInfo.fromBER(BufferUtils.toArrayBuffer(sigInfo.signature));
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
      result === true || (result != null && typeof result === "object" && result.result === true);

    const eidasCompliance = await this.complianceAnalyzer.analyze(
      sigInfo,
      signedData,
      bytesToVerify,
      pdfDoc,
    );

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
}
