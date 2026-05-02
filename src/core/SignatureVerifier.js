import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { PDFName, PDFDict, PDFArray } from "pdf-lib";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { SignatureContext } from "./SignatureContext.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { RFC3161Protocol } from "../utils/RFC3161Protocol.js";
import { defaultLogger } from "../utils/Logger.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { isPAdESBaselineCompliant, EIDAS_LEVELS } from "./eidas.js";
import { CMS_ATTRIBUTES, HASH_ALGORITHMS } from "./oids.js";
import { computeVriHash, isPkijsVerificationSuccess } from "./algorithms.js";

/**
 * Verifies digital signatures in PDF documents.
 */
export class SignatureVerifier {
  static _normalizeSubFilter(subFilter) {
    const str = subFilter?.toString() || "";
    return str.startsWith("/") ? str.slice(1) : str;
  }
  /**
   * @param {Object} [options]
   * @param {boolean} [options.verifyChain=true] - Verify certificate chain
   * @param {import("../utils/Logger.js").Logger} [options.logger] - Custom logger
   * @param {Object} [options.deps] - Dependency injection for testing
   * @param {SignatureExtractor} [options.deps.extractor] - Custom signature extractor
   * @param {ByteRangeManager} [options.deps.byteRange] - Custom ByteRange manager
   */
  constructor(options = {}) {
    this.verifyChain = options.verifyChain ?? true;
    this.logger = options.logger || defaultLogger;
    this.extractor = options.deps?.extractor || new SignatureExtractor({ logger: this.logger });
    this.byteRange = options.deps?.byteRange || new ByteRangeManager();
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
      const sigInfos = SignatureExtractor.sortByRevision(
        await this.extractor.extractAll(pdfBuffer),
      );
      if (sigInfos.length === 0) return [{ valid: false, reason: "No signature found" }];

      const context = new SignatureContext(pdfBuffer, {});
      const pdfDoc = await context.getPdfDoc();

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
    const bytesToVerify = this.byteRange.extractBytesToSign(pdfBuffer, sigInfo.byteRange);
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

    const eidasCompliance = await this._checkEidasCompliance(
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
    const hasContentType = signedAttrs.some((attr) => attr.type === CMS_ATTRIBUTES.CONTENT_TYPE);
    const hasMessageDigest = signedAttrs.some(
      (attr) => attr.type === CMS_ATTRIBUTES.MESSAGE_DIGEST,
    );

    const { timestampValid, timestampError, hasTimestamp, isDocTimeStamp } =
      await this._validateTimestamps(sigInfo, signerInfo, unsignedAttrs, bytesToVerify);

    let hasLTV = false;
    let hasDss = false;
    try {
      if (pdfDoc) {
        const ltvEvidence = this._detectLtvEvidence(pdfDoc, sigInfo, isDocTimeStamp);
        hasDss = ltvEvidence.hasDss;
        hasLTV = ltvEvidence.hasLtvEvidence;
      }
    } catch (e) {
      this.logger.warn(`Failed to detect DSS for LTV: ${e.message}`);
    }

    const subFilter = SignatureVerifier._normalizeSubFilter(sigInfo.subFilter);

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

    // Determine detected eIDAS level
    if (hasLTV && isDocTimeStamp && timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.LTA;
    } else if (hasLTV && timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.LT;
    } else if (hasTimestamp && timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.T;
    } else if (hasTimestamp && !timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.T;
    }

    return eidasCompliance;
  }

  /**
   * Validate timestamps for a signature (both embedded and DocTimeStamp).
   * @private
   */
  async _validateTimestamps(sigInfo, signerInfo, unsignedAttrs, bytesToVerify) {
    const tspAttr = unsignedAttrs.find((attr) => attr.type === CMS_ATTRIBUTES.TIMESTAMP_TOKEN);
    const hasTimestamp = !!tspAttr;
    let timestampValid = false;
    let timestampError = null;

    const subFilter = SignatureVerifier._normalizeSubFilter(sigInfo.subFilter);
    const isDocTimeStamp = sigInfo.type === "DocTimeStamp" || subFilter === "ETSI.RFC3161";

    if (hasTimestamp) {
      try {
        const tspToken = Buffer.from(tspAttr.values[0].toBER(false));
        const sigValue = Buffer.from(signerInfo.signature.valueBlock.valueHex);

        const hashAlg = this._extractTSTInfoHashAlgorithm(tspToken);
        if (!hashAlg) throw new Error("Could not determine hash algorithm from TSTInfo");

        const sigHash = crypto.createHash(hashAlg).update(sigValue).digest();

        await RFC3161Protocol.validateToken(tspToken, sigHash, undefined, {
          verifySignature: true,
          signedContent: sigValue,
        });
        timestampValid = true;
      } catch (e) {
        timestampError = `Timestamp validation failed for ${sigInfo.fieldName}: ${e.message}`;
        this.logger.warn(timestampError);
      }
    } else if (isDocTimeStamp) {
      try {
        const tspToken = sigInfo.signature;
        const hashAlg = this._extractTSTInfoHashAlgorithm(tspToken);
        if (!hashAlg)
          throw new Error("Could not determine hash algorithm from DocTimeStamp TSTInfo");

        const sigHash = crypto.createHash(hashAlg).update(bytesToVerify).digest();

        await RFC3161Protocol.validateToken(tspToken, sigHash, undefined, {
          verifySignature: true,
          signedContent: bytesToVerify,
        });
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
      const asn1 = asn1js.fromBER(BufferUtils.toArrayBuffer(tspTokenBuffer));
      const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
      const signedData = new pkijs.SignedData({
        schema: contentInfo.content,
      });
      const tstInfoAsn1 = asn1js.fromBER(signedData.encapContentInfo.eContent.valueBlock.valueHex);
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
      throw new Error(`Failed to extract hash algorithm from TSTInfo: ${e.message}`);
    }
  }

  /**
   * Detect QSCD status from certificates embedded in the CMS SignedData.
   * @private
   */
  _detectQSCDFromCerts(signedData) {
    try {
      if (!signedData.certificates || signedData.certificates.length === 0) return false;
      const leafCert = signedData.certificates[0];
      return CertificateUtils.getQCStatements(leafCert).onQSCD;
    } catch (e) {
      this.logger.trace(`[SignatureVerifier] Failed to detect QSCD from certs: ${e.message}`);
      return false;
    }
  }

  /**
   * Detect whether DSS contains meaningful validation evidence for this signature.
   * @private
   */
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
    const vriEntry = vriDict.lookupMaybe(PDFName.of(signatureHash), PDFDict);

    return {
      hasDss: true,
      hasLtvEvidence: this._vriEntryHasValidationMaterial(vriEntry),
    };
  }

  /**
   * @private
   */
  _hasAnyValidationRelatedInfo(vriDict) {
    for (const [, value] of vriDict.entries()) {
      if (this._vriEntryHasValidationMaterial(value)) {
        return true;
      }
    }

    return false;
  }

  /**
   * @private
   */
  _vriEntryHasValidationMaterial(vriEntry) {
    if (!(vriEntry instanceof PDFDict)) {
      return false;
    }

    return ["Cert", "OCSP", "CRL"].some((key) => {
      const entry = vriEntry.lookupMaybe(PDFName.of(key), PDFArray);
      return entry instanceof PDFArray && entry.size() > 0;
    });
  }
}
