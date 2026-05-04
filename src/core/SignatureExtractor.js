import { PDFDocument } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { ValidationError, StructureError } from "../utils/Errors.js";
import { VerificationBundle } from "./VerificationBundle.js";
import { StructureExtractor } from "./StructureExtractor.js";
import { RegexExtractor } from "./RegexExtractor.js";

/**
 * Extracts digital signatures from PDF documents.
 *
 * Provides two extraction strategies via separate classes:
 * 1. StructureExtractor: Uses PDF AcroForm structure for reliable extraction
 * 2. RegexExtractor: Pattern matching as fallback for unusual PDFs
 */
export class SignatureExtractor {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.minSignatureHex = options.minSignatureHex || 32;
    this.structureExtractor =
      options.structureExtractor || new StructureExtractor({ logger: this.logger });
    this.regexExtractor = options.regexExtractor || new RegexExtractor({ logger: this.logger });
  }

  /**
   * Extract all signatures from PDF buffer.
   * Returns a VerificationBundle with signatures and the loaded pdfDoc.
   */
  async extractAll(pdfBuffer) {
    if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
      throw new ValidationError("pdfBuffer must be a Buffer");
    }
    try {
      const pdfDoc = await PDFDocument.load(pdfBuffer, {
        ignoreEncryption: true,
      });

      // Try structure-based extraction first (more reliable)
      const results = this.structureExtractor.extract(pdfDoc, pdfBuffer);
      let signatures;
      if (results.length > 0) {
        this.logger.info(`[SignatureExtractor] Found ${results.length} signatures`);
        signatures = SignatureExtractor.sortByRevision(results);
      } else {
        // Fall back to regex-based extraction
        this.logger.trace("[SignatureExtractor] Trying regex fallback");
        signatures = SignatureExtractor.sortByRevision(this.regexExtractor.extract(pdfBuffer));
      }

      return new VerificationBundle({ signatures, pdfDoc });
    } catch (error) {
      if (error instanceof ValidationError || error instanceof StructureError) {
        throw error;
      }
      throw new StructureError(
        `Failed to extract signatures from PDF: ${error.message}`,
        "extraction-failed",
        error,
      );
    }
  }

  /**
   * Sort signatures by PDF revision order.
   * Later revisions have larger ByteRange offsets.
   * @param {Array<{byteRange?: number[]}>} signatures
   */
  static sortByRevision(signatures) {
    return [...signatures].sort((left, right) => {
      const leftOffset = left?.byteRange?.[1] ?? -1;
      const rightOffset = right?.byteRange?.[1] ?? -1;

      if (leftOffset !== rightOffset) {
        return leftOffset - rightOffset;
      }

      const leftTail = left?.byteRange?.[2] ?? -1;
      const rightTail = right?.byteRange?.[2] ?? -1;
      return leftTail - rightTail;
    });
  }
}
