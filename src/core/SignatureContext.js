import { PDFDocument } from "pdf-lib";
import { ValidationError } from "../utils/Errors.js";

/**
 * Maintains the state of a single signing operation.
 * Prevents redundant PDF loading and centralizes configuration.
 */
export class SignatureContext {
  /**
   * @param {Buffer} pdfBuffer - The initial PDF buffer
   * @param {Object} options - Signer options
   */
  constructor(pdfBuffer, options) {
    if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
      throw new ValidationError("pdfBuffer must be a Buffer");
    }
    this.pdfBuffer = pdfBuffer;
    this.options = options;
    this.pdfDoc = null;
    this.certChainPems = [];
    this.leafCert = null;
    this.ltvData = null;
    this.signingTime = options.signingTime || new Date();
    this.originalLargestObjNum = 0;
  }

  /**
   * Lazy-load the PDFDocument instance
   */
  async getPdfDoc() {
    if (!this.pdfDoc) {
      this.pdfDoc = await PDFDocument.load(this.pdfBuffer, {
        ignoreEncryption: true,
      });
      this.originalLargestObjNum = this.pdfDoc.context.largestObjectNumber;
    }
    return this.pdfDoc;
  }

  /**
   * Update the internal buffer and doc if needed
   */
  async updatePdfBuffer(newBuffer) {
    this.pdfBuffer = newBuffer;
    // The buffer has been mutated (signature inserted), so the cached pdfDoc
    // is stale. Force a fresh load on next access.
    this.pdfDoc = null;
  }

  setCertChain(certChainPems, leafCert) {
    this.certChainPems = certChainPems;
    this.leafCert = leafCert;
  }

  setLtvData(ltvData) {
    this.ltvData = ltvData;
  }
}
