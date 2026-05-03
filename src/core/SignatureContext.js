import { PDFDocument } from "pdf-lib";
import { ValidationError } from "../utils/Errors.js";

/**
 * Maintains the state of a single signing operation.
 * Prevents redundant PDF loading and centralizes configuration.
 */
export class SignatureContext {
  /**
   * @param {Buffer} pdfBuffer - The initial PDF buffer
   */
  constructor(pdfBuffer) {
    if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
      throw new ValidationError("pdfBuffer must be a Buffer");
    }
    this.pdfBuffer = pdfBuffer;
    this.pdfDoc = null;
    this.certChainPems = [];
    this.leafCert = null;
    this.ltvData = null;
    this.signingTime = new Date();
    this.originalLargestObjNum = 0;
  }

  /**
   * Set the signing time for this context.
   * @param {Date} signingTime
   */
  setSigningTime(signingTime) {
    if (signingTime) {
      this.signingTime = signingTime;
    }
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
   * Inject a pre-loaded PDFDocument to avoid a redundant load.
   * Sets originalLargestObjNum from the injected doc.
   */
  injectPdfDoc(pdfDoc) {
    this.pdfDoc = pdfDoc;
    this.originalLargestObjNum = pdfDoc.context.largestObjectNumber;
  }

  /**
   * Update the internal buffer.
   * By default, we keep the pdfDoc instance to avoid redundant reloads.
   * Manual byte insertions in placeholders (ByteRange/Contents) don't invalidate
   * the structural integrity of the pdfDoc instance.
   */
  async updatePdfBuffer(newBuffer, forceReload = false) {
    this.pdfBuffer = newBuffer;
    if (forceReload) {
      this.pdfDoc = null;
    }
  }

  setCertChain(certChainPems, leafCert) {
    this.certChainPems = certChainPems;
    this.leafCert = leafCert;
  }

  setLtvData(ltvData) {
    this.ltvData = ltvData;
  }
}
