/**
 * Explicit result object from signature extraction.
 * Replaces the hidden _lastPdfDoc cache pattern.
 */
export class VerificationBundle {
  /**
   * @param {Object} params
   * @param {Array} params.signatures - Sorted array of signature info objects
   * @param {import("pdf-lib").PDFDocument} params.pdfDoc - The loaded PDFDocument
   */
  constructor({ signatures, pdfDoc }) {
    this.signatures = signatures;
    this.pdfDoc = pdfDoc;
  }
}
