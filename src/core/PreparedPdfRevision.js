/**
 * Explicit result object from PdfRevisionService.prepare().
 * Replaces loose destructured values passed through the signing pipeline.
 */
export class PreparedPdfRevision {
  /**
   * @param {Object} params
   * @param {Buffer} params.pdfBytes - The prepared PDF bytes with ByteRange applied
   * @param {number[]} params.byteRange - The [offset1, length1, offset2, length2] ByteRange
   * @param {number} params.signatureOffset - Offset where the signature hex placeholder starts
   * @param {number} params.signatureLength - Length of the signature hex placeholder
   * @param {import("pdf-lib").PDFDocument} [params.pdfDoc] - The PDFDocument instance (for reuse)
   * @param {Array} [params.modifiedRefs] - PDFRefs modified during preparation
   */
  constructor({ pdfBytes, byteRange, signatureOffset, signatureLength, pdfDoc, modifiedRefs }) {
    this.pdfBytes = pdfBytes;
    this.byteRange = byteRange;
    this.signatureOffset = signatureOffset;
    this.signatureLength = signatureLength;
    this.pdfDoc = pdfDoc;
    this.modifiedRefs = modifiedRefs;
  }
}
