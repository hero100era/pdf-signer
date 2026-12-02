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
   */
  constructor({ pdfBytes, byteRange, signatureOffset, signatureLength }) {
    this.pdfBytes = pdfBytes;
    this.byteRange = byteRange;
    this.signatureOffset = signatureOffset;
    this.signatureLength = signatureLength;
  }
}
