import { EIDAS_LEVELS } from "./eidas.js";

/**
 * Handles post-signature PDF revisions: VRI append and LTA document timestamp.
 */
export class PdfFinalizationService {
  constructor({ revisionService, documentTimestampService }) {
    this.revisionService = revisionService;
    this.documentTimestampService = documentTimestampService;
  }

  async finalize(context, signedPdf, cmsSignature, options) {
    const { includeLTV, eidasLevel, logger } = options;

    if (includeLTV && context.ltvData) {
      logger.info("[PdfFinalizationService] Adding VRI entry for PAdES-LT...");
      const pdfDoc = await context.getPdfDoc();
      const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

      signedPdf = await this.revisionService.appendVriRevision(
        pdfDoc,
        signedPdf,
        cmsSignature,
        context.ltvData,
        originalLargestObjNum,
      );
      await context.updatePdfBuffer(signedPdf);
    }

    if (eidasLevel === EIDAS_LEVELS.LTA) {
      logger.info("[PdfFinalizationService] Appending Document Timestamp for PAdES-LTA...");
      const cachedPdfDoc = await context.getPdfDoc();
      return this.documentTimestampService.addDocumentTimestamp(signedPdf, options, cachedPdfDoc);
    }

    return signedPdf;
  }
}
