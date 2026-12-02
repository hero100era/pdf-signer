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
      const { certs = [], ocsps = [], crls = [], incomplete, summary } = context.ltvData;
      const hasEntries = certs.length > 0 || ocsps.length > 0 || crls.length > 0;

      if (incomplete) {
        logger.warn(
          `[PdfFinalizationService] Embedding incomplete LTV data. ` +
            `The signed PDF will not pass PAdES-LT validation. Details: ${summary || "n/a"}`,
        );
      } else if (hasEntries) {
        logger.info("[PdfFinalizationService] Adding VRI entry for PAdES-LT...");
      }

      if (hasEntries) {
        const pdfDoc = await context.getPdfDoc();
        const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

        signedPdf = await this.revisionService.appendVriRevision(
          pdfDoc,
          signedPdf,
          cmsSignature,
          context.ltvData,
          originalLargestObjNum,
          context.signingTime,
        );
        context.updatePdfBuffer(signedPdf);
      }
    }

    if (eidasLevel === EIDAS_LEVELS.LTA) {
      logger.info("[PdfFinalizationService] Appending Document Timestamp for PAdES-LTA...");
      const cachedPdfDoc = await context.getPdfDoc();
      return this.documentTimestampService.addDocumentTimestamp(signedPdf, options, cachedPdfDoc);
    }

    return signedPdf;
  }
}
