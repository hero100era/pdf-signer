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
            const { incomplete, summary } = context.ltvData;

            if (incomplete) {
                logger.warn(
                    `[PdfFinalizationService] Embedding incomplete LTV data. ` +
                        `The signed PDF will not pass PAdES-LT validation. Details: ${summary || "n/a"}`,
                );
            } else {
                logger.info(
                    "[PdfFinalizationService] Adding VRI entry for PAdES-LT...",
                );
            }

            const pdfDoc = await context.getPdfDoc();
            const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

            signedPdf = await this.revisionService.appendVriRevision(
                pdfDoc,
                signedPdf,
                cmsSignature,
                context.ltvData,
                originalLargestObjNum,
            );
            context.updatePdfBuffer(signedPdf);
        }

        if (eidasLevel === EIDAS_LEVELS.LTA) {
            logger.info(
                "[PdfFinalizationService] Appending Document Timestamp for PAdES-LTA...",
            );
            const cachedPdfDoc = await context.getPdfDoc();
            return this.documentTimestampService.addDocumentTimestamp(
                signedPdf,
                options,
                cachedPdfDoc,
            );
        }

        return signedPdf;
    }
}
