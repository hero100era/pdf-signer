import { PDFName, PDFRef } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { PdfIncrementalUpdater } from "./PdfIncrementalUpdater.js";
import { AcroFormRepository } from "./AcroFormRepository.js";
import { SignatureFieldFactory } from "./SignatureFieldFactory.js";
import { SignatureDictionaryFactory } from "./SignatureDictionaryFactory.js";
import { DssRepository } from "./DssRepository.js";
import { SignatureAppearanceBuilder } from "./SignatureAppearanceBuilder.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { computeVriHash } from "./algorithms.js";
import { PreparedPdfRevision } from "./PreparedPdfRevision.js";
import { SIGNATURE_RECT } from "./constants.js";

/**
 * The single PDF-facing dependency used by SigningPipeline.
 * Encapsulates all PDF structural operations: revision preparation,
 * DSS/VRI embedding, incremental saves, and document timestamp appending.
 */
export class PdfRevisionService {
    constructor(options = {}) {
        this.logger = options.logger || defaultLogger;
        this.incrementalUpdater =
            options.incrementalUpdater ||
            new PdfIncrementalUpdater({ logger: this.logger });
        this.acroFormRepository =
            options.acroFormRepository ||
            new AcroFormRepository({ logger: this.logger });
        this.signatureFieldFactory =
            options.signatureFieldFactory ||
            new SignatureFieldFactory({ logger: this.logger });
        this.signatureDictionaryFactory =
            options.signatureDictionaryFactory ||
            new SignatureDictionaryFactory({
                logger: this.logger,
                signaturePlaceholderSize: options.signaturePlaceholderSize,
            });
        this.dssRepository =
            options.dssRepository || new DssRepository({ logger: this.logger });
        this.appearanceBuilder =
            options.appearanceBuilder ||
            new SignatureAppearanceBuilder({ logger: this.logger });
    }

    /**
     * Prepare PDF for signing or timestamping.
     * @param {import("./SignatureContext").SignatureContext} context
     * @param {Object} options - Signing options
     * @param {Object} metadata - Metadata and visual options
     * @returns {Promise<PreparedPdfRevision>}
     */
    async prepare(context, options = {}, metadata = {}) {
        const pdfDoc = await context.getPdfDoc();
        const effectiveOptions = {
            ...options,
            ...metadata,
        };

        // 1. Manage DSS for LTV
        if (context.ltvData) {
            this.logger.info("[PdfRevisionService] Embedding DSS for LTV...");
            this.dssRepository.addDSS(pdfDoc, context.ltvData);
        }

        const hasExistingSignatures =
            this.acroFormRepository.hasSignedField(pdfDoc);
        this.acroFormRepository.getOrCreateAcroForm(pdfDoc);

        // 2. Handle Appearance
        let appearance = null;
        if (!metadata.invisible && !metadata.isDocumentTimestamp) {
            appearance = await this.appearanceBuilder.createAppearance(
                pdfDoc,
                effectiveOptions,
                this._getPage.bind(this),
                this._resolveRect.bind(this),
            );
        }

        // 3. Create Signature Field and Dictionary
        const fieldName = this.acroFormRepository.generateSignatureFieldName(
            pdfDoc,
            effectiveOptions.fieldName,
        );

        const signatureFieldResult =
            await this.signatureFieldFactory.createSignatureField(pdfDoc, {
                fieldName,
                options: effectiveOptions,
                appearanceRef: appearance?.appearanceRef,
                getPage: this._getPage.bind(this),
                resolveRect: this._resolveRect.bind(this),
            });

        const { sigDictRef } = metadata.isDocumentTimestamp
            ? this.signatureDictionaryFactory.createDocumentTimestampDictionary(
                  pdfDoc,
                  options,
              )
            : this.signatureDictionaryFactory.createSignatureDictionary(
                  pdfDoc,
                  effectiveOptions,
              );

        signatureFieldResult.fieldDict.set(PDFName.of("V"), sigDictRef);

        // 4. Save PDF
        let pdfBytes;

        const modifiedRefs = this._collectModifiedRefs(
            pdfDoc,
            signatureFieldResult.fieldRef,
            sigDictRef,
            appearance,
            signatureFieldResult.modifiedPageRefs,
        );

        if (hasExistingSignatures || metadata.isDocumentTimestamp) {
            this.logger.info("[PdfRevisionService] Using incremental update.");
            pdfBytes = await this.incrementalUpdater.saveIncremental(
                pdfDoc,
                context.pdfBuffer,
                modifiedRefs,
                context.originalLargestObjNum,
            );
        } else {
            this.logger.info("[PdfRevisionService] Using full save.");
            const serializedPdf = await pdfDoc.save({
                useObjectStreams: false,
            });
            pdfBytes = Buffer.from(serializedPdf);
        }

        // 5. Calculate ByteRange
        const byteRangeInfo = ByteRangeManager.calculateByteRange(pdfBytes);
        const finalPdf = ByteRangeManager.applyByteRange(
            pdfBytes,
            byteRangeInfo,
        );

        return new PreparedPdfRevision({
            pdfBytes: finalPdf,
            byteRange: byteRangeInfo.byteRange,
            signatureOffset: byteRangeInfo.signatureOffset,
            signatureLength: byteRangeInfo.signatureLength,
            pdfDoc,
            modifiedRefs,
        });
    }

    /**
     * Append a VRI entry as an incremental revision.
     * @param {PDFDocument} pdfDoc
     * @param {Buffer} signedPdf - Current signed PDF bytes
     * @param {Buffer} cmsSignature - CMS signature bytes (for VRI hash)
     * @param {object} ltvData - LTV data with certs, ocsps, crls
     * @param {number} originalLargestObjNum - Largest object number before VRI changes
     * @returns {Promise<Buffer>} Updated PDF bytes
     */
    async appendVriRevision(
        pdfDoc,
        signedPdf,
        cmsSignature,
        ltvData,
        originalLargestObjNum,
    ) {
        const sigHash = computeVriHash(cmsSignature);
        this.dssRepository.addVRI(pdfDoc, sigHash, ltvData);

        const dssRef = pdfDoc.catalog.get(PDFName.of("DSS"));
        const modifiedRefs = [pdfDoc.catalog.ref];
        if (dssRef instanceof PDFRef) modifiedRefs.push(dssRef);

        return this.incrementalUpdater.saveIncremental(
            pdfDoc,
            signedPdf,
            modifiedRefs,
            originalLargestObjNum,
        );
    }

    _collectModifiedRefs(
        pdfDoc,
        signatureFieldRef,
        sigDictRef,
        appearance,
        modifiedPageRefs = [],
    ) {
        const refs = new Set([
            pdfDoc.catalog.ref,
            signatureFieldRef,
            sigDictRef,
        ]);
        for (const ref of modifiedPageRefs) refs.add(ref);

        if (appearance?.appearanceRef) {
            refs.add(appearance.appearanceRef);
            if (appearance.imageRef) refs.add(appearance.imageRef);
        }

        const acroFormRef = pdfDoc.catalog.get(PDFName.of("AcroForm"));
        if (acroFormRef instanceof PDFRef) {
            refs.add(acroFormRef);
            const acroForm = pdfDoc.context.lookup(acroFormRef);
            const fieldsRef = acroForm.get(PDFName.of("Fields"));
            if (fieldsRef instanceof PDFRef) refs.add(fieldsRef);
        }

        const dssRef = pdfDoc.catalog.get(PDFName.of("DSS"));
        if (dssRef instanceof PDFRef) refs.add(dssRef);

        return Array.from(refs);
    }

    _resolveRect(page, options) {
        if (options.rect) return options.rect;
        const { width } = page.getSize();
        return [
            width - SIGNATURE_RECT.RIGHT_MARGIN,
            SIGNATURE_RECT.BOTTOM_OFFSET,
            width - SIGNATURE_RECT.RIGHT_MARGIN + SIGNATURE_RECT.WIDTH,
            SIGNATURE_RECT.BOTTOM_OFFSET + SIGNATURE_RECT.HEIGHT,
        ];
    }

    _getPage(pdfDoc, options) {
        const pages = pdfDoc.getPages();
        return pages[options.pageIndex || 0] || pages[0];
    }
}
