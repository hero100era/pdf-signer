import { PDFName, PDFRef } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { PdfIncrementalUpdater } from "./PdfIncrementalUpdater.js";
import { PdfFormHandler } from "./PdfFormHandler.js";
import { SignatureAppearanceBuilder } from "./SignatureAppearanceBuilder.js";
import { ByteRangeManager } from "./ByteRangeManager.js";

/**
 * High-level processor for PDF structural changes during signing.
 * Coordinates form updates, appearance generation, incremental saves,
 * and delegates ByteRange/signature placeholder handling to ByteRangeManager.
 */
export class PdfProcessor {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.incrementalUpdater =
      options.incrementalUpdater || new PdfIncrementalUpdater({ logger: this.logger });
    this.formHandler =
      options.formHandler ||
      new PdfFormHandler({
        logger: this.logger,
        signaturePlaceholderSize: options.signaturePlaceholderSize,
      });
    this.appearanceBuilder =
      options.appearanceBuilder || new SignatureAppearanceBuilder({ logger: this.logger });
  }

  /**
   * Prepare PDF for signing or timestamping.
   * @param {import("./SignatureContext").SignatureContext} context
   * @param {Object} options - Signing options
   * @param {Object} metadata - Metadata and visual options
   */
  async prepare(context, options = {}, metadata = {}) {
    const pdfDoc = await context.getPdfDoc();
    const effectiveOptions = {
      ...options,
      ...metadata,
    };

    // 1. Manage DSS for LTV
    if (context.ltvData) {
      this.logger.info("[PdfProcessor] Embedding DSS for LTV...");
      this.formHandler.addDSS(pdfDoc, context.ltvData);
    }

    const hasExistingSignatures = this.formHandler.hasSignedField(pdfDoc);
    this.formHandler.getOrCreateAcroForm(pdfDoc);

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
    const signatureFieldResult = await this.formHandler.createSignatureField(
      pdfDoc,
      effectiveOptions,
      appearance instanceof PDFRef ? appearance : appearance?.appearanceRef,
      this._getPage.bind(this),
      this._resolveRect.bind(this),
    );

    const { sigDictRef } = metadata.isDocumentTimestamp
      ? this.formHandler.createDocumentTimestampDictionary(pdfDoc, options)
      : this.formHandler.createSignatureDictionary(pdfDoc, effectiveOptions);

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
      this.logger.info("[PdfProcessor] Using incremental update.");
      pdfBytes = await this.incrementalUpdater.saveIncremental(
        pdfDoc,
        context.pdfBuffer,
        modifiedRefs,
        context.originalLargestObjNum,
      );
    } else {
      this.logger.info("[PdfProcessor] Using full save.");
      const serializedPdf = await pdfDoc.save({ useObjectStreams: false });
      pdfBytes = Buffer.from(serializedPdf);
    }

    // 5. Calculate ByteRange
    const byteRangeInfo = ByteRangeManager.calculateByteRange(pdfBytes);
    const finalPdf = ByteRangeManager.applyByteRange(pdfBytes, byteRangeInfo);

    return {
      pdfBytes: finalPdf,
      ...byteRangeInfo,
    };
  }

  insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
    const signatureHex = signatureDER.toString("hex");
    if (signatureHex.length < signatureLength) {
      this.logger.trace(
        `[PdfProcessor] Signature padded: ${signatureHex.length} hex chars -> ${signatureLength} (${signatureLength - signatureHex.length} zero bytes added)`,
      );
    }
    return ByteRangeManager.insertSignature(
      pdfBytes,
      signatureDER,
      signatureOffset,
      signatureLength,
      signatureHex,
    );
  }

  extractBytesToSign(pdfBytes, byteRange) {
    return ByteRangeManager.extractBytesToSign(pdfBytes, byteRange);
  }

  _collectModifiedRefs(pdfDoc, signatureFieldRef, sigDictRef, appearance, modifiedPageRefs = []) {
    const refs = new Set([pdfDoc.catalog.ref, signatureFieldRef, sigDictRef]);
    for (const ref of modifiedPageRefs) refs.add(ref);

    if (appearance instanceof PDFRef) {
      refs.add(appearance);
    } else if (appearance?.appearanceRef) {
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
    return [width - 250, 50, width - 50, 110];
  }

  _getPage(pdfDoc, options) {
    const pages = pdfDoc.getPages();
    return pages[options.pageIndex || 0] || pages[0];
  }
}
