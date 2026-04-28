import { PDFName, PDFRef, PDFDict } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError, CryptoError } from "../utils/Errors.js";
import { PdfIncrementalUpdater } from "./PdfIncrementalUpdater.js";
import { PdfFormHandler } from "./PdfFormHandler.js";
import { SignatureAppearanceBuilder } from "./SignatureAppearanceBuilder.js";
import {
  BYTERANGE_PLACEHOLDER,
  MIN_SIGNATURE_HEX,
  MAX_SIGNATURE_HEX,
} from "./constants.js";

/**
 * High-level processor for PDF structural changes during signing.
 * Coordinates form updates, appearance generation, incremental saves,
 * and ByteRange/signature placeholder handling.
 */
export class PdfProcessor {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.incrementalUpdater =
      options.incrementalUpdater ||
      new PdfIncrementalUpdater({ logger: this.logger });
    this.formHandler =
      options.formHandler ||
      new PdfFormHandler({
        logger: this.logger,
        signaturePlaceholderSize: options.signaturePlaceholderSize,
      });
    this.appearanceBuilder =
      options.appearanceBuilder ||
      new SignatureAppearanceBuilder({ logger: this.logger });
  }

  /**
   * Prepare PDF for signing or timestamping.
   * @param {import("./SignatureContext").SignatureContext} context
   * @param {Object} metadata
   */
  async prepare(context, metadata = {}) {
    const pdfDoc = await context.getPdfDoc();
    const effectiveOptions = {
      ...context.options,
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
      ? this.formHandler.createDocumentTimestampDictionary(pdfDoc, context.options)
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
    const byteRangeInfo = this._calculateByteRange(pdfBytes);
    const finalPdf = this._applyByteRange(pdfBytes, byteRangeInfo);

    return {
      pdfBytes: finalPdf,
      ...byteRangeInfo
    };
  }

  insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
    const signatureHex = signatureDER.toString("hex");
    
    if (signatureHex.length > signatureLength) {
      throw new CryptoError(`Signature too large: ${signatureHex.length} > ${signatureLength}`, "signature-insert");
    }

    if (signatureHex.length < MIN_SIGNATURE_HEX || signatureHex.length > MAX_SIGNATURE_HEX) {
      throw new CryptoError(`Signature size out of bounds: ${signatureHex.length}`, "signature-bounds");
    }

    const paddedSignature = signatureHex.padEnd(signatureLength, "0");
    if (signatureHex.length < signatureLength) {
      this.logger.trace(
        `[PdfProcessor] Signature padded: ${signatureHex.length} hex chars -> ${signatureLength} (${signatureLength - signatureHex.length} zero bytes added)`,
      );
    }
    const result = Buffer.from(pdfBytes);
    Buffer.from(paddedSignature).copy(result, signatureOffset);
    return result;
  }

  extractBytesToSign(pdfBytes, byteRange) {
    const [offset1, length1, offset2, length2] = byteRange;
    return Buffer.concat([
      pdfBytes.slice(offset1, offset1 + length1),
      pdfBytes.slice(offset2, offset2 + length2),
    ]);
  }

  _calculateByteRange(pdfBytes) {
    const pdfStr = pdfBytes.toString("latin1");
    const pattern = new RegExp(
      `\\/ByteRange\\s*\\[\\s*0\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s*\\]`,
      "g",
    );
    const matches = [...pdfStr.matchAll(pattern)];

    if (matches.length === 0) {
      throw new StructureError("ByteRange placeholder not found", "missing-byterange");
    }

    const match = matches[matches.length - 1];
    const byteRangeOffset = match.index;
    const byteRangeLength = match[0].length;

    const dictStart = pdfStr.lastIndexOf("<<", byteRangeOffset);
    if (dictStart === -1) throw new StructureError("Could not find start of signature dictionary", "missing-dict-start");

    const searchArea = pdfStr.slice(dictStart, Math.min(pdfStr.length, byteRangeOffset + 2048));
    const contentsMatch = /\/Contents\s*</g.exec(searchArea);

    if (!contentsMatch) throw new StructureError("Signature placeholder not found - /Contents missing", "missing-contents");

    const signatureOffset = dictStart + contentsMatch.index + contentsMatch[0].length;
    const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
    if (signatureEnd === -1) throw new StructureError("Invalid signature placeholder - hex string not closed", "invalid-hex-closure");

    const signatureLength = signatureEnd - signatureOffset;

    return {
      byteRange: [0, signatureOffset - 1, signatureEnd + 1, pdfBytes.length - (signatureEnd + 1)],
      signatureOffset,
      signatureLength,
      placeholderOffset: byteRangeOffset,
      placeholderLength: byteRangeLength,
    };
  }

  _applyByteRange(pdfBytes, info) {
    const replacement = `/ByteRange [${info.byteRange.join(" ")}]`.padEnd(info.placeholderLength, " ");
    const result = Buffer.from(pdfBytes);
    result.write(replacement, info.placeholderOffset, "latin1");
    return result;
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
