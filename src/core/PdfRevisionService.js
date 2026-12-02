import { PDFName, PDFRef, PDFDict } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { ValidationError } from "../utils/Errors.js";
import { PdfIncrementalUpdater, resolveCatalogRef } from "./PdfIncrementalUpdater.js";
import { AcroFormRepository } from "./AcroFormRepository.js";
import { SignatureFieldFactory } from "./SignatureFieldFactory.js";
import { SignatureDictionaryFactory } from "./SignatureDictionaryFactory.js";
import { DssRepository } from "./DssRepository.js";
import { SignatureAppearanceBuilder } from "./SignatureAppearanceBuilder.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { computeVriHash } from "./algorithms.js";
import { PreparedPdfRevision } from "./PreparedPdfRevision.js";
import { SIGNATURE_RECT } from "./constants.js";

const ALLOWED_METADATA_KEYS = [
  "reason",
  "location",
  "contactInfo",
  "signerName",
  "fieldName",
  "pageIndex",
  "rect",
  "invisible",
  "appearanceImage",
  "appearanceStream",
  "signingTime",
];

/**
 * The single PDF-facing dependency used by SigningPipeline.
 * Encapsulates all PDF structural operations: revision preparation,
 * DSS/VRI embedding, incremental saves, and document timestamp appending.
 */
export class PdfRevisionService {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.incrementalUpdater =
      options.incrementalUpdater || new PdfIncrementalUpdater({ logger: this.logger });
    this.acroFormRepository = options.acroFormRepository || new AcroFormRepository();
    this.signatureFieldFactory = options.signatureFieldFactory || new SignatureFieldFactory();
    this.signatureDictionaryFactory =
      options.signatureDictionaryFactory ||
      new SignatureDictionaryFactory({
        signaturePlaceholderSize: options.signaturePlaceholderSize,
      });
    this.dssRepository = options.dssRepository || new DssRepository({ logger: this.logger });
    this.appearanceBuilder =
      options.appearanceBuilder || new SignatureAppearanceBuilder({ logger: this.logger });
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
    const safeMetadata = {};
    if (metadata && typeof metadata === "object") {
      for (const key of ALLOWED_METADATA_KEYS) {
        if (metadata[key] !== undefined) {
          safeMetadata[key] = metadata[key];
        }
      }
    }

    const effectiveOptions = {
      ...options,
      ...safeMetadata,
      signingTime:
        context.signingTime || safeMetadata.signingTime || options.signingTime || new Date(),
    };
    if (
      !(effectiveOptions.signingTime instanceof Date) ||
      Number.isNaN(effectiveOptions.signingTime.getTime())
    ) {
      throw new ValidationError("signingTime must be a valid Date instance.");
    }

    const isDocumentTimestamp = metadata?.isDocumentTimestamp === true;

    // 1. Manage DSS for LTV
    if (context.ltvData) {
      this.logger.info("[PdfRevisionService] Embedding DSS for LTV...");
      this.dssRepository.addDSS(pdfDoc, context.ltvData);
    }

    const hasExistingSignatures = this.acroFormRepository.hasSignedField(pdfDoc);
    this.acroFormRepository.getOrCreateAcroForm(pdfDoc);

    // 2. Resolve page & rect once for non-timestamp signatures, then build appearance
    let page = null;
    let rect = [0, 0, 0, 0];
    let appearance = null;
    if (!isDocumentTimestamp) {
      page = this._getPage(pdfDoc, effectiveOptions);
      if (!effectiveOptions.invisible) {
        rect = this._resolveRect(page, effectiveOptions);
        appearance = await this.appearanceBuilder.createAppearance(pdfDoc, effectiveOptions, rect);
      }
    }

    // 3. Create Signature Field and Dictionary
    const fieldName = this.acroFormRepository.generateSignatureFieldName(
      pdfDoc,
      effectiveOptions.fieldName,
    );

    const signatureFieldResult = await this.signatureFieldFactory.createSignatureField(pdfDoc, {
      fieldName,
      options: { ...effectiveOptions, isDocumentTimestamp },
      appearanceRef: appearance?.appearanceRef,
      page,
      rect,
    });

    const { sigDictRef } = isDocumentTimestamp
      ? this.signatureDictionaryFactory.createDocumentTimestampDictionary(pdfDoc, effectiveOptions)
      : this.signatureDictionaryFactory.createSignatureDictionary(pdfDoc, effectiveOptions);

    signatureFieldResult.fieldDict.set(PDFName.of("V"), sigDictRef);

    // 4. Save PDF
    let pdfBytes;

    if (hasExistingSignatures || isDocumentTimestamp) {
      this.logger.info("[PdfRevisionService] Using incremental update.");
      const modifiedRefs = this._collectModifiedRefs(
        pdfDoc,
        signatureFieldResult.fieldRef,
        sigDictRef,
        appearance,
        signatureFieldResult.modifiedPageRefs,
        Boolean(context.ltvData),
      );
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
    const finalPdf = ByteRangeManager.applyByteRange(pdfBytes, byteRangeInfo);

    return new PreparedPdfRevision({
      pdfBytes: finalPdf,
      byteRange: byteRangeInfo.byteRange,
      signatureOffset: byteRangeInfo.signatureOffset,
      signatureLength: byteRangeInfo.signatureLength,
    });
  }

  /**
   * Append a VRI entry as an incremental revision.
   * @param {import("./SignatureContext").SignatureContext} context
   * @param {Buffer} signedPdf - Current signed PDF bytes
   * @param {Buffer} cmsSignature - CMS signature bytes (for VRI hash)
   * @returns {Promise<Buffer>} Updated PDF bytes
   */
  async appendVriRevision(context, signedPdf, cmsSignature) {
    const pdfDoc = await context.getPdfDoc();
    const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

    const sigHash = computeVriHash(cmsSignature);
    this.dssRepository.addVRI(pdfDoc, sigHash, context.ltvData, context.signingTime);

    const modifiedRefs = this._collectDssRefs(pdfDoc, { includeCatalog: true });

    return this.incrementalUpdater.saveIncremental(
      pdfDoc,
      signedPdf,
      modifiedRefs,
      originalLargestObjNum,
    );
  }

  _collectDssRefs(pdfDoc, { includeCatalog = false } = {}) {
    const refs = [];
    if (includeCatalog) {
      const catalogRef = resolveCatalogRef(pdfDoc);
      if (catalogRef) refs.push(catalogRef);
    }
    const dssEntry = pdfDoc.catalog.get(PDFName.of("DSS"));
    if (dssEntry instanceof PDFRef) {
      refs.push(dssEntry);
      const dssDict = pdfDoc.context.lookupMaybe(dssEntry, PDFDict);
      const vriRef = dssDict?.get(PDFName.of("VRI"));
      if (vriRef instanceof PDFRef) refs.push(vriRef);
    } else if (dssEntry instanceof PDFDict) {
      const vriRef = dssEntry.get(PDFName.of("VRI"));
      if (vriRef instanceof PDFRef) refs.push(vriRef);
    }
    return refs;
  }

  _collectModifiedRefs(
    pdfDoc,
    signatureFieldRef,
    sigDictRef,
    appearance,
    modifiedPageRefs = [],
    includeDss = false,
  ) {
    const refs = new Set([signatureFieldRef, sigDictRef]);
    const catalogRef = resolveCatalogRef(pdfDoc);
    if (catalogRef) refs.add(catalogRef);

    for (const ref of modifiedPageRefs) refs.add(ref);

    if (appearance?.appearanceRef) {
      refs.add(appearance.appearanceRef);
      if (appearance.imageRef instanceof PDFRef) refs.add(appearance.imageRef);
    }

    const acroFormEntry = pdfDoc.catalog.get(PDFName.of("AcroForm"));
    if (acroFormEntry instanceof PDFRef) {
      refs.add(acroFormEntry);
      const acroForm = pdfDoc.context.lookupMaybe(acroFormEntry, PDFDict);
      const fieldsRef = acroForm?.get(PDFName.of("Fields"));
      if (fieldsRef instanceof PDFRef) refs.add(fieldsRef);
    } else if (acroFormEntry instanceof PDFDict) {
      const fieldsRef = acroFormEntry.get(PDFName.of("Fields"));
      if (fieldsRef instanceof PDFRef) refs.add(fieldsRef);
    }

    if (includeDss) {
      for (const ref of this._collectDssRefs(pdfDoc)) refs.add(ref);
    }

    return Array.from(refs);
  }

  _resolveRect(page, options) {
    if (options.rect) {
      if (
        !Array.isArray(options.rect) ||
        options.rect.length !== 4 ||
        !options.rect.every((n) => typeof n === "number" && Number.isFinite(n))
      ) {
        throw new ValidationError("Signature rect must be an array of 4 finite numbers");
      }
      return options.rect;
    }
    const { width } = page.getSize();
    const x1 = Math.max(0, width - SIGNATURE_RECT.RIGHT_MARGIN);
    return [
      x1,
      SIGNATURE_RECT.BOTTOM_OFFSET,
      x1 + SIGNATURE_RECT.WIDTH,
      SIGNATURE_RECT.BOTTOM_OFFSET + SIGNATURE_RECT.HEIGHT,
    ];
  }

  _getPage(pdfDoc, options) {
    const pages = pdfDoc.getPages();
    if (pages.length === 0) {
      throw new ValidationError("PDF document contains no pages");
    }
    const idx = options.pageIndex ?? 0;
    if (!Number.isInteger(idx) || idx < 0 || idx >= pages.length) {
      throw new ValidationError(
        `Invalid pageIndex ${idx}: document has ${pages.length} page(s) (valid range: 0..${pages.length - 1})`,
      );
    }
    return pages[idx];
  }
}
