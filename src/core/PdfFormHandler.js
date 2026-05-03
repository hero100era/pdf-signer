import {
  PDFName,
  PDFDict,
  PDFArray,
  PDFString,
  PDFHexString,
  PDFNumber,
  PDFBool,
  PDFRef,
} from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { ValidationError } from "../utils/Errors.js";
import { BYTERANGE_PLACEHOLDER, SIGNATURE_PLACEHOLDER_SIZE_DEFAULT, formatPDFDate } from "./constants.js";

/**
 * Handles PDF form creation and signature field management.
 * Manages AcroForm, signature dictionaries, and signature fields.
 */
export class PdfFormHandler {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.placeholderSize = options.signaturePlaceholderSize || SIGNATURE_PLACEHOLDER_SIZE_DEFAULT;
  }

  /**
   * Embed an array of DER buffers as flate-compressed streams under a key.
   * Appends to an existing array if present, otherwise creates a new one.
   */
  _addDssEntries(dssDict, keyName, buffers, pdfDoc) {
    if (!buffers || buffers.length === 0) return;
    const arr = dssDict.lookupMaybe(PDFName.of(keyName), PDFArray) || pdfDoc.context.obj([]);
    for (const buf of buffers) {
      const stream = pdfDoc.context.flateStream(buf);
      arr.push(pdfDoc.context.register(stream));
    }
    dssDict.set(PDFName.of(keyName), arr);
  }

  /**
   * Add Document Security Store (DSS) for LTV
   */
  addDSS(pdfDoc, ltvData) {
    if (!ltvData || typeof ltvData !== "object") {
      throw new ValidationError("ltvData must be an object with certs, ocsps, and crls arrays");
    }

    const { certs = [], ocsps = [], crls = [] } = ltvData;
    if (certs.length === 0 && ocsps.length === 0 && crls.length === 0) return;

    let dssDict = pdfDoc.catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    if (!dssDict) {
      dssDict = pdfDoc.context.obj({ Type: PDFName.of("DSS") });
      pdfDoc.catalog.set(PDFName.of("DSS"), pdfDoc.context.register(dssDict));
    }

    this._addDssEntries(dssDict, "Certs", certs, pdfDoc);
    this._addDssEntries(dssDict, "OCSPs", ocsps, pdfDoc);
    this._addDssEntries(dssDict, "CRLs", crls, pdfDoc);
  }

  /**
   * Add Validation Related Information (VRI) to DSS
   * @param {PDFDocument} pdfDoc
   * @param {string} sigHashHex - SHA-1 hash of the signature octet string
   * @param {object} ltvData - Validation data for this specific signature
   */
  addVRI(pdfDoc, sigHashHex, ltvData) {
    const catalog = pdfDoc.catalog;
    const dssDict = catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    if (!dssDict) return; // Should have been created by addDSS

    let vriDict = dssDict.lookupMaybe(PDFName.of("VRI"), PDFDict);
    if (!vriDict) {
      vriDict = pdfDoc.context.obj({});
      dssDict.set(PDFName.of("VRI"), vriDict);
    }

    const vriEntry = pdfDoc.context.obj({
      Type: PDFName.of("VRI"),
      TU: PDFString.of(this._formatPDFDate(new Date())),
    });

    // VRI uses singular keys (Cert, OCSP, CRL) vs DSS plural (Certs, OCSPs, CRLs)
    this._addDssEntries(vriEntry, "Cert", ltvData.certs, pdfDoc);
    this._addDssEntries(vriEntry, "OCSP", ltvData.ocsps, pdfDoc);
    this._addDssEntries(vriEntry, "CRL", ltvData.crls, pdfDoc);

    if (sigHashHex) {
      vriDict.set(PDFName.of(sigHashHex.toUpperCase()), vriEntry);
    } else {
      this.logger.trace(
        "[PdfFormHandler] Skipping VRI entry mapping (no signature hash provided for one-pass sign)",
      );
    }
  }

  /**
   * Get or create AcroForm in the PDF
   */
  getOrCreateAcroForm(pdfDoc) {
    // Use high-level API to ensure everything is properly registered
    const catalog = pdfDoc.catalog;

    // Ensure standard signature flags are set
    let acroForm = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
    if (!acroForm) {
      // This shouldn't happen after getForm(), but for safety:
      acroForm = pdfDoc.context.obj({});
      const acroFormRef = pdfDoc.context.register(acroForm);
      catalog.set(PDFName.of("AcroForm"), acroFormRef);
    }

    acroForm.set(PDFName.of("SigFlags"), PDFNumber.of(3));
    acroForm.set(PDFName.of("NeedAppearances"), PDFBool.False);

    if (!acroForm.has(PDFName.of("Fields"))) {
      acroForm.set(PDFName.of("Fields"), pdfDoc.context.obj([]));
    }

    return acroForm;
  }

  /**
   * Get all AcroForm fields as resolved PDF objects.
   * Recursively traverses nested fields (Kids).
   */
  getFields(pdfDoc) {
    const acroForm = this.getOrCreateAcroForm(pdfDoc);
    const fields = acroForm.lookup(PDFName.of("Fields"), PDFArray);
    if (!(fields instanceof PDFArray)) {
      return [];
    }

    const resolvedFields = [];
    this._collectFields(pdfDoc, fields, resolvedFields);
    return resolvedFields;
  }

  /**
   * Recursively collect terminal fields from a fields array.
   * Walks Kids arrays and collects fields that have an /FT entry.
   */
  static collectTerminalFields(pdfDoc, fieldsArray, result) {
    for (let index = 0; index < fieldsArray.size(); index++) {
      const fieldRef = fieldsArray.get(index);
      const field = pdfDoc.context.lookup(fieldRef);
      if (!field) continue;

      const kids = field.get(PDFName.of("Kids"));
      if (kids instanceof PDFArray) {
        PdfFormHandler.collectTerminalFields(pdfDoc, kids, result);
      }

      if (field.has(PDFName.of("FT"))) {
        result.push(field);
      }
    }
  }

  /**
   * Recursively collect fields from a fields array.
   * @private
   */
  _collectFields(pdfDoc, fieldsArray, result) {
    PdfFormHandler.collectTerminalFields(pdfDoc, fieldsArray, result);
  }

  /**
   * Return true when the document already contains at least one signature field
   * with a value dictionary attached.
   */
  hasSignedField(pdfDoc) {
    return this.getFields(pdfDoc).some((field) => {
      const fieldTypeName = field.get(PDFName.of("FT"))?.toString();
      return fieldTypeName === "/Sig" && !!field.get(PDFName.of("V"));
    });
  }

  /**
   * Generate a stable default field name based on existing signature fields.
   */
  generateSignatureFieldName(pdfDoc, requestedName) {
    if (requestedName) {
      return requestedName;
    }

    const existingNames = new Set(
      this.getFields(pdfDoc)
        .filter((field) => field.get(PDFName.of("FT"))?.toString() === "/Sig")
        .map((field) => field.get(PDFName.of("T"))?.value)
        .filter(Boolean),
    );

    let nextIndex = 1;
    while (existingNames.has(`Sig${nextIndex}`)) {
      nextIndex += 1;
    }

    return `Sig${nextIndex}`;
  }

  /**
   * Create signature dictionary
   */
  createSignatureDictionary(pdfDoc, options) {
    const placeholder = Buffer.alloc(this.placeholderSize / 2, 0);

    const sigDict = pdfDoc.context.obj({
      Type: PDFName.of("Sig"),
      Filter: PDFName.of("Adobe.PPKLite"),
      SubFilter: PDFName.of(options.subFilter || "ETSI.CAdES.detached"),
      ByteRange: pdfDoc.context.obj([
        PDFNumber.of(0),
        PDFNumber.of(BYTERANGE_PLACEHOLDER),
        PDFNumber.of(BYTERANGE_PLACEHOLDER),
        PDFNumber.of(BYTERANGE_PLACEHOLDER),
      ]),
      Contents: PDFHexString.of(placeholder.toString("hex")),
      M: PDFString.of(this._formatPDFDate(options.signingTime || new Date())),
    });

    if (options.reason) sigDict.set(PDFName.of("Reason"), PDFString.of(options.reason));
    if (options.location) sigDict.set(PDFName.of("Location"), PDFString.of(options.location));

    const sigDictRef = pdfDoc.context.register(sigDict);
    return { sigDict, sigDictRef };
  }

  /**
   * Create signature field
   */
  async createSignatureField(pdfDoc, options, appearanceRef, getPage, resolveRect) {
    let page = null;
    let rect = [0, 0, 0, 0];

    if (!options.isDocumentTimestamp) {
      page = getPage(pdfDoc, options);
      rect = options.invisible ? [0, 0, 0, 0] : resolveRect(page, options);
    }

    const fieldName = this.generateSignatureFieldName(pdfDoc, options.fieldName);

    const fieldProps = {
      FT: PDFName.of("Sig"),
      T: PDFString.of(fieldName),
    };

    if (!options.isDocumentTimestamp) {
      fieldProps.Type = PDFName.of("Annot");
      fieldProps.Subtype = PDFName.of("Widget");
      fieldProps.Rect = pdfDoc.context.obj(rect);
      fieldProps.F = options.invisible ? 2 : 4;
      fieldProps.P = page.ref;
      if (appearanceRef) fieldProps.AP = pdfDoc.context.obj({ N: appearanceRef });
    }

    const fieldDict = pdfDoc.context.obj(fieldProps);
    const fieldRef = pdfDoc.context.register(fieldDict);

    const modifiedPageRefs = [];
    if (!options.isDocumentTimestamp) {
      const annotsRaw = page.node.dict.get(PDFName.of("Annots"));
      if (annotsRaw instanceof PDFRef) {
        const annotsArray = pdfDoc.context.lookup(annotsRaw);
        annotsArray.push(fieldRef);
        modifiedPageRefs.push(annotsRaw);
      } else if (annotsRaw instanceof PDFArray) {
        annotsRaw.push(fieldRef);
        modifiedPageRefs.push(page.ref);
      } else {
        const newAnnotsArray = pdfDoc.context.obj([fieldRef]);
        const newAnnotsRef = pdfDoc.context.register(newAnnotsArray);
        page.node.dict.set(PDFName.of("Annots"), newAnnotsRef);
        modifiedPageRefs.push(page.ref);
        modifiedPageRefs.push(newAnnotsRef);
      }
    }

    const catalog = pdfDoc.catalog;
    const acroForm = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
    const fields = acroForm.lookup(PDFName.of("Fields"), PDFArray);
    fields.push(fieldRef);

    return { fieldDict, fieldRef, modifiedPageRefs };
  }

  /**
   * Create Document Timestamp Dictionary (/Type /DocTimeStamp)
   * For PAdES-LTA compliance.
   */
  createDocumentTimestampDictionary(pdfDoc, options = {}) {
    const size = options.signaturePlaceholderSize || this.placeholderSize || 8192;

    const sigDict = pdfDoc.context.obj({
      Type: PDFName.of("DocTimeStamp"),
      Filter: PDFName.of("Adobe.PPKLite"),
      SubFilter: PDFName.of("ETSI.RFC3161"),
      Contents: PDFHexString.of("0".repeat(size)),
      ByteRange: PDFArray.withContext(pdfDoc.context),
    });

    // Add ByteRange placeholder
    sigDict.get(PDFName.of("ByteRange")).push(PDFNumber.of(0));
    sigDict.get(PDFName.of("ByteRange")).push(PDFNumber.of(BYTERANGE_PLACEHOLDER));
    sigDict.get(PDFName.of("ByteRange")).push(PDFNumber.of(BYTERANGE_PLACEHOLDER));
    sigDict.get(PDFName.of("ByteRange")).push(PDFNumber.of(BYTERANGE_PLACEHOLDER));

    const sigDictRef = pdfDoc.context.register(sigDict);
    return { sigDictRef, sigDict };
  }

  _formatPDFDate(date) {
    return formatPDFDate(date);
  }
}
