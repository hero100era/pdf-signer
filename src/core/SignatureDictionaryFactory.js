import { PDFName, PDFString, PDFHexString, PDFNumber } from "pdf-lib";
import {
  BYTERANGE_PLACEHOLDER,
  SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
  formatPDFDate,
} from "./constants.js";

/**
 * Factory for creating PDF signature dictionaries.
 * Handles /Type /Sig and /Type /DocTimeStamp dictionary creation.
 */
export class SignatureDictionaryFactory {
  constructor(options = {}) {
    this.placeholderSize = options.signaturePlaceholderSize || SIGNATURE_PLACEHOLDER_SIZE_DEFAULT;
  }

  _createBaseDictionary(pdfDoc, { type, subFilter, placeholderSize }) {
    const size = placeholderSize || this.placeholderSize;
    return pdfDoc.context.obj({
      Type: PDFName.of(type),
      Filter: PDFName.of("Adobe.PPKLite"),
      SubFilter: PDFName.of(subFilter),
      ByteRange: pdfDoc.context.obj([
        PDFNumber.of(0),
        PDFNumber.of(BYTERANGE_PLACEHOLDER),
        PDFNumber.of(BYTERANGE_PLACEHOLDER),
        PDFNumber.of(BYTERANGE_PLACEHOLDER),
      ]),
      Contents: PDFHexString.of("0".repeat(size)),
    });
  }

  /**
   * Create signature dictionary (/Type /Sig)
   */
  createSignatureDictionary(pdfDoc, options = {}) {
    const sigDict = this._createBaseDictionary(pdfDoc, {
      type: "Sig",
      subFilter: options.subFilter || "ETSI.CAdES.detached",
      placeholderSize: options.signaturePlaceholderSize,
    });
    sigDict.set(PDFName.of("M"), PDFString.of(formatPDFDate(options.signingTime || new Date())));

    if (options.reason) sigDict.set(PDFName.of("Reason"), PDFString.of(options.reason));
    if (options.location) sigDict.set(PDFName.of("Location"), PDFString.of(options.location));

    const sigDictRef = pdfDoc.context.register(sigDict);
    return { sigDict, sigDictRef };
  }

  /**
   * Create Document Timestamp Dictionary (/Type /DocTimeStamp)
   * For PAdES-LTA compliance.
   */
  createDocumentTimestampDictionary(pdfDoc, options = {}) {
    const sigDict = this._createBaseDictionary(pdfDoc, {
      type: "DocTimeStamp",
      subFilter: "ETSI.RFC3161",
      placeholderSize: options.signaturePlaceholderSize,
    });

    const sigDictRef = pdfDoc.context.register(sigDict);
    return { sigDictRef, sigDict };
  }
}
