import { PDFName, PDFArray, PDFString, PDFHexString, PDFNumber } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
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
    this.logger = options.logger || defaultLogger;
    this.placeholderSize = options.signaturePlaceholderSize || SIGNATURE_PLACEHOLDER_SIZE_DEFAULT;
  }

  /**
   * Create signature dictionary (/Type /Sig)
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
      M: PDFString.of(formatPDFDate(options.signingTime || new Date())),
    });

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
}
