import { PDFName, PDFDict, PDFArray, PDFNumber, PDFBool, PDFString } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";

/**
 * Manages AcroForm access, field enumeration, and signature field naming.
 * Extracted from PdfFormHandler to isolate AcroForm-related responsibilities.
 */
export class AcroFormRepository {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
  }

  /**
   * Get or create AcroForm in the PDF.
   * Sets SigFlags=3, NeedAppearances=false, and ensures Fields array exists.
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
    AcroFormRepository.collectTerminalFields(pdfDoc, fields, resolvedFields);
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
        AcroFormRepository.collectTerminalFields(pdfDoc, kids, result);
      }

      if (field.has(PDFName.of("FT"))) {
        result.push(field);
      }
    }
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
}
