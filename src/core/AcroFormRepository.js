import { PDFName, PDFDict, PDFArray, PDFNumber, PDFBool, PDFString, PDFHexString } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";

/**
 * Manages AcroForm access, field enumeration, and signature field naming.
 * Isolates AcroForm-related responsibilities.
 */
export class AcroFormRepository {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
  }

  /**
   * Get or create AcroForm in the PDF.
   * Ensures SigFlags includes bits 1 & 2 (SignaturesExist | AppendOnly) and Fields array exists.
   */
  getOrCreateAcroForm(pdfDoc) {
    const catalog = pdfDoc.catalog;

    let acroForm = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
    const createdNew = !acroForm;
    if (!acroForm) {
      acroForm = pdfDoc.context.obj({});
      const acroFormRef = pdfDoc.context.register(acroForm);
      catalog.set(PDFName.of("AcroForm"), acroFormRef);
    }

    const existingSigFlags = acroForm.lookupMaybe(PDFName.of("SigFlags"), PDFNumber);
    const mergedFlags = (existingSigFlags ? existingSigFlags.asNumber() : 0) | 3;
    acroForm.set(PDFName.of("SigFlags"), PDFNumber.of(mergedFlags));

    if (createdNew) {
      acroForm.set(PDFName.of("NeedAppearances"), PDFBool.False);
    }

    if (!acroForm.has(PDFName.of("Fields"))) {
      acroForm.set(PDFName.of("Fields"), pdfDoc.context.obj([]));
    }

    return acroForm;
  }

  /**
   * Get all AcroForm fields as resolved PDF objects (read-only; does not mutate PDF).
   * Recursively traverses nested fields (Kids) and resolves inherited /FT attributes.
   */
  getFields(pdfDoc) {
    const acroForm = pdfDoc.catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
    if (!acroForm) {
      return [];
    }
    const fields = acroForm.lookupMaybe(PDFName.of("Fields"), PDFArray);
    if (!(fields instanceof PDFArray)) {
      return [];
    }

    const resolvedFields = [];
    AcroFormRepository.collectTerminalFields(pdfDoc, fields, resolvedFields);
    return resolvedFields;
  }

  /**
   * Recursively collect terminal fields from a fields array.
   * Walks direct and indirect Kids arrays with cycle protection and propagates inherited /FT.
   */
  static collectTerminalFields(
    pdfDoc,
    fieldsArray,
    result,
    inheritedFT = null,
    visited = new Set(),
  ) {
    for (let index = 0; index < fieldsArray.size(); index++) {
      const fieldRef = fieldsArray.get(index);
      const field = pdfDoc.context.lookup(fieldRef);
      if (!(field instanceof PDFDict)) continue;
      if (visited.has(field)) continue;
      visited.add(field);

      const ownFT = field.lookupMaybe(PDFName.of("FT"), PDFName) || field.get(PDFName.of("FT"));
      const effectiveFT = ownFT || inheritedFT;

      const kids = field.lookupMaybe(PDFName.of("Kids"), PDFArray);
      if (kids instanceof PDFArray && kids.size() > 0) {
        AcroFormRepository.collectTerminalFields(pdfDoc, kids, result, effectiveFT, visited);
      }

      if (effectiveFT && (!kids || kids.size() === 0 || field.has(PDFName.of("V")))) {
        if (!ownFT && effectiveFT) {
          // Track effective inherited /FT without mutating the PDF dictionary
          field.__inheritedFT = effectiveFT;
        }
        result.push(field);
      }
    }
  }

  /**
   * Return the effective /FT PDFName string for a collected field.
   */
  static getEffectiveFieldType(field) {
    const ft = field.get(PDFName.of("FT")) || field.__inheritedFT;
    return ft?.toString();
  }

  /**
   * Return true when the document already contains at least one signature field
   * with a value dictionary attached.
   */
  hasSignedField(pdfDoc) {
    return this.getFields(pdfDoc).some((field) => {
      const fieldTypeName = AcroFormRepository.getEffectiveFieldType(field);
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
        .filter((field) => AcroFormRepository.getEffectiveFieldType(field) === "/Sig")
        .map((field) => {
          const tObj = pdfDoc.context.lookup(field.get(PDFName.of("T")));
          if (tObj instanceof PDFString || tObj instanceof PDFHexString) {
            return tObj.decodeText();
          }
          return tObj?.value;
        })
        .filter(Boolean),
    );

    let nextIndex = 1;
    while (existingNames.has(`Sig${nextIndex}`)) {
      nextIndex += 1;
    }

    return `Sig${nextIndex}`;
  }
}
