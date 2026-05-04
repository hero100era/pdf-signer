import { PDFName, PDFDict, PDFArray, PDFString, PDFRef } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";

/**
 * Factory for creating signature fields in a PDF document.
 *
 * Responsible for constructing the field dictionary, registering it,
 * and wiring it into page annotations and the AcroForm Fields array.
 *
 * Unlike PdfFormHandler, this class accepts the field name as an
 * explicit parameter rather than generating it internally, since
 * field-name generation is moving to AcroFormRepository.
 */
export class SignatureFieldFactory {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
  }

  /**
   * Create a signature field with widget and add it to the document.
   *
   * @param {PDFDocument} pdfDoc
   * @param {object} params
   * @param {string}       params.fieldName     - Pre-resolved field name (e.g. "Sig1")
   * @param {object}       params.options       - Signing options (isDocumentTimestamp, invisible, etc.)
   * @param {PDFRef|void}  params.appearanceRef - Ref to the appearance stream (may be undefined)
   * @param {function}     params.getPage       - (pdfDoc, options) => PDFPage
   * @param {function}     params.resolveRect   - (page, options) => [number, number, number, number]
   * @returns {Promise<{ fieldDict: PDFDict, fieldRef: PDFRef, modifiedPageRefs: PDFRef[] }>}
   */
  async createSignatureField(pdfDoc, { fieldName, options, appearanceRef, getPage, resolveRect }) {
    let page = null;
    let rect = [0, 0, 0, 0];

    if (!options.isDocumentTimestamp) {
      page = getPage(pdfDoc, options);
      rect = options.invisible ? [0, 0, 0, 0] : resolveRect(page, options);
    }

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
}
