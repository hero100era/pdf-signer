import { defaultLogger } from "../utils/Logger.js";
import { AcroFormRepository } from "./AcroFormRepository.js";
import { SignatureFieldFactory } from "./SignatureFieldFactory.js";
import { SignatureDictionaryFactory } from "./SignatureDictionaryFactory.js";
import { DssRepository } from "./DssRepository.js";
import { SIGNATURE_PLACEHOLDER_SIZE_DEFAULT } from "./constants.js";

/**
 * Compatibility wrapper that delegates to the extracted collaborators.
 * Preserves the public interface for any code still referencing PdfFormHandler.
 *
 * New code should use AcroFormRepository, SignatureFieldFactory,
 * SignatureDictionaryFactory, and DssRepository directly.
 */
export class PdfFormHandler {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    const placeholderSize = options.signaturePlaceholderSize || SIGNATURE_PLACEHOLDER_SIZE_DEFAULT;

    this._acroFormRepository = new AcroFormRepository({ logger: this.logger });
    this._signatureFieldFactory = new SignatureFieldFactory({ logger: this.logger });
    this._signatureDictionaryFactory = new SignatureDictionaryFactory({
      logger: this.logger,
      signaturePlaceholderSize: placeholderSize,
    });
    this._dssRepository = new DssRepository({ logger: this.logger });
  }

  // ── DssRepository delegates ────────────────────────────────────────────

  addDSS(pdfDoc, ltvData) {
    return this._dssRepository.addDSS(pdfDoc, ltvData);
  }

  addVRI(pdfDoc, sigHashHex, ltvData) {
    return this._dssRepository.addVRI(pdfDoc, sigHashHex, ltvData);
  }

  // ── AcroFormRepository delegates ───────────────────────────────────────

  getOrCreateAcroForm(pdfDoc) {
    return this._acroFormRepository.getOrCreateAcroForm(pdfDoc);
  }

  getFields(pdfDoc) {
    return this._acroFormRepository.getFields(pdfDoc);
  }

  static collectTerminalFields(pdfDoc, fieldsArray, result) {
    return AcroFormRepository.collectTerminalFields(pdfDoc, fieldsArray, result);
  }

  hasSignedField(pdfDoc) {
    return this._acroFormRepository.hasSignedField(pdfDoc);
  }

  generateSignatureFieldName(pdfDoc, requestedName) {
    return this._acroFormRepository.generateSignatureFieldName(pdfDoc, requestedName);
  }

  // ── SignatureDictionaryFactory delegates ───────────────────────────────

  createSignatureDictionary(pdfDoc, options) {
    return this._signatureDictionaryFactory.createSignatureDictionary(pdfDoc, options);
  }

  createDocumentTimestampDictionary(pdfDoc, options = {}) {
    return this._signatureDictionaryFactory.createDocumentTimestampDictionary(pdfDoc, options);
  }

  // ── SignatureFieldFactory delegate ─────────────────────────────────────

  async createSignatureField(pdfDoc, options, appearanceRef, getPage, resolveRect) {
    const fieldName = this.generateSignatureFieldName(pdfDoc, options.fieldName);
    return this._signatureFieldFactory.createSignatureField(pdfDoc, {
      fieldName,
      options,
      appearanceRef,
      getPage,
      resolveRect,
    });
  }
}
