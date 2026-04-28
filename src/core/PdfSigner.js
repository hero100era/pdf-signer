import { SignatureContext } from "./SignatureContext.js";
import { LtvManager } from "./LtvManager.js";
import { PdfProcessor } from "./PdfProcessor.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { SignatureVerifier } from "./SignatureVerifier.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { defaultLogger } from "../utils/Logger.js";
import {
  ValidationError,
  CryptoError,
} from "../utils/Errors.js";
import { setupPkijs } from "../utils/pkijs-setup.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import {
  assertSupportedSignatureAlgorithm,
  getHashAlgorithm,
} from "./algorithms.js";
import {
  SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
  SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP,
} from "./constants.js";
import {
  EIDAS_LEVELS,
  createEIDASParameters,
} from "./eidas.js";

/**
 * Main class for signing and verifying PDF documents.
 */
export class PdfSigner {
  constructor(options = {}, deps = {}) {
    setupPkijs();
    const eidasParams = createEIDASParameters({
      level: options.eidasLevel || EIDAS_LEVELS.BASELINE,
      includeTimestamp: options.includeTimestamp,
    });

    const includeTimestamp =
      options.includeTimestamp ??
      (eidasParams.includeTimestamp ||
      !!(options.tsaUrl || process.env.TSA_URL));
    const includeLTV =
      options.includeLTV ?? eidasParams.includeValidationData ?? false;

    this.logger = options.logger && typeof options.logger.info === "function"
        ? options.logger
        : defaultLogger;

    this.options = {
      algorithm: options.algorithm || "SHA256withRSA",
      includeTimestamp,
      verifyChain: options.verifyChain ?? true,
      tsaUrl: options.tsaUrl || process.env.TSA_URL || null,
      tsaUsername: options.tsaUsername || process.env.TSA_USERNAME || null,
      tsaPassword: options.tsaPassword || process.env.TSA_PASSWORD || null,
      signaturePlaceholderSize: options.signaturePlaceholderSize ||
        (includeTimestamp ? SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP : SIGNATURE_PLACEHOLDER_SIZE_DEFAULT),
      includeLTV,
      strictLTV: options.strictLTV ?? false,
      eidasLevel: eidasParams.level,
      subFilter: options.subFilter || eidasParams.subFilter,
    };

    assertSupportedSignatureAlgorithm(this.options.algorithm);

    this.pdfProcessor = deps.pdfProcessor || new PdfProcessor({
      signaturePlaceholderSize: this.options.signaturePlaceholderSize,
      logger: this.logger,
    });
    
    this.ltvManager = deps.ltvManager || new LtvManager({ logger: this.logger });
    this.cmsBuilder = deps.cmsBuilder || new AdvancedCMSBuilder();
    this.extractor = deps.extractor || new SignatureExtractor({ logger: this.logger });

    this.verifier = deps.verifier || new SignatureVerifier({
      verifyChain: this.options.verifyChain,
      logger: this.logger,
      deps: {
        extractor: this.extractor,
        pdfProcessor: this.pdfProcessor,
      },
    });

    if (this.options.includeTimestamp && this.options.tsaUrl) {
      this.timestampProvider = deps.timestampProvider || new TimestampProvider({
        url: this.options.tsaUrl,
        username: this.options.tsaUsername,
        password: this.options.tsaPassword,
        logger: this.logger,
      });
    }
  }

  /**
   * Sign a PDF document.
   *
   * @param {Buffer} pdfBuffer - The PDF document to sign
   * @param {import("../providers/BaseProvider.js").BaseProvider} provider - Initialized signature provider
   * @param {Object} [metadata] - Signature appearance and metadata
   * @returns {Promise<Buffer>} The signed PDF document
   */
  async sign(pdfBuffer, provider, metadata = {}) {
    const context = new SignatureContext(pdfBuffer, { ...this.options, ...metadata });
    
    await this._prepareContext(context, provider);
    
    if (this.options.includeLTV) {
      await this._collectValidationData(context);
    }

    const { pdfBytes, byteRange, signatureOffset, signatureLength } = 
      await this.pdfProcessor.prepare(context, metadata);

    const bytesToSign = this.pdfProcessor.extractBytesToSign(pdfBytes, byteRange);
    
    const cmsSignature = await this._createSignatureStructure(context, provider, bytesToSign);

    if (cmsSignature.length * 2 > signatureLength) {
      throw new CryptoError("CMS size exceeds placeholder.", "cms_too_large");
    }

    let signedPdf = this.pdfProcessor.insertSignature(
      pdfBytes,
      cmsSignature,
      signatureOffset,
      signatureLength,
    );

    await context.updatePdfBuffer(signedPdf);

    return this._finalizeSignature(context, signedPdf, cmsSignature);
  }

  async _prepareContext(context, provider) {
    provider.ensureInitialized();
    const certChainPems = await provider.getCertificateChain();
    const leafCert = CertificateUtils.fromPem(certChainPems[0]);
    
    // eIDAS: Validate signing time
    if (context.signingTime < leafCert.notBefore.value || context.signingTime > leafCert.notAfter.value) {
      throw new ValidationError("Signing time is outside certificate validity period.");
    }

    context.setCertChain(certChainPems, leafCert);
  }

  async _collectValidationData(context) {
    this.logger.info("[PdfSigner] Fetching LTV data...");
    const ltvData = await this.ltvManager.fetchLtvData(context.certChainPems, this.options);
    context.setLtvData(ltvData);
  }

  async _createSignatureStructure(context, provider, bytesToSign) {
    const hashAlgorithm = getHashAlgorithm(this.options.algorithm);

    const authAttrBytes = this.cmsBuilder.buildAuthenticatedAttributesBytes({
      contentBuffer: bytesToSign,
      hashAlgorithm,
      signingTime: context.signingTime,
      signerCert: context.leafCert,
      eidasLevel: this.options.eidasLevel,
    });

    this.logger.info("[PdfSigner] Signing...");
    const rawSignature = await provider.sign(authAttrBytes, this.options.algorithm);

    let tsaToken = null;
    if (this.timestampProvider) {
      this.logger.info("[PdfSigner] Timestamping...");
      tsaToken = await this.timestampProvider.getTimestamp(rawSignature, hashAlgorithm);
    }

    this.logger.info("[PdfSigner] Building CMS...");
    return this.cmsBuilder.buildSignedData({
      contentBuffer: bytesToSign,
      signature: rawSignature,
      certChainPems: context.certChainPems,
      signatureAlgorithm: this.options.algorithm,
      hashAlgorithm,
      signingTime: context.signingTime,
      tsaResponse: tsaToken,
      ltvData: context.ltvData,
      eidasLevel: this.options.eidasLevel,
    });
  }

  async _finalizeSignature(context, signedPdf, cmsSignature) {
    if (this.options.includeLTV && context.ltvData) {
      this.logger.info("[PdfSigner] Adding VRI entry for PAdES-LT...");
      // Create a fresh pdfDoc to avoid including signature placeholder in incremental update
      const { PDFDocument } = await import("pdf-lib");
      const pdfDoc = await PDFDocument.load(signedPdf, { ignoreEncryption: true });
      const originalLargestObjNum = pdfDoc.context.largestObjectNumber;
      
      const modifiedRefs = this.ltvManager.addVriEntry(pdfDoc, cmsSignature, context.ltvData, this.pdfProcessor.formHandler);
      
      signedPdf = await this.pdfProcessor.incrementalUpdater.saveIncremental(
        pdfDoc,
        signedPdf,
        modifiedRefs,
        originalLargestObjNum
      );
    }

    if (this.options.eidasLevel === EIDAS_LEVELS.LTA) {
      this.logger.info("[PdfSigner] Appending Document Timestamp for PAdES-LTA...");
      return this.addDocumentTimestamp(signedPdf);
    }

    return signedPdf;
  }

  /**
   * Add a Document Timestamp (PAdES-LTA)
   */
  async addDocumentTimestamp(pdfBuffer) {
    if (!this.timestampProvider) {
      throw new ValidationError("LTA level requires timestampProvider");
    }

    const context = new SignatureContext(pdfBuffer, this.options);
    const { pdfBytes, byteRange, signatureOffset, signatureLength } =
      await this.pdfProcessor.prepare(context, { invisible: true, isDocumentTimestamp: true });

    const bytesToSign = this.pdfProcessor.extractBytesToSign(pdfBytes, byteRange);
    const hashAlgorithm = getHashAlgorithm(this.options.algorithm);
    
    const timestampToken = await this.timestampProvider.getTimestamp(bytesToSign, hashAlgorithm);

    return this.pdfProcessor.insertSignature(
      pdfBytes,
      timestampToken,
      signatureOffset,
      signatureLength,
    );
  }

  /**
   * Verify the most recent signature in a PDF document.
   * Delegates to SignatureVerifier.
   *
   * @param {Buffer} pdfBuffer - The signed PDF document to verify
   * @returns {Promise<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string}>}
   */
  async verify(pdfBuffer) {
    return this.verifier.verify(pdfBuffer);
  }

  /**
   * Verify all signatures in a PDF document.
   * Delegates to SignatureVerifier.
   *
   * @param {Buffer} pdfBuffer - The signed PDF document to verify
   * @returns {Promise<Array<{valid: boolean, reason?: string, signerInfo?: Object, fieldName?: string}>>}
   */
  async verifyAll(pdfBuffer) {
    return this.verifier.verifyAll(pdfBuffer);
  }
}
