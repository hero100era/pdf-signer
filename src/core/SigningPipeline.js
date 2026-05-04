// src/core/SigningPipeline.js
import { SignatureContext } from "./SignatureContext.js";
import { ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { getHashAlgorithm, normalizeHashName } from "./algorithms.js";
import { EIDAS_LEVELS, buildSigningCertificateV2Attribute } from "./eidas.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { PreparedPdfRevision } from "./PreparedPdfRevision.js";

/**
 * Encapsulates the full signing flow as a sequenced pipeline.
 *
 * Uses PdfRevisionService as its only PDF-facing dependency.
 * No longer reaches into PDF subcomponents directly.
 */
export class SigningPipeline {
  /**
   * @param {object} deps
   * @param {import("./PdfRevisionService.js").PdfRevisionService} deps.revisionService
   * @param {AdvancedCMSBuilder} deps.cmsBuilder
   * @param {LtvManager} deps.ltvManager
   * @param {TimestampProvider} [deps.timestampProvider]
   */
  constructor(deps) {
    this.revisionService = deps.revisionService;
    this.cmsBuilder = deps.cmsBuilder;
    this.ltvManager = deps.ltvManager;
    this.timestampProvider = deps.timestampProvider || null;
  }

  /**
   * Execute the full signing pipeline.
   * @param {Buffer} pdfBuffer
   * @param {import("../providers/BaseProvider.js").BaseProvider} provider
   * @param {{ algorithm: string, eidasLevel: string, includeLTV: boolean,
   * includeTimestamp: boolean, logger: object }} opts - Resolved SigningConfig
   * @param {object} [metadata]
   * @returns {Promise<Buffer>} Signed PDF
   */
  async sign(pdfBuffer, provider, opts, metadata = {}) {
    const context = new SignatureContext(pdfBuffer);
    if (opts.signingTime || metadata.signingTime)
      context.signingTime = opts.signingTime || metadata.signingTime;

    const { logger, includeLTV, eidasLevel } = opts;
    const signOpts = { algorithm: opts.algorithm, eidasLevel, logger };

    await this._prepareContext(context, provider);

    if (includeLTV) {
      await this._collectValidationData(context, opts, logger);
    }

    const preparedRevision = await this.revisionService.prepare(context, opts, metadata);

    const bytesToSign = ByteRangeManager.extractBytesToSign(preparedRevision.pdfBytes, preparedRevision.byteRange);
    const cmsSignature = await this._createSignatureStructure(
      context,
      provider,
      bytesToSign,
      signOpts,
    );

    if (cmsSignature.length * 2 > preparedRevision.signatureLength) {
      throw new CryptoError("CMS size exceeds placeholder.", "cms_too_large");
    }

    let signedPdf = ByteRangeManager.insertSignature(
      preparedRevision.pdfBytes,
      cmsSignature,
      preparedRevision.signatureOffset,
      preparedRevision.signatureLength,
    );
    await context.updatePdfBuffer(signedPdf);

    return this._finalizeSignature(context, signedPdf, cmsSignature, opts);
  }

  /**
   * Add a Document Timestamp for PAdES-LTA.
   * @param {Buffer} pdfBuffer
   * @param {object} options - Resolved SigningConfig
   * @returns {Promise<Buffer>}
   */
  async addDocumentTimestamp(pdfBuffer, opts = {}, cachedPdfDoc = null) {
    const { algorithm } = opts;
    if (!this.timestampProvider) {
      throw new ValidationError("LTA level requires timestampProvider");
    }

    const context = new SignatureContext(pdfBuffer);
    if (opts.signingTime) context.signingTime = opts.signingTime;
    if (cachedPdfDoc) context.injectPdfDoc(cachedPdfDoc);

    const preparedRevision =
      await this.revisionService.prepare(context, opts, {
        invisible: true,
        isDocumentTimestamp: true,
      });

    const bytesToSign = ByteRangeManager.extractBytesToSign(preparedRevision.pdfBytes, preparedRevision.byteRange);
    const hashAlgorithm = getHashAlgorithm(algorithm);
    const timestampToken = await this.timestampProvider.getTimestamp(bytesToSign, hashAlgorithm);

    return ByteRangeManager.insertSignature(
      preparedRevision.pdfBytes,
      timestampToken,
      preparedRevision.signatureOffset,
      preparedRevision.signatureLength,
    );
  }

  // ── Pipeline steps ────────────────────────────────────────────────────────

  async _prepareContext(context, provider) {
    provider.ensureInitialized();
    const certChainPems = await provider.getCertificateChain();
    const leafCert = CertificateUtils.fromPem(certChainPems[0]);

    if (
      context.signingTime < leafCert.notBefore.value ||
      context.signingTime > leafCert.notAfter.value
    ) {
      throw new ValidationError("Signing time is outside certificate validity period.");
    }

    context.certChainPems = certChainPems;
    context.leafCert = leafCert;
  }

  async _collectValidationData(context, options, logger) {
    logger.info("[SigningPipeline] Fetching LTV data...");
    const ltvData = await this.ltvManager.fetchLtvData(context.certChainPems, options);
    context.ltvData = ltvData;
  }

  async _createSignatureStructure(
    context,
    provider,
    bytesToSign,
    { algorithm, eidasLevel, logger },
  ) {
    const hashAlgorithm = getHashAlgorithm(algorithm);

    if (normalizeHashName(hashAlgorithm) === "sha1" && eidasLevel !== EIDAS_LEVELS.LEGACY) {
      throw new ValidationError(`SHA-1 is not permitted for eIDAS ${eidasLevel} signatures.`);
    }

    const extraAttributes = [];
    if (context.leafCert && eidasLevel !== EIDAS_LEVELS.LEGACY) {
      extraAttributes.push(buildSigningCertificateV2Attribute(context.leafCert, hashAlgorithm));
    }

    const authAttrBytes = this.cmsBuilder.buildAuthenticatedAttributesBytes({
      contentBuffer: bytesToSign,
      hashAlgorithm,
      signingTime: context.signingTime,
      signerCert: context.leafCert,
      extraAttributes,
    });

    logger.info("[SigningPipeline] Signing...");
    const rawSignature = await provider.sign(authAttrBytes, algorithm);

    let tsaToken = null;
    if (this.timestampProvider) {
      logger.info("[SigningPipeline] Timestamping...");
      tsaToken = await this.timestampProvider.getTimestamp(rawSignature, hashAlgorithm);
    }

    logger.info("[SigningPipeline] Building CMS...");
    return this.cmsBuilder.buildSignedData({
      contentBuffer: bytesToSign,
      signature: rawSignature,
      certChainPems: context.certChainPems,
      signatureAlgorithm: algorithm,
      hashAlgorithm,
      signingTime: context.signingTime,
      tsaResponse: tsaToken,
      ltvData: context.ltvData,
      extraAttributes,
    });
  }

  async _finalizeSignature(context, signedPdf, cmsSignature, options) {
    const { includeLTV, eidasLevel, logger } = options;
    if (includeLTV && context.ltvData) {
      logger.info("[SigningPipeline] Adding VRI entry for PAdES-LT...");
      const pdfDoc = await context.getPdfDoc();
      const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

      signedPdf = await this.revisionService.appendVriRevision(
        pdfDoc,
        signedPdf,
        cmsSignature,
        context.ltvData,
        originalLargestObjNum,
      );
      await context.updatePdfBuffer(signedPdf);
    }

    if (eidasLevel === EIDAS_LEVELS.LTA) {
      logger.info("[SigningPipeline] Appending Document Timestamp for PAdES-LTA...");
      const cachedPdfDoc = await context.getPdfDoc();
      return this.addDocumentTimestamp(signedPdf, options, cachedPdfDoc);
    }

    return signedPdf;
  }
}
