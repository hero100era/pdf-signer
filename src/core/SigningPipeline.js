// src/core/SigningPipeline.js
import { SignatureContext } from "./SignatureContext.js";
import { ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { ByteRangeManager } from "./ByteRangeManager.js";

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
   * @param {LtvManager} deps.ltvManager
   * @param {CmsSigningService} deps.cmsSigningService
   * @param {DocumentTimestampService} deps.documentTimestampService
   * @param {PdfFinalizationService} deps.finalizationService
   */
  constructor(deps) {
    this.revisionService = deps.revisionService;
    this.ltvManager = deps.ltvManager;
    this.cmsSigningService = deps.cmsSigningService;
    this.documentTimestampService = deps.documentTimestampService;
    this.finalizationService = deps.finalizationService;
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
    const resolvedTime = metadata?.signingTime ?? opts.signingTime;
    if (resolvedTime !== undefined && resolvedTime !== null) {
      if (!(resolvedTime instanceof Date) || Number.isNaN(resolvedTime.getTime())) {
        throw new ValidationError("signingTime must be a valid Date instance.");
      }
      context.signingTime = resolvedTime;
    }

    const { logger, includeLTV, eidasLevel } = opts;
    const signOpts = { algorithm: opts.algorithm, eidasLevel, logger };

    await this._prepareContext(context, provider);

    if (includeLTV) {
      await this._collectValidationData(context, opts, logger);
    }

    const preparedRevision = await this.revisionService.prepare(context, opts, metadata);

    const bytesToSign = ByteRangeManager.extractBytesToSign(
      preparedRevision.pdfBytes,
      preparedRevision.byteRange,
    );
    const cmsSignature = await this.cmsSigningService.createSignature(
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
    context.updatePdfBuffer(signedPdf);

    return this.finalizationService.finalize(context, signedPdf, cmsSignature, opts);
  }

  /**
   * Add a Document Timestamp for PAdES-LTA.
   * @param {Buffer} pdfBuffer
   * @param {object} options - Resolved SigningConfig
   * @returns {Promise<Buffer>}
   */
  async addDocumentTimestamp(pdfBuffer, opts = {}, cachedPdfDoc = null) {
    return this.documentTimestampService.addDocumentTimestamp(pdfBuffer, opts, cachedPdfDoc);
  }

  // ── Pipeline steps ────────────────────────────────────────────────────────

  async _prepareContext(context, provider) {
    provider.ensureInitialized();
    const certChainPems = await provider.getCertificateChain();
    if (!Array.isArray(certChainPems) || certChainPems.length === 0) {
      throw new ValidationError("Provider returned an empty certificate chain.");
    }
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
}
