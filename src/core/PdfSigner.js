// src/core/PdfSigner.js
import { LtvManager } from "./LtvManager.js";
import { PdfRevisionService } from "./PdfRevisionService.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { CmsSigningService } from "./CmsSigningService.js";
import { DocumentTimestampService } from "./DocumentTimestampService.js";
import { PdfFinalizationService } from "./PdfFinalizationService.js";
import { SignatureExtractor } from "./SignatureExtractor.js";
import { SignatureVerifier } from "./SignatureVerifier.js";
import { SigningConfig } from "./SigningConfig.js";
import { SigningPipeline } from "./SigningPipeline.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { setupPkijs } from "../utils/pkijs-setup.js";

/**
 * Main entry point for signing and verifying PDF documents.
 *
 * Thin facade over:
 * SigningConfig — resolves and normalizes all options
 * SigningPipeline — orchestrates the full signing flow
 * SignatureVerifier — handles verify / verifyAll
 */
export class PdfSigner {
  constructor(options = {}, deps = {}) {
    setupPkijs();

    this.options = SigningConfig.resolve(options);
    this.logger = this.options.logger;

    this.revisionService =
      deps.revisionService ||
      new PdfRevisionService({
        signaturePlaceholderSize: this.options.signaturePlaceholderSize,
        logger: this.logger,
      });

    this.ltvManager = deps.ltvManager || new LtvManager({ logger: this.logger });

    this.timestampProvider = this._createTimestampProvider(deps);
    this.cmsSigningService =
      deps.cmsSigningService ||
      new CmsSigningService({
        cmsBuilder: deps.cmsBuilder || new AdvancedCMSBuilder(),
        timestampProvider: this.timestampProvider,
      });
    this.documentTimestampService =
      deps.documentTimestampService ||
      new DocumentTimestampService({
        revisionService: this.revisionService,
        timestampProvider: this.timestampProvider,
      });
    this.finalizationService =
      deps.finalizationService ||
      new PdfFinalizationService({
        revisionService: this.revisionService,
        documentTimestampService: this.documentTimestampService,
      });

    this.pipeline =
      deps.pipeline ||
      new SigningPipeline({
        revisionService: this.revisionService,
        ltvManager: this.ltvManager,
        cmsSigningService: this.cmsSigningService,
        documentTimestampService: this.documentTimestampService,
        finalizationService: this.finalizationService,
      });

    this.extractor = deps.extractor || new SignatureExtractor({ logger: this.logger });
    this.verifier =
      deps.verifier ||
      new SignatureVerifier({
        verifyChain: this.options.verifyChain,
        trustedCerts: this.options.trustedCerts,
        trustedTsaCerts: this.options.trustedTsaCerts,
        logger: this.logger,
        deps: {
          extractor: this.extractor,
        },
      });
  }

  /**
   * Sign a PDF document.
   *
   * @param {Buffer} pdfBuffer
   * @param {import("../providers/BaseProvider.js").BaseProvider} provider
   * @param {object} [metadata] - Signature appearance and metadata
   * @returns {Promise<Buffer>} The signed PDF
   */
  async sign(pdfBuffer, provider, metadata = {}) {
    return this.pipeline.sign(pdfBuffer, provider, this.options, metadata);
  }

  /**
   * Add a Document Timestamp (PAdES-LTA).
   * @param {Buffer} pdfBuffer
   * @returns {Promise<Buffer>}
   */
  async addDocumentTimestamp(pdfBuffer) {
    return this.pipeline.addDocumentTimestamp(pdfBuffer, this.options);
  }

  /**
   * Verify the most recent signature in a PDF document.
   * @param {Buffer} pdfBuffer
   * @returns {Promise<{valid: boolean, reason?: string, signerInfo?: object, fieldName?: string}>}
   */
  async verify(pdfBuffer) {
    return this.verifier.verify(pdfBuffer);
  }

  /**
   * Verify all signatures in a PDF document.
   * @param {Buffer} pdfBuffer
   * @returns {Promise<Array<{valid: boolean, reason?: string, signerInfo?: object, fieldName?: string}>>}
   */
  async verifyAll(pdfBuffer) {
    return this.verifier.verifyAll(pdfBuffer);
  }

  // ── Private ────────────────────────────────────────────────────────────────

  _createTimestampProvider(deps) {
    if (!this.options.includeTimestamp) return null;
    if (deps.timestampProvider) return deps.timestampProvider;
    if (!this.options.tsaUrl) return null;
    return new TimestampProvider({
      url: this.options.tsaUrl,
      username: this.options.tsaUsername,
      password: this.options.tsaPassword,
      logger: this.logger,
    });
  }
}
