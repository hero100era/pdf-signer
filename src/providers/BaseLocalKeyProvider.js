/**
 * Abstract base class for providers that manage local key material
 * (PEM files, PKCS#12 bundles).
 *
 * Provides a shared initialization template:
 * 1. Load key material from config
 * 2. Parse and sort certificate chain
 * 3. Validate signing certificate and chain
 * 4. Set certificates and clear sensitive data
 * 5. Mark initialized
 *
 * @abstract
 * @extends {BaseProvider}
 */
import { BaseProvider } from "./BaseProvider.js";
import { PdfSignerError } from "../utils/Errors.js";

export class BaseLocalKeyProvider extends BaseProvider {
  constructor(config) {
    super(config);
    if (new.target === BaseLocalKeyProvider) {
      throw new PdfSignerError(
        "BaseLocalKeyProvider is abstract and cannot be instantiated directly",
        "ABSTRACT_CLASS_ERROR",
      );
    }
  }

  /**
   * Run the standard local-key initialization flow.
   * Subclasses implement loadKeyMaterial() to provide the sorted certificate chain
   * and any provider-specific key setup.
   *
   * @protected
   */
  async _runInitTemplate() {
    try {
      const sortedChain = await this.loadKeyMaterial();
      await this.finalizeCertificates(sortedChain, {
        skipValidation: this.config.skipCertValidation === true,
      });
      this.markInitialized(sortedChain[0]);
    } catch (error) {
      throw this._wrapError(error, "initialization");
    }
  }

  /**
   * Load key material and return the sorted certificate chain.
   * Called by _runInitTemplate(). Subclasses must implement this.
   *
   * @abstract
   * @returns {Promise<import("pkijs").Certificate[]>} Sorted chain with leaf first
   */
  async loadKeyMaterial() {
    throw new PdfSignerError(
      "loadKeyMaterial() must be implemented by subclass",
      "NOT_IMPLEMENTED",
    );
  }

  async destroy() {
    await this.cleanupKeyMaterial();
    await super.destroy();
  }

  /**
   * Clean up provider-specific key material.
   * Subclasses should override this.
   */
  async cleanupKeyMaterial() {
    // noop by default
  }
}
