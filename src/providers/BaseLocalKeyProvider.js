/**
 * Abstract base class for providers that manage local key material
 * (PEM files, PKCS#12 bundles).
 *
 * Provides shared initialization flow:
 * 1. Load key material from config
 * 2. Verify private key matches leaf certificate public key
 * 3. Validate signing certificate and chain
 * 4. Set certificates and clear sensitive data
 * 5. Mark initialized
 *
 * @abstract
 * @extends {BaseProvider}
 */
import { BaseProvider } from "./BaseProvider.js";
import { PdfSignerError, CryptoError, ValidationError } from "../utils/Errors.js";
import crypto from "crypto";
import {
  assertSupportedSignatureAlgorithm,
  getHashAlgorithm,
  getSignatureScheme,
} from "../core/algorithms.js";
import { buildNodePSSOptions } from "../core/PSSParams.js";

export class BaseLocalKeyProvider extends BaseProvider {
  constructor(config) {
    super(config);
    if (new.target === BaseLocalKeyProvider) {
      throw new PdfSignerError(
        "BaseLocalKeyProvider is abstract and cannot be instantiated directly",
        "ABSTRACT_CLASS_ERROR",
      );
    }
    this.privateKey = null;
  }

  async initialize() {
    await this._runInit({
      skipValidation: this.config.skipCertValidation === true,
    });
  }

  /**
   * Load key material and return the sorted certificate chain.
   * Clears privateKey and sensitive config data on initialization failure.
   *
   * @param {object} [opts]
   * @param {boolean} [opts.skipValidation] - Skip cert/chain validation
   * @returns {Promise<void>}
   * @protected
   */
  async _runInit(opts = {}) {
    try {
      const sortedChain = await this.loadKeyMaterial();
      if (!opts.skipValidation && this.privateKey && sortedChain?.length > 0) {
        this._verifyKeyMatchesCertificate(sortedChain[0]);
      }
      await this.finalizeCertificates(sortedChain, {
        skipValidation: opts.skipValidation,
      });
      this.markInitialized(sortedChain[0]);
    } catch (error) {
      await this.cleanupKeyMaterial();
      throw this._wrapError(error, "initialization");
    }
  }

  _verifyKeyMatchesCertificate(leafCert) {
    const keySpki = crypto.createPublicKey(this.privateKey).export({ type: "spki", format: "der" });
    const certSpki = Buffer.from(leafCert.subjectPublicKeyInfo.toSchema().toBER(false));
    if (!keySpki.equals(certSpki)) {
      throw new ValidationError("Private key does not match the leaf certificate's public key.");
    }
  }

  _assertKeyCompatibleWithScheme(scheme, algorithm) {
    const keyType = this.privateKey?.asymmetricKeyType;
    if (!keyType) return;
    if (scheme === "ecdsa" && keyType !== "ec") {
      throw new ValidationError(
        `Algorithm "${algorithm}" requires an EC private key, but loaded key is "${keyType}"`,
      );
    }
    if (scheme === "rsa" && keyType !== "rsa") {
      throw new ValidationError(
        `Algorithm "${algorithm}" requires an RSA private key, but loaded key is "${keyType}"`,
      );
    }
    if (scheme === "pss" && keyType !== "rsa" && keyType !== "rsa-pss") {
      throw new ValidationError(
        `Algorithm "${algorithm}" requires an RSA or RSA-PSS private key, but loaded key is "${keyType}"`,
      );
    }
  }

  /**
   * Load key material and return the sorted certificate chain.
   * Called by _runInit(). Subclasses must implement this.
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

  async sign(dataToSign, algorithm = "SHA256withRSA") {
    this.ensureInitialized();
    assertSupportedSignatureAlgorithm(algorithm);

    try {
      const hashAlgorithm = getHashAlgorithm(algorithm);
      const scheme = getSignatureScheme(algorithm);
      this._assertKeyCompatibleWithScheme(scheme, algorithm);

      const sign = crypto.createSign(hashAlgorithm);
      sign.update(dataToSign);

      let signOptions = this.privateKey;
      if (scheme === "pss") {
        signOptions = buildNodePSSOptions(hashAlgorithm, this.privateKey);
      }

      return sign.sign(signOptions);
    } catch (error) {
      if (error instanceof PdfSignerError) throw error;
      throw new CryptoError(
        `${this.constructor.name} signing failed: ${error.message}`,
        "sign",
        error,
      );
    }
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
    this.privateKey = null;
    this.clearSensitiveData();
  }
}
