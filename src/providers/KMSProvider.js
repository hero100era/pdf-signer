// src/providers/KMSProvider.js
import crypto from "crypto";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { CryptoError, PdfSignerError, ValidationError } from "../utils/Errors.js";
import { assertSupportedSignatureAlgorithm, getNodeHashName } from "../core/algorithms.js";
import { BaseProvider } from "./BaseProvider.js";

/**
 * Unified KMS signing provider — one class for all cloud KMS backends.
 *
 * The cloud-specific logic lives in a *driver* object passed via config:
 *
 * new KMSProvider({ driver: awsDriver, keyId, region, certificatePem, ... })
 *
 * Drivers in ./drivers/: AWSDriver, CloudKMSDriver, AzureKeyVaultDriver.
 */
export class KMSProvider extends BaseProvider {
  constructor(config) {
    super(config);
    if (!config?.driver) {
      throw new ValidationError("KMSProvider requires a 'driver' in config");
    }
    this.driver = config.driver;
    this._client = null;
  }

  async initialize() {
    try {
      if (!this.config.certificatePem) {
        throw new ValidationError(
          "KMSProvider requires certificatePem configuration. " +
            "KMS providers manage private keys remotely, but you must provide the certificate.",
        );
      }

      this._client = await this.driver.createClient(this.config);

      if (this.config.skipCertValidation === true) {
        // Preserve raw PEMs (supports synthetic/mock PEM strings in unit tests)
        const chainPems = this.config.certificateChainPems?.length
          ? this.config.certificateChainPems.includes(this.config.certificatePem)
            ? [...this.config.certificateChainPems]
            : [this.config.certificatePem, ...this.config.certificateChainPems]
          : [this.config.certificatePem];
        this.setCertificates(this.config.certificatePem, chainPems);
        this.clearSensitiveData();
        this.markInitialized(this.certificatePem);
        return;
      }

      // Always include leaf certificatePem, deduplicate by DER bytes, and sort leaf-first
      const rawPems = [
        this.config.certificatePem,
        ...(Array.isArray(this.config.certificateChainPems)
          ? this.config.certificateChainPems
          : []),
      ];
      const certs = rawPems.flatMap((pem) => CertificateUtils.parsePemChain(pem));
      const sortedChain = CertificateUtils.deduplicateAndSortChain(certs);
      await this.finalizeCertificates(sortedChain, { skipValidation: false });
      this.markInitialized(sortedChain[0]);
    } catch (error) {
      this.clearSensitiveData();
      this.certificatePem = null;
      this.certificateChainPems = [];
      if (this._client) {
        try {
          await this.driver.destroyClient?.(this._client);
        } catch {
          // Ignore cleanup errors during failed init
        }
        this._client = null;
      }
      throw this._wrapError(error, "initialization");
    }
  }

  clearSensitiveData() {
    if (this.config) {
      this.config.certificatePem = null;
      this.config.certificateChainPems = null;
      this.config.credentials = null;
    }
  }

  async sign(dataToSign, algorithm = "SHA256withRSA") {
    this.ensureInitialized();
    assertSupportedSignatureAlgorithm(algorithm);

    try {
      const digest = crypto.createHash(getNodeHashName(algorithm)).update(dataToSign).digest();
      return await this.driver.signDigest(this._client, digest, algorithm);
    } catch (error) {
      if (error instanceof PdfSignerError) throw error;
      throw new CryptoError(`KMS signing failed: ${error.message}`, "sign", error);
    }
  }

  async destroy() {
    if (this._client) {
      await this.driver.destroyClient?.(this._client);
      this._client = null;
    }
    await super.destroy();
  }
}
