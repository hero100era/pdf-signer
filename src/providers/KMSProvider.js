// src/providers/KMSProvider.js
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { ValidationError, createMissingConfigError } from "../utils/Errors.js";
import { BaseKMSProvider } from "./BaseKMSProvider.js";

/**
 * Unified KMS signing provider — one class for all cloud KMS backends.
 *
 * The cloud-specific logic lives in a *driver* object passed via config:
 *
 * new KMSProvider({ driver: awsDriver, keyId, region, certificatePem, ... })
 *
 * Drivers in ./drivers/: AWSDriver, CloudKMSDriver, AzureKeyVaultDriver.
 */
export class KMSProvider extends BaseKMSProvider {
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
        throw createMissingConfigError(this.constructor.name, "certificatePem");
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
        ...(Array.isArray(this.config.certificateChainPems) ? this.config.certificateChainPems : []),
      ];
      const seenDer = new Set();
      const uniqueCerts = [];
      for (const pem of rawPems) {
        for (const cert of CertificateUtils.parsePemChain(pem)) {
          const derHex = CertificateUtils.toDer(cert).toString("hex");
          if (!seenDer.has(derHex)) {
            seenDer.add(derHex);
            uniqueCerts.push(cert);
          }
        }
      }
      const sortedChain = CertificateUtils.sortChain(uniqueCerts);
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

  async performSign(dataToSign, algorithm) {
    const digest = this.computeDigest(dataToSign, algorithm);
    return this.driver.signDigest(this._client, digest, algorithm);
  }

  async destroy() {
    if (this._client) {
      await this.driver.destroyClient?.(this._client);
      this._client = null;
    }
    await super.destroy();
  }
}
