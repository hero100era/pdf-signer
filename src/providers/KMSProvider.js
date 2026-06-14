// src/providers/KMSProvider.js
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { ValidationError } from "../utils/Errors.js";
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
    if (!config.driver) {
      throw new ValidationError("KMSProvider requires a 'driver' in config");
    }
    this.driver = config.driver;
    this._client = null;
  }

  async initialize() {
    try {
      this._client = await this.driver.createClient(this.config);
      this.initializeCertificates();

      if (this.config.skipCertValidation !== true) {
        const cert = CertificateUtils.fromPem(this.config.certificatePem);
        this.validateSigningCertificate(cert);

        const chainPems = this.certificateChainPems;
        const certsInChain = chainPems.map((pem) => CertificateUtils.fromPem(pem));
        await this._validateCertificateChain(certsInChain);
      }

      this.clearSensitiveData();
      this.markInitialized(this.certificatePem);
    } catch (error) {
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
