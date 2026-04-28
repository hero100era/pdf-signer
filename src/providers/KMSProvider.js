// src/providers/KMSProvider.js
import { BaseKMSProvider } from "./BaseKMSProvider.js";

/**
 * Unified KMS signing provider — one class for all cloud KMS backends.
 *
 * The cloud-specific logic lives in a *driver* object passed via config:
 *
 *   new KMSProvider({ driver: awsDriver, keyId, region, certificatePem, ... })
 *
 * Drivers in ./drivers/: AWSDriver, CloudKMSDriver, AzureKeyVaultDriver.
 *
 * A driver implements three async methods:
 *   createClient(config)     → opaque client object
 *   signDigest(client, digest, algorithm) → Buffer (raw signature)
 *   destroyClient(client)    → cleanup (optional)
 */
export class KMSProvider extends BaseKMSProvider {
  constructor(config) {
    super(config);
    if (!config.driver) {
      throw new Error("KMSProvider requires a 'driver' in config");
    }
    this.driver = config.driver;
    this._client = null;
  }

  async initialize() {
    try {
      this._client = await this.driver.createClient(this.config);
      this.initializeCertificates();
      this.initialized = true;
      this.logger.info("KMSProvider initialized");
    } catch (error) {
      this.handleInitError(error);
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
