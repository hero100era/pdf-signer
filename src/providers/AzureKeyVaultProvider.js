// src/providers/AzureKeyVaultProvider.js
import { CryptographyClient, KeyClient } from "@azure/keyvault-keys";
import {
    DefaultAzureCredential,
    ClientSecretCredential,
} from "@azure/identity";
import { BaseKMSProvider } from "./BaseKMSProvider.js";
import { getAzureKeyVaultAlgorithm } from "../core/algorithms.js";

/**
 * Azure Key Vault provider for PDF signing.
 * 
 * Uses Azure Key Vault to perform remote signing operations.
 * Private keys are managed by Azure and never leave the service.
 * 
 * @extends {BaseKMSProvider}
 */
export class AzureKeyVaultProvider extends BaseKMSProvider {
    constructor(config) {
        super(config);
        this.cryptoClient = null;
        this.keyClient = null;
    }

    async initialize() {
        try {
            let credential;

            if (this.config.credentials) {
                credential = new ClientSecretCredential(
                    this.config.credentials.tenantId,
                    this.config.credentials.clientId,
                    this.config.credentials.clientSecret,
                );
            } else {
                credential = new DefaultAzureCredential();
            }

            const keyUrl = this.config.keyVersion
                ? `${this.config.vaultUrl.replace(/\/+$/, "")}/keys/${this.config.keyName}/${this.config.keyVersion}`
                : `${this.config.vaultUrl.replace(/\/+$/, "")}/keys/${this.config.keyName}`;

            this.keyClient = new KeyClient(this.config.vaultUrl, credential);

      // Validate key exists and supports signing
      const keyProperties = await this.keyClient.getKey(this.config.keyName, {
        version: this.config.keyVersion,
      });
      const keyOps = keyProperties.key?.keyOperations || [];
      if (!keyOps.includes("sign")) {
        throw new Error(`Azure key '${this.config.keyName}' does not support signing. Key operations: ${keyOps.join(", ") || "none"}`);
      }

      this.cryptoClient = new CryptographyClient(keyUrl, credential);

      // Initialize certificates using base class method
      this.initializeCertificates();

            this.initialized = true;
            this.logger.info("AzureKeyVaultProvider initialized successfully");
        } catch (error) {
            this.handleInitError(error);
        }
    }

    /**
     * Perform remote signing operation using Azure Key Vault.
     * 
     * @param {Buffer} dataToSign - Data to sign (will be hashed)
     * @param {string} algorithm - Signature algorithm
     * @returns {Promise<Buffer>} Signature
     */
    async performSign(dataToSign, algorithm) {
        const azureAlgorithm = getAzureKeyVaultAlgorithm(algorithm);
        const digest = this.computeDigest(dataToSign, algorithm);

        const result = await this.cryptoClient.sign(azureAlgorithm, digest);
        return Buffer.from(result.result);
    }

    async destroy() {
    this.cryptoClient = null;
    this.keyClient = null;
    // Clear service principal credentials
    if (this.config.credentials) {
      this.config.credentials.clientSecret = null;
    }
    await super.destroy();
  }
}
