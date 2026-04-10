// src/providers/AzureKeyVaultProvider.js
import { CryptographyClient, KeyClient } from "@azure/keyvault-keys";
import {
    DefaultAzureCredential,
    ClientSecretCredential,
} from "@azure/identity";
import { BaseProvider } from "./BaseProvider.js";
import crypto from "crypto";
import { ProviderError, ValidationError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import {
    assertSupportedSignatureAlgorithm,
    getNodeHashName,
} from "../core/algorithms.js";

export class AzureKeyVaultProvider extends BaseProvider {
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
                ? `${this.config.vaultUrl}/keys/${this.config.keyName}/${this.config.keyVersion}`
                : `${this.config.vaultUrl}/keys/${this.config.keyName}`;

            this.keyClient = new KeyClient(this.config.vaultUrl, credential);
            await this.keyClient.getKey(this.config.keyName, {
                version: this.config.keyVersion,
            });
            this.cryptoClient = new CryptographyClient(keyUrl, credential);

            // Load certificates
            if (!this.config.certificatePem) {
                throw new ValidationError("AzureKeyVaultProvider requires certificatePem");
            }

            this.setCertificates(
                this.config.certificatePem,
                this.config.certificateChainPems || [this.config.certificatePem]
            );

            this.initialized = true;
            this.logger.info("AzureKeyVaultProvider initialized successfully");
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError) throw error;
            throw new ProviderError(`AzureKeyVaultProvider initialization failed: ${error.message}`, "AzureKeyVaultProvider", error);
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const azureAlgorithm = this._getAzureAlgorithm(algorithm);

            // Azure signs the digest
            const digest = crypto
                .createHash(getNodeHashName(algorithm))
                .update(dataToSign)
                .digest();

            const result = await this.cryptoClient.sign(azureAlgorithm, digest);
            return Buffer.from(result.result);
        } catch (error) {
            throw new ProviderError(`Azure Key Vault signing failed: ${error.message}`, "AzureKeyVaultProvider", error);
        }
    }

    async destroy() {
        this.cryptoClient = null;
        this.keyClient = null;
        await super.destroy();
    }

    _getAzureAlgorithm(algorithm) {
        const map = {
            SHA256withRSA: "RS256",
            SHA384withRSA: "RS384",
            SHA512withRSA: "RS512",
            SHA256withECDSA: "ES256",
            SHA384withECDSA: "ES384",
            SHA512withECDSA: "ES512",
        };
        return map[algorithm];
    }
}
