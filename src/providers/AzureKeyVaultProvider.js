// src/providers/AzureKeyVaultProvider.js
import { CryptographyClient, KeyClient } from "@azure/keyvault-keys";
import {
    DefaultAzureCredential,
    ClientSecretCredential,
} from "@azure/identity";
import { BaseProvider } from "./BaseProvider.js";
import forge from "node-forge";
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
        /**
         * config = {
         *   vaultUrl: string,         // e.g., 'https://my-vault.vault.azure.net'
         *   keyName: string,
         *   keyVersion: string,       // Optional, uses latest if not specified
         *   certificatePem: string,   // Signing certificate
         *   certificateChainPems: string[],
         *   credentials: {            // Optional, uses DefaultAzureCredential
         *     tenantId: string,
         *     clientId: string,
         *     clientSecret: string,
         *   }
         * }
         */
        this.logger = config.logger || defaultLogger;
        this.cryptoClient = null;
        this.keyClient = null;
        this.certificate = null;
        this.certificateChain = [];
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

            // Load certificate
            if (!this.config.certificatePem) {
                throw new ValidationError("AzureKeyVaultProvider requires certificatePem");
            }

            this.certificate = forge.pki.certificateFromPem(
                this.config.certificatePem,
            );

            if (this.config.certificateChainPems) {
                this.certificateChain = this.config.certificateChainPems.map(
                    (pem) => forge.pki.certificateFromPem(pem),
                );
            } else {
                this.certificateChain = [this.certificate];
            }

            this.initialized = true;
            this.logger.info("AzureKeyVaultProvider initialized successfully");
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError) {
                throw error;
            }
            throw new ProviderError(
                `AzureKeyVaultProvider initialization failed: ${error.message}`,
                "AzureKeyVaultProvider",
                error,
            );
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

    async getCertificate() {
        this.ensureInitialized();
        return forge.pki.certificateToPem(this.certificate);
    }

    async getCertificateChain() {
        this.ensureInitialized();
        return this.certificateChain.map((cert) =>
            forge.pki.certificateToPem(cert),
        );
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
