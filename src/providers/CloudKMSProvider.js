// src/providers/CloudKMSProvider.js
import { BaseKMSProvider } from "./BaseKMSProvider.js";
import { ValidationError } from "../utils/Errors.js";
import { getNodeHashName } from "../core/algorithms.js";

/**
 * Google Cloud KMS provider for PDF signing.
 *
 * Uses Google Cloud Key Management Service to perform remote signing.
 * The private key is managed by GCP and never leaves the platform.
 *
 * @extends {BaseKMSProvider}
 */
export class CloudKMSProvider extends BaseKMSProvider {
    constructor(config) {
        super(config);
        this.kmsClient = null;
        this.keyVersionName = null;
    }

    async initialize() {
        try {
            // Lazy import - only loads if this provider is used
            const { KeyManagementServiceClient } =
                await import("@google-cloud/kms");

            this.kmsClient = new KeyManagementServiceClient({
                credentials: this.config.credentials,
                projectId: this.config.projectId,
            });

            this.keyVersionName = this.kmsClient.cryptoKeyVersionPath(
                this.config.projectId,
                this.config.locationId,
                this.config.keyRingId,
                this.config.keyId,
                this.config.keyVersionId || "1",
            );

            const [keyVersion] = await this.kmsClient.getCryptoKeyVersion({
                name: this.keyVersionName,
            });

            if (keyVersion.state !== "ENABLED") {
                throw new ValidationError(
                    `KMS key version state: ${keyVersion.state}`,
                );
            }

            // Initialize certificates using base class method
            this.initializeCertificates();

            this.initialized = true;
            this.logger.info("CloudKMSProvider initialized");
        } catch (error) {
            this.handleInitError(error);
        }
    }

    /**
     * Perform remote signing operation using Google Cloud KMS.
     *
     * @param {Buffer} dataToSign - Data to sign (will be hashed)
     * @param {string} algorithm - Signature algorithm
     * @returns {Promise<Buffer>} Signature
     */
    async performSign(dataToSign, algorithm) {
        const digest = this.computeDigest(dataToSign, algorithm);

        const digestPayload = {
            [getNodeHashName(algorithm)]: digest,
        };

        const [signResponse] = await this.kmsClient.asymmetricSign({
            name: this.keyVersionName,
            digest: digestPayload,
        });

        return Buffer.from(signResponse.signature);
    }

    async destroy() {
        if (this.kmsClient) {
            await this.kmsClient.close();
            this.kmsClient = null;
        }
        await super.destroy();
    }
}
