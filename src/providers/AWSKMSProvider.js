// src/providers/AWSKMSProvider.js
import {
    KMSClient,
    SignCommand,
    GetPublicKeyCommand,
} from "@aws-sdk/client-kms";
import { BaseKMSProvider } from "./BaseKMSProvider.js";
import { ProviderError } from "../utils/Errors.js";
import { getAWSKMSAlgorithm } from "../core/algorithms.js";

/**
 * AWS KMS provider for PDF signing.
 * 
 * Uses AWS Key Management Service to perform remote signing operations.
 * The private key never leaves AWS, providing enhanced security.
 * 
 * @extends {BaseKMSProvider}
 */
export class AWSKMSProvider extends BaseKMSProvider {
    constructor(config) {
        super(config);
        this.kmsClient = null;
    }

    async initialize() {
        try {
            this.kmsClient = new KMSClient({
                region: this.config.region,
                credentials: this.config.credentials,
            });

            // Verify key is accessible and configured for signing
            const publicKeyResponse = await this.kmsClient.send(
                new GetPublicKeyCommand({ KeyId: this.config.keyId }),
            );

            if (!publicKeyResponse.KeyUsage?.includes("SIGN")) {
                throw new ProviderError(
                    "KMS key is not configured for signing",
                    "AWSKMSProvider"
                );
            }

            // Initialize certificates using base class method
            this.initializeCertificates();

            this.initialized = true;
            this.logger.info("AWSKMSProvider initialized successfully");
        } catch (error) {
            this.handleInitError(error);
        }
    }

    /**
     * Perform remote signing operation using AWS KMS.
     * 
     * @param {Buffer} dataToSign - Data to sign (will be hashed)
     * @param {string} algorithm - Signature algorithm
     * @returns {Promise<Buffer>} Signature
     */
    async performSign(dataToSign, algorithm) {
        const signingAlgorithm = getAWSKMSAlgorithm(algorithm);
        const message = this.computeDigest(dataToSign, algorithm);

        const response = await this.kmsClient.send(
            new SignCommand({
                KeyId: this.config.keyId,
                Message: message,
                MessageType: "DIGEST",
                SigningAlgorithm: signingAlgorithm,
            }),
        );

        return Buffer.from(response.Signature);
    }

    async destroy() {
        if (this.kmsClient) {
            this.kmsClient.destroy();
            this.kmsClient = null;
        }
        await super.destroy();
    }
}
