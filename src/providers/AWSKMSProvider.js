// src/providers/AWSKMSProvider.js
import {
    KMSClient,
    SignCommand,
    GetPublicKeyCommand,
} from "@aws-sdk/client-kms";
import { BaseProvider } from "./BaseProvider.js";
import forge from "node-forge";
import crypto from "crypto";
import { ProviderError, ValidationError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import {
    assertSupportedSignatureAlgorithm,
    getNodeHashName,
} from "../core/algorithms.js";

export class AWSKMSProvider extends BaseProvider {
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

            // Verify key is accessible
            const publicKeyResponse = await this.kmsClient.send(
                new GetPublicKeyCommand({ KeyId: this.config.keyId }),
            );

            if (!publicKeyResponse.KeyUsage?.includes("SIGN")) {
                throw new ProviderError("KMS key is not configured for signing", "AWSKMSProvider");
            }

            // Load certificates
            if (!this.config.certificatePem) {
                throw new ValidationError("AWSKMSProvider requires certificatePem");
            }

            this.setCertificates(
                this.config.certificatePem,
                this.config.certificateChainPems || [this.config.certificatePem]
            );

            this.initialized = true;
            this.logger.info("AWSKMSProvider initialized successfully");
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError) throw error;
            throw new ProviderError(`AWSKMSProvider initialization failed: ${error.message}`, "AWSKMSProvider", error);
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const signingAlgorithm = this._getAWSAlgorithm(algorithm);
            const message = crypto
                .createHash(getNodeHashName(algorithm))
                .update(dataToSign)
                .digest();

            const response = await this.kmsClient.send(
                new SignCommand({
                    KeyId: this.config.keyId,
                    Message: message,
                    MessageType: "DIGEST",
                    SigningAlgorithm: signingAlgorithm,
                }),
            );

            return Buffer.from(response.Signature);
        } catch (error) {
            throw new ProviderError(`AWS KMS signing failed: ${error.message}`, "AWSKMSProvider", error);
        }
    }

    async destroy() {
        if (this.kmsClient) {
            this.kmsClient.destroy();
            this.kmsClient = null;
        }
        await super.destroy();
    }

    _getAWSAlgorithm(algorithm) {
        const map = {
            SHA256withRSA: "RSASSA_PKCS1_V1_5_SHA_256",
            SHA384withRSA: "RSASSA_PKCS1_V1_5_SHA_384",
            SHA512withRSA: "RSASSA_PKCS1_V1_5_SHA_512",
            SHA256withECDSA: "ECDSA_SHA_256",
            SHA384withECDSA: "ECDSA_SHA_384",
            SHA512withECDSA: "ECDSA_SHA_512",
        };
        return map[algorithm];
    }
}
