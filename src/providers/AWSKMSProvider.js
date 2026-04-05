// src/providers/AWSKMSProvider.js
import {
    KMSClient,
    SignCommand,
    GetPublicKeyCommand,
} from "@aws-sdk/client-kms";
import { BaseProvider } from "./BaseProvider.js";
import forge from "node-forge";
import crypto from "crypto";

export class AWSKMSProvider extends BaseProvider {
    constructor(config) {
        super(config);
        /**
         * config = {
         *   region: string,
         *   keyId: string,            // KMS Key ID or ARN
         *   certificatePem: string,   // Signing certificate PEM
         *   certificateChainPems: string[],
         *   credentials: {            // Optional, uses default chain if not provided
         *     accessKeyId: string,
         *     secretAccessKey: string,
         *     sessionToken: string,
         *   }
         * }
         */
        this.kmsClient = null;
        this.certificate = null;
        this.certificateChain = [];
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

            console.log(`AWS KMS key usage: ${publicKeyResponse.KeyUsage}`);
            console.log(`AWS KMS key spec: ${publicKeyResponse.KeySpec}`);

            if (!publicKeyResponse.KeyUsage?.includes("SIGN")) {
                throw new Error("KMS key is not configured for signing");
            }

            // Load certificate
            if (!this.config.certificatePem) {
                throw new Error("AWSKMSProvider requires certificatePem");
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
            console.log("AWSKMSProvider initialized successfully");
        } catch (error) {
            throw new Error(
                `AWSKMSProvider initialization failed: ${error.message}`,
            );
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();

        try {
            const signingAlgorithm = this._getAWSAlgorithm(algorithm);

            // AWS KMS signs the message digest for RSA_PKCS1 or raw message for PSS
            const messageType = signingAlgorithm.includes("DIGEST")
                ? "DIGEST"
                : "RAW";
            let message = dataToSign;

            if (messageType === "DIGEST") {
                const hashAlg = this._getHashAlgorithm(algorithm);
                message = crypto
                    .createHash(hashAlg)
                    .update(dataToSign)
                    .digest();
            }

            const response = await this.kmsClient.send(
                new SignCommand({
                    KeyId: this.config.keyId,
                    Message: message,
                    MessageType: messageType,
                    SigningAlgorithm: signingAlgorithm,
                }),
            );

            return Buffer.from(response.Signature);
        } catch (error) {
            throw new Error(`AWS KMS signing failed: ${error.message}`);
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
            SHA256withRSAPSS: "RSASSA_PSS_SHA_256",
            SHA256withECDSA: "ECDSA_SHA_256",
            SHA384withECDSA: "ECDSA_SHA_384",
            SHA512withECDSA: "ECDSA_SHA_512",
        };
        return map[algorithm] || "RSASSA_PKCS1_V1_5_SHA_256";
    }

    _getHashAlgorithm(algorithm) {
        const map = {
            SHA256withRSA: "sha256",
            SHA384withRSA: "sha384",
            SHA512withRSA: "sha512",
            SHA256withECDSA: "sha256",
        };
        return map[algorithm] || "sha256";
    }
}
