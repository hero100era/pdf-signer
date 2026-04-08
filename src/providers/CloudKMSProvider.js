// src/providers/CloudKMSProvider.js
import { BaseProvider } from "./BaseProvider.js";
import forge from "node-forge";
import crypto from "crypto";
import { ProviderError, ValidationError } from "../utils/Errors.js";
import { defaultLogger } from "../utils/Logger.js";
import {
    assertSupportedSignatureAlgorithm,
    getNodeHashName,
} from "../core/algorithms.js";

export class CloudKMSProvider extends BaseProvider {
    constructor(config) {
        super(config);
        this.logger = config.logger || defaultLogger;
        this.kmsClient = null;
        this.keyVersionName = null;
        this.certificate = null;
        this.certificateChain = [];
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
                throw new ValidationError(`KMS key version state: ${keyVersion.state}`);
            }

            if (!this.config.certificatePem) {
                throw new ValidationError("CloudKMSProvider requires certificatePem");
            }

            this.certificate = forge.pki.certificateFromPem(
                this.config.certificatePem,
            );
            this.certificateChain = (
                this.config.certificateChainPems || [this.config.certificatePem]
            ).map((pem) => forge.pki.certificateFromPem(pem));

            this.initialized = true;
            this.logger.info("CloudKMSProvider initialized");
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError) {
                throw error;
            }
            throw new ProviderError(
                `CloudKMSProvider init failed: ${error.message}`,
                "CloudKMSProvider",
                error,
            );
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            // Compute digest synchronously using crypto
            const digest = crypto
                .createHash(getNodeHashName(algorithm))
                .update(dataToSign)
                .digest();

            const digestPayload = {
                [getNodeHashName(algorithm)]: digest,
            };

            const [signResponse] = await this.kmsClient.asymmetricSign({
                name: this.keyVersionName,
                digest: digestPayload,
            });

            return Buffer.from(signResponse.signature);
        } catch (error) {
            throw new ProviderError(`CloudKMS signing failed: ${error.message}`, "CloudKMSProvider", error);
        }
    }

    async getCertificate() {
        this.ensureInitialized();
        return forge.pki.certificateToPem(this.certificate);
    }

    async getCertificateChain() {
        this.ensureInitialized();
        return this.certificateChain.map((c) => forge.pki.certificateToPem(c));
    }

    async destroy() {
        if (this.kmsClient) {
            await this.kmsClient.close();
            this.kmsClient = null;
        }
        await super.destroy();
    }
}
