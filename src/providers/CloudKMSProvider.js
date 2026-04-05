// src/providers/CloudKMSProvider.js
import { BaseProvider } from "./BaseProvider.js";
import forge from "node-forge";
import crypto from "crypto";

export class CloudKMSProvider extends BaseProvider {
    constructor(config) {
        super(config);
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
                throw new Error(`KMS key version state: ${keyVersion.state}`);
            }

            if (!this.config.certificatePem) {
                throw new Error("CloudKMSProvider requires certificatePem");
            }

            this.certificate = forge.pki.certificateFromPem(
                this.config.certificatePem,
            );
            this.certificateChain = (
                this.config.certificateChainPems || [this.config.certificatePem]
            ).map((pem) => forge.pki.certificateFromPem(pem));

            this.initialized = true;
            console.log("CloudKMSProvider initialized");
        } catch (error) {
            throw new Error(`CloudKMSProvider init failed: ${error.message}`);
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();

        const hashAlg = this._getHashAlgorithm(algorithm);

        // Compute digest synchronously using crypto
        const digest = crypto
            .createHash(hashAlg.replace("-", "").toLowerCase())
            .update(dataToSign)
            .digest();

        const digestPayload = {
            [hashAlg.toLowerCase().replace("-", "")]: digest,
        };

        const [signResponse] = await this.kmsClient.asymmetricSign({
            name: this.keyVersionName,
            digest: digestPayload,
        });

        return Buffer.from(signResponse.signature);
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

    _getHashAlgorithm(algorithm) {
        return (
            {
                SHA256withRSA: "sha256",
                SHA384withRSA: "sha384",
                SHA512withRSA: "sha512",
                SHA256withECDSA: "sha256",
                SHA384withECDSA: "sha384",
            }[algorithm] || "sha256"
        );
    }
}
