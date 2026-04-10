// src/providers/PemProvider.js

/**
 * PEM Provider for PEM-based certificates and private keys.
 * 
 * This provider loads certificates and private keys from PEM files, supporting
 * both RSA and ECDSA keys. It uses Node.js built-in crypto for signing operations.
 */

import { readFile } from "fs/promises";
import crypto from "crypto";
import { BaseProvider } from "./BaseProvider.js";
import { ProviderError, ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import {
    assertSupportedSignatureAlgorithm,
    getHashAlgorithm,
} from "../core/algorithms.js";

export class PemProvider extends BaseProvider {
    constructor(config) {
        super(config);
        this.privateKey = null;
    }

    async initialize() {
        try {
            const certPem = this.config.certPath 
                ? await readFile(this.config.certPath, "utf-8")
                : this.config.certPem;

            if (!certPem) {
                throw new ValidationError("PemProvider requires either certPath or certPem");
            }

            const keyPem = this.config.keyPath
                ? await readFile(this.config.keyPath, "utf-8")
                : this.config.keyPem;

            if (!keyPem) {
                throw new ValidationError("PemProvider requires either keyPath or keyPem");
            }

            const cert = CertificateUtils.fromPem(certPem);
            this.validateSigningCertificate(cert);

            try {
                this.privateKey = crypto.createPrivateKey({
                    key: keyPem,
                    format: "pem",
                    passphrase: this.config.keyPassphrase,
                });
            } catch (error) {
                throw new CryptoError(
                    `Failed to load private key: ${error.message}`,
                    "key_load",
                    error
                );
            }

            let chainPems = [certPem];
            if (this.config.chainPath) {
                const chainContent = await readFile(this.config.chainPath, "utf-8");
                chainPems = CertificateUtils.parsePemChain(chainContent)
                    .map(c => CertificateUtils.toPem(c));
            } else if (this.config.chainPem) {
                const certs = CertificateUtils.parsePemChain(this.config.chainPem);
                chainPems = certs.map(c => CertificateUtils.toPem(c));
            }

            this.setCertificates(certPem, chainPems);

            this.clearSensitiveData();
            this.initialized = true;
            this.logger.info(`PemProvider initialized with cert: ${CertificateUtils.getSubjectCN(cert)}`);
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError || error instanceof CryptoError) {
                throw error;
            }
            throw new ProviderError(`PemProvider initialization failed: ${error.message}`, "PemProvider", error);
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const hashAlgorithm = getHashAlgorithm(algorithm);
            const sign = crypto.createSign(hashAlgorithm);
            sign.update(dataToSign);
            const signature = sign.sign(this.privateKey);
            return signature;
        } catch (error) {
            throw new CryptoError(`PEM signing failed: ${error.message}`, "sign", error);
        }
    }

    async destroy() {
        this.privateKey = null;
        this.clearSensitiveData();
        await super.destroy();
    }
}
