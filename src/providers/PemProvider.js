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
import { ValidationError, CryptoError } from "../utils/Errors.js";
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
                throw new ValidationError(
                    "PemProvider requires either certPath or certPem",
                );
            }

            const keyPem = this.config.keyPath
                ? await readFile(this.config.keyPath, "utf-8")
                : this.config.keyPem;

            if (!keyPem) {
                throw new ValidationError(
                    "PemProvider requires either keyPath or keyPem",
                );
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
                    error,
                );
            }

            // Build full chain (leaf + intermediates), deduplicating
            let chainPems = [certPem];

            const chainSource = this.config.chainPath
                ? await readFile(this.config.chainPath, "utf-8")
                : this.config.chainPem || null;

            if (chainSource) {
                chainPems = this._buildChainWithDedup(certPem, cert, chainSource);
            }

            const certsInChain = chainPems.map((pem) =>
                CertificateUtils.fromPem(pem),
            );
            const verifyChain = this.config.verifyChain !== false;
            const chainResult = await CertificateUtils.validateChain(
                certsInChain,
                {
                    verifySignatures: verifyChain,
                    trustedRoots: CertificateUtils.parsePemChain(
                        this.config.trustedRoots || "",
                    ),
                },
            );
            if (!chainResult.valid) {
                throw new ValidationError(
                    `Certificate chain validation failed: ${chainResult.reason}`,
                );
            }

            this.setCertificates(certPem, chainPems);

            this.clearSensitiveData();
            this.initialized = true;
            this.logger.info(
                `PemProvider initialized with cert: ${CertificateUtils.getSubjectCN(cert)}`,
            );
        } catch (error) {
            this._wrapError(error, "initialization");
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
            throw new CryptoError(
                `PEM signing failed: ${error.message}`,
                "sign",
                error,
            );
        }
    }

    _buildChainWithDedup(certPem, cert, chainSource) {
        const parsed = CertificateUtils.parsePemChain(chainSource);
        const leafSubjectHex = CertificateUtils.getSubjectHex(cert);
        const chainPems = parsed.map((c) => CertificateUtils.toPem(c));

        if (parsed.length > 0 && CertificateUtils.getSubjectHex(parsed[0]) === leafSubjectHex) {
            return chainPems;
        }
        return [certPem, ...chainPems];
    }

    async destroy() {
        this.privateKey = null;
        this.clearSensitiveData();
        await super.destroy();
    }
}
