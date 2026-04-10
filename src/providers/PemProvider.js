// src/providers/PemProvider.js

/**
 * PEM Provider for PEM-based certificates and private keys.
 * 
 * This provider loads certificates and private keys from PEM files, supporting
 * both RSA and ECDSA keys. It uses Node.js built-in crypto for signing operations.
 */

import { readFile } from "fs/promises";
import crypto from "crypto";
import * as asn1js from "asn1js";
import { BaseProvider } from "./BaseProvider.js";
import { ProviderError, ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { defaultLogger } from "../utils/Logger.js";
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
            // Read certificate
            const certPem = this.config.certPath 
                ? await readFile(this.config.certPath, "utf-8")
                : this.config.certPem;

            if (!certPem) {
                throw new ValidationError("PemProvider requires either certPath or certPem");
            }

            // Read private key
            const keyPem = this.config.keyPath
                ? await readFile(this.config.keyPath, "utf-8")
                : this.config.keyPem;

            if (!keyPem) {
                throw new ValidationError("PemProvider requires either keyPath or keyPem");
            }

            // Parse and validate certificate
            const cert = CertificateUtils.fromPem(certPem);
            this._validateSigningCertificate(cert);

            // Create private key object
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

            // Parse certificate chain
            let chainPems = [certPem];
            if (this.config.chainPath) {
                const chainContent = await readFile(this.config.chainPath, "utf-8");
                chainPems = CertificateUtils.parsePemChain(chainContent)
                    .map(c => CertificateUtils.toPem(c));
            } else if (this.config.chainPem) {
                const certs = CertificateUtils.parsePemChain(this.config.chainPem);
                chainPems = certs.map(c => CertificateUtils.toPem(c));
            }

            // Set certificates in base provider
            this.setCertificates(certPem, chainPems);

            this._clearSensitiveData();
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

            // Create signer
            const sign = crypto.createSign(hashAlgorithm);
            sign.update(dataToSign);

            // Sign the data
            const signature = sign.sign(this.privateKey);
            
            return signature;
        } catch (error) {
            throw new CryptoError(`PEM signing failed: ${error.message}`, "sign", error);
        }
    }

    async destroy() {
        this.privateKey = null;
        this._clearSensitiveData();
        await super.destroy();
    }

    _clearSensitiveData() {
        if (this.config) {
            this.config.keyPassphrase = "";
            this.config.keyPem = null;
            this.config.certPem = null;
        }
    }

    _validateSigningCertificate(cert) {
        if (CertificateUtils.isCA(cert)) {
            throw new ValidationError(
                "The leaf certificate is marked as a CA certificate. " +
                "PDF signing requires an end-entity certificate.",
            );
        }

        const ext = cert.extensions?.find(e => e.extnID === "2.5.29.15"); // Key Usage
        if (ext) {
            try {
                const kuAsn1 = asn1js.fromBER(ext.extnValue.valueBlock.valueHex);
                if (kuAsn1.offset === -1) return; // Parsing failed
                
                const ku = kuAsn1.result;
                if (ku.valueBlock && ku.valueBlock.valueHex && ku.valueBlock.valueHex.byteLength > 0) {
                    const bits = new Uint8Array(ku.valueBlock.valueHex)[0];
                    // Digital Signature = bit 0 (0x80), Non Repudiation = bit 1 (0x40)
                    if (!(bits & 0x80) && !(bits & 0x40)) {
                        throw new ValidationError(
                            "The certificate key usage does not allow digital signatures. " +
                            "Expected digitalSignature or nonRepudiation/contentCommitment.",
                        );
                    }
                }
            } catch (e) {
                if (e instanceof ValidationError) throw e;
            }
        }
    }
}
