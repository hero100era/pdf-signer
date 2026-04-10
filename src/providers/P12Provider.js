// src/providers/P12Provider.js

/**
 * P12/PKCS#12 Provider using node-forge for key material extraction.
 * 
 * NOTE: We use node-forge for PKCS#12 parsing because:
 * 1. WebCrypto doesn't support PKCS#12 format natively
 * 2. node-forge provides robust PKCS#12 handling
 * 3. P12 parsing is isolated to initialization - not performance-critical
 * 
 * Future optimization: Once WebCrypto adds PKCS#12 support, this can be migrated.
 * See: https://github.com/w3c/webcrypto/issues/138
 */

import forge from "node-forge";
import { readFile } from "fs/promises";
import { BaseProvider } from "./BaseProvider.js";
import { ProviderError, ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { defaultLogger } from "../utils/Logger.js";
import {
    assertSupportedSignatureAlgorithm,
    getNodeHashName,
} from "../core/algorithms.js";

export class P12Provider extends BaseProvider {
    constructor(config) {
        super(config);
        this.privateKey = null;
    }

    async initialize() {
        try {
            const p12Buffer = this.config.p12Buffer || 
                              (this.config.p12Path ? await readFile(this.config.p12Path) : null);

            if (!p12Buffer) {
                throw new ValidationError("P12Provider requires either p12Path or p12Buffer");
            }

            const p12Der = forge.util.createBuffer(p12Buffer.toString("binary"));
            const p12Asn1 = forge.asn1.fromDer(p12Der);
            const p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, this.config.password || "");

            // Extract private key
            const keyBag = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag]?.[0];
            if (!keyBag) throw new ProviderError("No private key found in P12 file", "P12Provider");
            this.privateKey = keyBag.key;

            // Extract and sort certificates
            const certs = (p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || []).map(b => b.cert);
            if (certs.length === 0) throw new ProviderError("No certificates found in P12 file", "P12Provider");

            const sortedChain = CertificateUtils.sortChain(certs);
            this._validateSigningCertificate(sortedChain[0]);

            // Set Pems in BaseProvider
            this.setCertificates(
                forge.pki.certificateToPem(sortedChain[0]),
                sortedChain.map(c => forge.pki.certificateToPem(c))
            );

            this._clearSensitiveData();
            this.initialized = true;
            this.logger.info(`P12Provider initialized with cert: ${CertificateUtils.getSubjectCN(sortedChain[0])}`);
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError) throw error;
            throw new ProviderError(`P12Provider initialization failed: ${error.message}`, "P12Provider", error);
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const md = forge.md[getNodeHashName(algorithm)].create();
            md.update(dataToSign.toString("binary"));
            return Buffer.from(this.privateKey.sign(md), "binary");
        } catch (error) {
            throw new CryptoError(`P12 signing failed: ${error.message}`, "sign", error);
        }
    }

    async destroy() {
        this.privateKey = null;
        this._clearSensitiveData();
        await super.destroy();
    }

    _clearSensitiveData() {
        if (this.config) {
            this.config.password = "";
            this.config.p12Buffer = null;
        }
    }

    _validateSigningCertificate(cert) {
        const basicConstraints = cert.getExtension("basicConstraints");
        if (basicConstraints?.cA) {
            throw new ValidationError(
                "The leaf certificate is marked as a CA certificate. " +
                "PDF signing requires an end-entity certificate.",
            );
        }

        const keyUsage = cert.getExtension("keyUsage");
        if (
            keyUsage &&
            !keyUsage.digitalSignature &&
            !keyUsage.nonRepudiation &&
            !keyUsage.contentCommitment
        ) {
            throw new ValidationError(
                "The certificate key usage does not allow digital signatures. " +
                "Expected digitalSignature or nonRepudiation/contentCommitment.",
            );
        }
    }
}
