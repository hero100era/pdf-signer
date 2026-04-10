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
import * as asn1js from "asn1js";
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
            const certs = (p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || []).map(b => {
                const der = forge.asn1.toDer(forge.pki.certificateToAsn1(b.cert)).getBytes();
                return CertificateUtils.fromDer(Buffer.from(der, "binary"));
            });
            
            if (certs.length === 0) throw new ProviderError("No certificates found in P12 file", "P12Provider");

            const sortedChain = CertificateUtils.sortChain(certs);
            this._validateSigningCertificate(sortedChain[0]);

            // Set Pems in BaseProvider
            this.setCertificates(
                CertificateUtils.toPem(sortedChain[0]),
                sortedChain.map(c => CertificateUtils.toPem(c))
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
                // ku should be a BitString. In BitString, valueHex is the data.
                // We need to check if digitalSignature (bit 0) or nonRepudiation (bit 1) is set.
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
