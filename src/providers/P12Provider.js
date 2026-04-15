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

            const keyBag = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag]?.[0];
            if (!keyBag) throw new ProviderError("No private key found in P12 file", "P12Provider");

            // node-forge only supports RSA. EC keys lack the RSA modulus property (n).
            // Reject early to avoid silent signing failures with EC keys.
            if (!keyBag.key?.n) {
                throw new ValidationError(
                    "P12Provider only supports RSA keys. " +
                    "For ECDSA signing use PemProvider or a KMS/HSM provider."
                );
            }

            this.privateKey = keyBag.key;

            const certs = (p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || []).map(b => {
                const der = forge.asn1.toDer(forge.pki.certificateToAsn1(b.cert)).getBytes();
                return CertificateUtils.fromDer(Buffer.from(der, "binary"));
            });
            
            if (certs.length === 0) throw new ProviderError("No certificates found in P12 file", "P12Provider");

            const sortedChain = CertificateUtils.sortChain(certs);
            this.validateSigningCertificate(sortedChain[0]);

            const verifyChain = this.config.verifyChain !== false;
            const chainResult = await CertificateUtils.validateChain(sortedChain, {
                verifySignatures: verifyChain,
                trustedRoots: CertificateUtils.parsePemChain(this.config.trustedRoots || "")
            });
            if (!chainResult.valid) {
                 throw new ValidationError(`P12 certificate chain validation failed: ${chainResult.reason}`);
            }

            this.setCertificates(
                CertificateUtils.toPem(sortedChain[0]),
                sortedChain.map(c => CertificateUtils.toPem(c))
            );

            this.clearSensitiveData();
            this.initialized = true;
            this.logger.info(`P12Provider initialized with cert: ${CertificateUtils.getSubjectCN(sortedChain[0])}`);
        } catch (error) {
            this._wrapError(error, "initialization");
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        if (algorithm.includes("ECDSA")) {
            throw new ValidationError(
                `P12Provider does not support ECDSA signing. Use PemProvider or a KMS/HSM provider.`
            );
        }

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
        this.clearSensitiveData();
        await super.destroy();
    }
}
