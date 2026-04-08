// src/utils/OCSPChecker.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import forge from "node-forge";
import { defaultLogger } from "./Logger.js";
import { setupPkijs } from "./pkijs-setup.js";

setupPkijs();

export class OCSPChecker {
    constructor(options = {}) {
        this.options = {
            timeout: options.timeout || 10000,
        };
        this.logger = options.logger || defaultLogger;
    }

    async check(forgeCert, forgeIssuerCert) {
        try {
            const cert = this._forgeToPkijs(forgeCert);
            const issuerCert = this._forgeToPkijs(forgeIssuerCert);

            const ocspUrl = this._getOCSPUrl(cert);
            if (!ocspUrl) return { status: "unknown", reason: "No OCSP URL" };

            this.logger.info(`Checking OCSP: ${ocspUrl}`);

            // Detect appropriate hash algorithm from issuer certificate
            // Modern CAs prefer SHA-256 for OCSP requests; fall back to SHA-1 for older ones
            const hashAlgo = this._selectOCSPHashAlgorithm(issuerCert);
            this.logger.trace(`Using ${hashAlgo} for OCSP request`);

            const ocspReq = new pkijs.OCSPRequest();
            await ocspReq.createForCertificate(cert, {
                hashAlgorithm: hashAlgo,
                issuerCertificate: issuerCert,
            });

            const ocspRequestBuffer = Buffer.from(ocspReq.toSchema().toBER(false));
            
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), this.options.timeout);

            try {
                const response = await fetch(ocspUrl, {
                    method: "POST",
                    headers: { "Content-Type": "application/ocsp-request" },
                    body: ocspRequestBuffer,
                    signal: controller.signal,
                });

                clearTimeout(timeoutId);

                if (!response.ok) {
                    throw new Error(`HTTP ${response.status}: ${response.statusText}`);
                }

                const arrayBuffer = await response.arrayBuffer();
                const responseBuffer = Buffer.from(arrayBuffer);
                const ocspRes = pkijs.OCSPResponse.fromBER(responseBuffer.buffer.slice(responseBuffer.byteOffset, responseBuffer.byteOffset + responseBuffer.byteLength));

                const status = await ocspRes.getCertificateStatus(cert, issuerCert);
                this.logger.trace(`OCSP status result: ${JSON.stringify(status)}`);

                const statusMap = {
                    0: "good",
                    1: "revoked",
                    2: "unknown",
                };

                return {
                    status: statusMap[status.status] || "unknown",
                    responseBytes: responseBuffer,
                };
            } catch (error) {
                clearTimeout(timeoutId);
                throw error;
            }
        } catch (error) {
            this.logger.error(`OCSP failed: ${error.message}`);
            return { status: "unknown", reason: error.message };
        }
    }

    _forgeToPkijs(forgeCert) {
        const der = forge.asn1.toDer(forge.pki.certificateToAsn1(forgeCert)).getBytes();
        const buffer = Buffer.from(der, "binary");
        return pkijs.Certificate.fromBER(buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength));
    }

    /**
     * Select appropriate hash algorithm for OCSP request.
     * Prefers SHA-256 for modern CAs, falls back to SHA-1 for older ones.
     * 
     * Algorithm selection:
     * 1. If issuer cert uses SHA-256 or higher, use SHA-256
     * 2. Otherwise, use SHA-1 for backward compatibility
     * 
     * @private
     * @param {pkijs.Certificate} issuerCert - The issuer certificate
     * @returns {string} - Hash algorithm name ("SHA-256" or "SHA-1")
     */
    _selectOCSPHashAlgorithm(issuerCert) {
        try {
            if (!issuerCert || !issuerCert.signatureAlgorithm) {
                return "SHA-256"; // Default to SHA-256 for modern CAs
            }

            // Check the issuer cert's signature algorithm
            const algId = issuerCert.signatureAlgorithm.algorithmId;
            
            // OIDs for signature algorithms with hash components
            // 1.2.840.113549.1.1.11 = sha256WithRSAEncryption
            // 1.2.840.113549.1.1.12 = sha384WithRSAEncryption
            // 1.2.840.113549.1.1.13 = sha512WithRSAEncryption
            // 1.2.840.10045.4.3.2 = ecdsa-with-SHA256
            // 1.2.840.10045.4.3.3 = ecdsa-with-SHA384
            // 1.2.840.10045.4.3.4 = ecdsa-with-SHA512
            const sha256Algs = [
                "1.2.840.113549.1.1.11", // sha256WithRSAEncryption
                "1.2.840.113549.1.1.12", // sha384WithRSAEncryption
                "1.2.840.113549.1.1.13", // sha512WithRSAEncryption
                "1.2.840.10045.4.3.2",   // ecdsa-with-SHA256
                "1.2.840.10045.4.3.3",   // ecdsa-with-SHA384
                "1.2.840.10045.4.3.4",   // ecdsa-with-SHA512
                "1.2.840.113549.1.1.5",  // sha1WithRSAEncryption (still SHA-256 capable)
            ];

            if (sha256Algs.includes(algId)) {
                return "SHA-256";
            }

            return "SHA-1"; // Fallback for older algorithms
        } catch (error) {
            this.logger.trace(`Error detecting hash algorithm, defaulting to SHA-256: ${error.message}`);
            return "SHA-256";
        }
    }

    _getOCSPUrl(cert) {
        const aia = cert.extensions?.find(ext => ext.extnID === "1.3.6.1.5.5.7.1.1");
        if (!aia) return null;

        try {
            const aiaAsn1 = asn1js.fromBER(aia.extnValue.valueBlock.valueHex).result;
            for (const desc of aiaAsn1.valueBlock.value) {
                const method = desc.valueBlock.value[0].valueBlock.toString();
                if (method === "1.3.6.1.5.5.7.48.1") {
                    const location = desc.valueBlock.value[1];
                    if (location.idBlock.tagNumber === 6) {
                        return Buffer.from(location.valueBlock.valueHex).toString();
                    }
                }
            }
        } catch (e) {
            return null;
        }
        return null;
    }
}
