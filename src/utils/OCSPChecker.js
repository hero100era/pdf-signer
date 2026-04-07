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

            const ocspReq = new pkijs.OCSPRequest();
            await ocspReq.createForCertificate(cert, {
                hashAlgorithm: "SHA-1",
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
