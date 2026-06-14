// src/utils/OCSPChecker.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { BufferUtils } from "./BufferUtils.js";
import { RevocationChecker } from "./RevocationChecker.js";
import {
    CERTIFICATE_EXTENSIONS,
    SIGNATURE_ALGORITHMS,
    OCSP_OIDS,
} from "../core/oids.js";

export class OCSPChecker extends RevocationChecker {
    constructor(options = {}) {
        super({
            envTimeoutVar: "OCSP_TIMEOUT",
            defaultTimeout: 10000,
            ...options,
        });
    }

    get _name() {
        return "OCSP";
    }
    get _noUrlReason() {
        return "No OCSP URL";
    }

    async _checkWithUrl(url, cert, issuerCert) {
        const hashAlgo = this._selectOCSPHashAlgorithm(issuerCert);
        this.logger.trace(`Using ${hashAlgo} for OCSP request`);

        const ocspReq = new pkijs.OCSPRequest();
        await ocspReq.createForCertificate(cert, {
            hashAlgorithm: hashAlgo,
            issuerCertificate: issuerCert,
        });

        const ocspRequestBuffer = Buffer.from(ocspReq.toSchema().toBER(false));

        const { buffer: responseBuffer } = await this._fetchBuffer(
            url,
            {
                method: "POST",
                headers: { "Content-Type": "application/ocsp-request" },
                body: ocspRequestBuffer,
            },
            this.timeout,
        );

        const ocspRes = pkijs.OCSPResponse.fromBER(
            BufferUtils.toArrayBuffer(responseBuffer),
        );
        const result = await ocspRes.getCertificateStatus(cert, issuerCert);
        this.logger.trace(`OCSP status result: ${JSON.stringify(result)}`);

        return {
            status:
                RevocationChecker.STATUS_MAP[result.status] ||
                RevocationChecker.STATUS.UNKNOWN,
            responseBytes: responseBuffer,
        };
    }

    _getUrl(cert) {
        const aia = cert.extensions?.find(
            (ext) =>
                ext.extnID === CERTIFICATE_EXTENSIONS.AUTHORITY_INFO_ACCESS,
        );
        if (!aia) return null;

        try {
            const aiaAsn1 = asn1js.fromBER(
                aia.extnValue.valueBlock.valueHex,
            ).result;
            for (const desc of aiaAsn1.valueBlock.value) {
                const method = desc.valueBlock.value[0].valueBlock.toString();
                if (method === OCSP_OIDS.ACCESS_METHOD) {
                    const location = desc.valueBlock.value[1];
                    if (location.idBlock.tagNumber === 6) {
                        if (typeof location.valueBlock.value === "string")
                            return location.valueBlock.value;
                        return Buffer.from(
                            location.valueBlock.valueHex,
                        ).toString("utf-8");
                    }
                }
            }
        } catch (e) {
            this.logger.trace(
                `[OCSPChecker] Failed to parse AIA extension: ${e.message}`,
            );
        }
        return null;
    }

    /**
     * Select appropriate hash algorithm for OCSP request.
     * Prefers SHA-256 for modern CAs, falls back to SHA-1 for older ones.
     * @private
     */
    _selectOCSPHashAlgorithm(issuerCert) {
        const OID_ALGORITHM_MAP = {
            [SIGNATURE_ALGORITHMS.SHA256_WITH_RSA]: "SHA-256",
            [SIGNATURE_ALGORITHMS.SHA384_WITH_RSA]: "SHA-256",
            [SIGNATURE_ALGORITHMS.SHA512_WITH_RSA]: "SHA-256",
            "1.2.840.113549.1.1.5": "SHA-256",
            [SIGNATURE_ALGORITHMS.SHA256_WITH_ECDSA]: "SHA-256",
            [SIGNATURE_ALGORITHMS.SHA384_WITH_ECDSA]: "SHA-256",
            [SIGNATURE_ALGORITHMS.SHA512_WITH_ECDSA]: "SHA-256",
        };

        try {
            if (!issuerCert?.signatureAlgorithm) return "SHA-256";
            const algId = issuerCert.signatureAlgorithm.algorithmId;
            if (!OID_ALGORITHM_MAP[algId]) {
                this.logger.warn(
                    `Unknown issuer signature algorithm OID ${algId}, falling back to SHA-1 for OCSP`,
                );
            }
            return OID_ALGORITHM_MAP[algId] || "SHA-1";
        } catch (error) {
            this.logger.trace(
                `Error detecting hash algorithm, defaulting to SHA-256: ${error.message}`,
            );
            return "SHA-256";
        }
    }
}
