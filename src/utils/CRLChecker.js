// src/utils/CRLChecker.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { CERTIFICATE_EXTENSIONS } from "../core/oids.js";
import { defaultLogger } from "./Logger.js";
import { BufferUtils } from "./BufferUtils.js";

export class CRLChecker {
    constructor(options = {}) {
        this.options = {
            timeout: options.timeout || parseInt(process.env.CRL_TIMEOUT) || 20000,
        };
        this.logger = options.logger || defaultLogger;
    }

    /**
     * Check CRL status for a certificate
     * @param {pkijs.Certificate} cert
     * @param {pkijs.Certificate} issuerCert
     */
    async check(cert, issuerCert) {
        try {
            const crlUrl = this._getCRLUrl(cert);
            if (!crlUrl) return { status: "unknown", reason: "No CRL Distribution Point" };

            this.logger.info(`Fetching CRL: ${crlUrl}`);

            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), this.options.timeout);

            try {
                const response = await fetch(crlUrl, {
                    method: "GET",
                    signal: controller.signal,
                });

                clearTimeout(timeoutId);

                if (!response.ok) {
                    throw new Error(`HTTP ${response.status}: ${response.statusText}`);
                }

                const arrayBuffer = await response.arrayBuffer();
                const crlBuffer = Buffer.from(arrayBuffer);
                const crl = pkijs.CertificateRevocationList.fromBER(BufferUtils.toArrayBuffer(crlBuffer));

                // Verify CRL signature
                const isValid = await crl.verify({ issuerCertificate: issuerCert });
                if (!isValid) {
                    this.logger.warn("CRL signature verification failed");
                    return { status: "unknown", reason: "CRL signature invalid" };
                }

                // Check if certificate is revoked
                let isRevoked = false;
                if (crl.revokedCertificates) {
                    const serialHex = cert.serialNumber.valueBlock.toHexString();
                    isRevoked = crl.revokedCertificates.some(
                        rc => rc.userCertificate.valueBlock.toHexString() === serialHex
                    );
                }

                return {
                    status: isRevoked ? "revoked" : "good",
                    responseBytes: crlBuffer,
                };
            } catch (error) {
                clearTimeout(timeoutId);
                throw error;
            }
        } catch (error) {
            this.logger.error(`CRL check failed: ${error.message}`);
            return { status: "unknown", reason: error.message };
        }
    }

    _getCRLUrl(cert) {
        const cdp = cert.extensions?.find(ext => ext.extnID === CERTIFICATE_EXTENSIONS.CRL_DISTRIBUTION_POINTS);
        if (!cdp) return null;

        try {
            const asn1 = asn1js.fromBER(cdp.extnValue.valueBlock.valueHex).result;
            // DistributionPoint SEQUENCE OF
            for (const dp of asn1.valueBlock.value) {
                // distributionPoint [0] EXPLICIT
                const distPoint = dp.valueBlock.value.find(v => v.idBlock.tagNumber === 0);
                if (!distPoint) continue;

                // fullName [0] EXPLICIT
                const fullName = distPoint.valueBlock.value[0];
                if (!fullName || fullName.idBlock.tagNumber !== 0) continue;

                // GeneralName SEQUENCE OF
                for (const gn of fullName.valueBlock.value) {
                    if (gn.idBlock.tagNumber === 6) { // uniformResourceIdentifier [6]
                        return gn.valueBlock.value;
                    }
                }
            }
        } catch (e) {
            return null;
        }
        return null;
    }
}
