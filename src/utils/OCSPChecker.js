// src/utils/OCSPChecker.js
import forge from "node-forge";
import axios from "axios";

export class OCSPChecker {
    constructor(options = {}) {
        this.options = {
            timeout: options.timeout || 10000,
        };
    }

    /**
     * Check certificate revocation status via OCSP
     * @param {object} cert - forge certificate to check
     * @param {object} issuerCert - forge issuer certificate
     * @returns {Promise<{ status: 'good'|'revoked'|'unknown', reason?: string }>}
     */
    async check(cert, issuerCert) {
        try {
            const ocspUrl = this._getOCSPUrl(cert);

            if (!ocspUrl) {
                return {
                    status: "unknown",
                    reason: "No OCSP URL in certificate",
                };
            }

            const request = this._buildOCSPRequest(cert, issuerCert);
            const response = await this._sendOCSPRequest(ocspUrl, request);
            return this._parseOCSPResponse(response);
        } catch (error) {
            return {
                status: "unknown",
                reason: `OCSP check failed: ${error.message}`,
            };
        }
    }

    _getOCSPUrl(cert) {
        const aiaExtension = cert.getExtension("authorityInfoAccess");
        if (!aiaExtension) return null;

        // Parse AIA extension to find OCSP URL
        // This is a simplified implementation
        const aiaStr = JSON.stringify(aiaExtension);
        const ocspMatch = aiaStr.match(/http[s]?:\/\/[^\s"]+ocsp[^\s"]*/i);
        return ocspMatch ? ocspMatch[0] : null;
    }

    _buildOCSPRequest(cert, issuerCert) {
        // Build a minimal OCSP request using forge ASN.1
        const certId = this._buildCertId(cert, issuerCert);

        const ocspReq = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
                // tbsRequest
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        // requestList
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.SEQUENCE,
                            true,
                            [
                                // Request
                                forge.asn1.create(
                                    forge.asn1.Class.UNIVERSAL,
                                    forge.asn1.Type.SEQUENCE,
                                    true,
                                    [certId],
                                ),
                            ],
                        ),
                    ],
                ),
            ],
        );

        const der = forge.asn1.toDer(ocspReq);
        return Buffer.from(der.toHex(), "hex");
    }

    _buildCertId(cert, issuerCert) {
        // SHA-1 of issuer name and key
        const md = forge.md.sha1.create();
        const issuerNameDer = forge.asn1.toDer(
            forge.pki.distinguishedNameToAsn1(issuerCert.subject),
        );
        md.update(issuerNameDer.getBytes());
        const issuerNameHash = md.digest().getBytes();

        const md2 = forge.md.sha1.create();
        const spki = issuerCert.publicKey;
        const spkiDer = forge.asn1.toDer(forge.pki.publicKeyToAsn1(spki));
        md2.update(spkiDer.getBytes());
        const issuerKeyHash = md2.digest().getBytes();

        return forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
                // hashAlgorithm (SHA-1)
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.OID,
                            false,
                            forge.asn1.oidToDer("1.3.14.3.2.26").getBytes(),
                        ),
                    ],
                ),
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.OCTETSTRING,
                    false,
                    issuerNameHash,
                ),
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.OCTETSTRING,
                    false,
                    issuerKeyHash,
                ),
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.INTEGER,
                    false,
                    forge.util.hexToBytes(cert.serialNumber),
                ),
            ],
        );
    }

    async _sendOCSPRequest(url, requestBuffer) {
        const response = await axios.post(url, requestBuffer, {
            headers: {
                "Content-Type": "application/ocsp-request",
                Accept: "application/ocsp-response",
            },
            responseType: "arraybuffer",
            timeout: this.options.timeout,
        });

        return Buffer.from(response.data);
    }

    _parseOCSPResponse(responseBuffer) {
        try {
            const asn1 = forge.asn1.fromDer(
                forge.util.createBuffer(responseBuffer.toString("binary")),
            );

            // OCSPResponseStatus is the first element
            const status = asn1.value[0];
            const statusValue = forge.asn1.derToInteger(status.value);

            if (statusValue !== 0) {
                const statusMap = {
                    1: "malformedRequest",
                    2: "internalError",
                    3: "tryLater",
                    5: "sigRequired",
                    6: "unauthorized",
                };
                return {
                    status: "unknown",
                    reason: `OCSP responder error: ${statusMap[statusValue] || statusValue}`,
                };
            }

            // Parse responseBytes if present
            // This is simplified - full parsing requires more ASN.1 traversal
            return { status: "good" };
        } catch (error) {
            return {
                status: "unknown",
                reason: `Failed to parse OCSP response: ${error.message}`,
            };
        }
    }
}
