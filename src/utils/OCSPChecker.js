// src/utils/OCSPChecker.js
import forge from "node-forge";
import axios from "axios";
import { defaultLogger } from "./Logger.js";

export class OCSPChecker {
    constructor(options = {}) {
        this.options = {
            timeout: options.timeout || 10000,
        };
        this.logger = options.logger || defaultLogger;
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
                this.logger.trace("No OCSP URL in certificate");
                return {
                    status: "unknown",
                    reason: "No OCSP URL in certificate",
                };
            }

            this.logger.info(`Checking OCSP at ${ocspUrl}`);
            const request = this._buildOCSPRequest(cert, issuerCert);
            const responseBuffer = await this._sendOCSPRequest(ocspUrl, request);
            const result = this._parseOCSPResponse(responseBuffer);
            return {
                ...result,
                responseBytes: responseBuffer,
            };
        } catch (error) {
            this.logger.error(`OCSP check failed: ${error.message}`);
            return {
                status: "unknown",
                reason: `OCSP check failed: ${error.message}`,
            };
        }
    }

    _getOCSPUrl(cert) {
        const aiaExtension = cert.getExtension("authorityInfoAccess");
        if (!aiaExtension || !aiaExtension.value) return null;

        try {
            // aiaExtension.value is already a DER-encoded string/buffer in forge
            // We need to parse it as ASN.1
            const asn1 = forge.asn1.fromDer(
                forge.util.createBuffer(aiaExtension.value, "binary"),
            );

            // AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription
            // AccessDescription ::= SEQUENCE {
            //    accessMethod          OBJECT IDENTIFIER,
            //    accessLocation        GeneralName  }
            
            const ocspOid = "1.3.6.1.5.5.7.48.1";

            if (asn1.type !== forge.asn1.Type.SEQUENCE) return null;

            for (const accessDescription of asn1.value) {
                if (accessDescription.type !== forge.asn1.Type.SEQUENCE) continue;

                const method = accessDescription.value[0];
                const location = accessDescription.value[1];

                if (method.type !== forge.asn1.Type.OID) continue;
                
                const methodOid = forge.asn1.derToOid(method.value);
                if (methodOid === ocspOid) {
                    // GeneralName: uniformResourceIdentifier [6] IMPLICIT IA5String
                    // Tag class 2 (context-specific), type 6
                    if (location.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && location.type === 6) {
                        return location.value;
                    }
                }
            }
        } catch (e) {
            this.logger.warn(`Failed to parse AIA extension: ${e.message}`);
        }

        return null;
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

            const responseBytesWrapper = asn1.value[1];
            if (!responseBytesWrapper || responseBytesWrapper.type !== 0) {
                return {
                    status: "unknown",
                    reason: "OCSP response did not include responseBytes",
                };
            }

            const responseBytes = responseBytesWrapper.value?.[0];
            const responseTypeOid = forge.asn1.derToOid(
                responseBytes.value?.[0]?.value,
            );
            if (responseTypeOid !== "1.3.6.1.5.5.7.48.1.1") {
                return {
                    status: "unknown",
                    reason: `Unsupported OCSP response type: ${responseTypeOid}`,
                };
            }

            const basicResponseOctets = responseBytes.value?.[1]?.value;
            const basicOcspResponse = forge.asn1.fromDer(
                forge.util.createBuffer(basicResponseOctets),
            );
            const responses = this._getSingleResponses(basicOcspResponse);

            if (!responses.length) {
                return {
                    status: "unknown",
                    reason: "OCSP response contained no SingleResponse entries",
                };
            }

            const certStatus = responses[0].value?.[1];
            if (!certStatus || certStatus.tagClass !== forge.asn1.Class.CONTEXT_SPECIFIC) {
                return {
                    status: "unknown",
                    reason: "OCSP response contained an invalid certStatus",
                };
            }

            if (certStatus.type === 0) {
                return { status: "good" };
            }

            if (certStatus.type === 1) {
                return { status: "revoked" };
            }

            if (certStatus.type === 2) {
                return { status: "unknown", reason: "Certificate status is unknown" };
            }

            return {
                status: "unknown",
                reason: `Unsupported certStatus tag: ${certStatus.type}`,
            };
        } catch (error) {
            return {
                status: "unknown",
                reason: `Failed to parse OCSP response: ${error.message}`,
            };
        }
    }

    _getSingleResponses(basicOcspResponse) {
        const responseData = basicOcspResponse.value?.[0];
        if (!responseData?.value) {
            return [];
        }

        let index = 0;
        if (
            responseData.value[index]?.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC &&
            responseData.value[index]?.type === 0
        ) {
            index += 1;
        }

        index += 2;
        return responseData.value[index]?.value || [];
    }
}
