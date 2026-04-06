// src/core/AdvancedCMSBuilder.js
import forge from "node-forge";
import crypto from "crypto";
import {
    assertSupportedSignatureAlgorithm,
    getSignatureScheme,
} from "./algorithms.js";

/**
 * Builds CMS SignedData using node-forge
 * More compatible than pkijs for Node.js/Bun environments
 */
export class AdvancedCMSBuilder {
    buildAuthenticatedAttributes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        signerCert = null,
    }) {
        const forgeHashAlg = hashAlgorithm.replace("-", "").toLowerCase();
        const contentDigest = crypto
            .createHash(forgeHashAlg)
            .update(contentBuffer)
            .digest();

        const attributes = [
            // 1. Content-Type
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.OID,
                        false,
                        forge.asn1.oidToDer("1.2.840.113549.1.9.3").getBytes(),
                    ),
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.SET,
                        true,
                        [
                            forge.asn1.create(
                                forge.asn1.Class.UNIVERSAL,
                                forge.asn1.Type.OID,
                                false,
                                forge.asn1
                                    .oidToDer("1.2.840.113549.1.7.1")
                                    .getBytes(),
                            ),
                        ],
                    ),
                ],
            ),

            // 3. Message Digest
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.OID,
                        false,
                        forge.asn1.oidToDer("1.2.840.113549.1.9.4").getBytes(),
                    ),
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.SET,
                        true,
                        [
                            forge.asn1.create(
                                forge.asn1.Class.UNIVERSAL,
                                forge.asn1.Type.OCTETSTRING,
                                false,
                                contentDigest.toString("binary"),
                            ),
                        ],
                    ),
                ],
            ),

            // 2. Signing Time (sorted after 9.4)
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.OID,
                        false,
                        forge.asn1.oidToDer("1.2.840.113549.1.9.5").getBytes(),
                    ),
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.SET,
                        true,
                        [
                            forge.asn1.create(
                                forge.asn1.Class.UNIVERSAL,
                                forge.asn1.Type.UTCTIME,
                                false,
                                forge.util.encodeUtf8(
                                    this._formatUTCTime(signingTime),
                                ),
                            ),
                        ],
                    ),
                ],
            ),
        ];

        // 4. ESS Signing Certificate V2 (CAdES-B-B compliance)
        if (signerCert) {
            const certDer = forge.asn1.toDer(forge.pki.certificateToAsn1(signerCert)).getBytes();
            const certHash = crypto.createHash("sha256").update(Buffer.from(certDer, "binary")).digest();

            // ESSSigningCertV2 ::= SEQUENCE {
            //     certs SEQUENCE OF ESSCertIDv2,
            //     policies SEQUENCE OF PolicyInformation OPTIONAL
            // }
            // ESSCertIDv2 ::= SEQUENCE {
            //     hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm sha256},
            //     certHash Hash,
            //     issuerSerial IssuerSerial OPTIONAL
            // }
            const signingCertV2 = forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.OID,
                        false,
                        forge.asn1.oidToDer("1.2.840.113549.1.9.16.2.47").getBytes(),
                    ),
                    forge.asn1.create(
                        forge.asn1.Class.UNIVERSAL,
                        forge.asn1.Type.SET,
                        true,
                        [
                            forge.asn1.create(
                                forge.asn1.Class.UNIVERSAL,
                                forge.asn1.Type.SEQUENCE,
                                true,
                                [
                                    forge.asn1.create(
                                        forge.asn1.Class.UNIVERSAL,
                                        forge.asn1.Type.SEQUENCE,
                                        true,
                                        [
                                            // Sequence of ESSCertIDv2
                                            forge.asn1.create(
                                                forge.asn1.Class.UNIVERSAL,
                                                forge.asn1.Type.SEQUENCE,
                                                true,
                                                [
                                                    // certHash
                                                    forge.asn1.create(
                                                        forge.asn1.Class.UNIVERSAL,
                                                        forge.asn1.Type.OCTETSTRING,
                                                        false,
                                                        certHash.toString("binary"),
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            );
            attributes.push(signingCertV2);
        }

        return attributes.sort((a, b) => {
            // Attributes must be sorted by OID for valid DER encoding of SET OF
            // This is critical for Adobe Acrobat compatibility
            const oidA = forge.asn1.derToOid(a.value[0].value);
            const oidB = forge.asn1.derToOid(b.value[0].value);
            return oidA.localeCompare(oidB);
        });
    }

    buildAuthenticatedAttributesBytes(params) {
        const authenticatedAttributes = this.buildAuthenticatedAttributes(params);
        const signedAttributesSet = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SET,
            true,
            authenticatedAttributes,
        );

        return Buffer.from(forge.asn1.toDer(signedAttributesSet).getBytes(), "binary");
    }

    /**
     * Build DER-encoded CMS SignedData
     */
    async buildSignedData({
        contentBuffer,
        signature,
        certChainPems,
        signatureAlgorithm = "SHA256withRSA",
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        authenticatedAttributes = null,
        tsaResponse = null,
    }) {
        assertSupportedSignatureAlgorithm(signatureAlgorithm);
        // Parse certs
        const forgeCerts = certChainPems.map((pem) =>
            forge.pki.certificateFromPem(pem),
        );
        const signerCert = forgeCerts[0];
        authenticatedAttributes =
            authenticatedAttributes ||
            this.buildAuthenticatedAttributes({
                contentBuffer,
                hashAlgorithm,
                signingTime,
            });

        // Build unsigned attributes (timestamp)
        const unsignedAttributes = [];
        if (tsaResponse) {
            unsignedAttributes.push(
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.OID,
                            false,
                            forge.asn1
                                .oidToDer("1.2.840.113549.1.9.16.2.14")
                                .getBytes(),
                        ),
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.SET,
                            true,
                            [
                                forge.asn1.fromDer(
                                    forge.util.createBuffer(
                                        tsaResponse.toString("binary"),
                                    ),
                                ),
                            ],
                        ),
                    ],
                ),
            );
        }

        // Build SignerInfo
        const signerInfo = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
                // version
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.INTEGER,
                    false,
                    forge.asn1.integerToDer(1).getBytes(),
                ),

                // issuerAndSerialNumber
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        forge.pki.distinguishedNameToAsn1(signerCert.issuer),
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.INTEGER,
                            false,
                            forge.util.hexToBytes(signerCert.serialNumber),
                        ),
                    ],
                ),

                // digestAlgorithm
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.OID,
                            false,
                            forge.asn1
                                .oidToDer(this._getHashOID(hashAlgorithm))
                                .getBytes(),
                        ),
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.NULL,
                            false,
                            "",
                        ),
                    ],
                ),

                // authenticatedAttributes [0] IMPLICIT
                forge.asn1.create(
                    forge.asn1.Class.CONTEXT_SPECIFIC,
                    0,
                    true,
                    authenticatedAttributes,
                ),

                // signatureAlgorithm
                this._buildSignatureAlgorithmIdentifier(signatureAlgorithm),

                // encryptedDigest (the actual signature bytes)
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.OCTETSTRING,
                    false,
                    signature.toString("binary"),
                ),

                // unauthenticatedAttributes [1] IMPLICIT
                ...(unsignedAttributes.length > 0
                    ? [
                        forge.asn1.create(
                            forge.asn1.Class.CONTEXT_SPECIFIC,
                            1,
                            true,
                            unsignedAttributes,
                        ),
                    ]
                    : []),
            ],
        );

        // Build certificates list
        const certAsn1List = forgeCerts.map((cert) =>
            forge.pki.certificateToAsn1(cert),
        );

        // Build SignedData
        const signedData = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
                // version
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.INTEGER,
                    false,
                    forge.asn1.integerToDer(1).getBytes(),
                ),

                // digestAlgorithms SET
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SET,
                    true,
                    [
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.SEQUENCE,
                            true,
                            [
                                forge.asn1.create(
                                    forge.asn1.Class.UNIVERSAL,
                                    forge.asn1.Type.OID,
                                    false,
                                    forge.asn1
                                        .oidToDer(
                                            this._getHashOID(hashAlgorithm),
                                        )
                                        .getBytes(),
                                ),
                                forge.asn1.create(
                                    forge.asn1.Class.UNIVERSAL,
                                    forge.asn1.Type.NULL,
                                    false,
                                    "",
                                ),
                            ],
                        ),
                    ],
                ),

                // encapContentInfo
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        forge.asn1.create(
                            forge.asn1.Class.UNIVERSAL,
                            forge.asn1.Type.OID,
                            false,
                            forge.asn1
                                .oidToDer("1.2.840.113549.1.7.1")
                                .getBytes(),
                        ),
                    ],
                ),

                // certificates [0] IMPLICIT
                forge.asn1.create(
                    forge.asn1.Class.CONTEXT_SPECIFIC,
                    0,
                    true,
                    certAsn1List,
                ),

                // signerInfos SET
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SET,
                    true,
                    [signerInfo],
                ),
            ],
        );

        // Wrap in ContentInfo
        const contentInfo = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
                // contentType: signedData OID
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.OID,
                    false,
                    forge.asn1.oidToDer("1.2.840.113549.1.7.2").getBytes(),
                ),

                // content [0] EXPLICIT
                forge.asn1.create(forge.asn1.Class.CONTEXT_SPECIFIC, 0, true, [
                    signedData,
                ]),
            ],
        );

        const der = forge.asn1.toDer(contentInfo);
        return Buffer.from(der.toHex(), "hex");
    }

    _getHashOID(algorithm) {
        return (
            {
                "SHA-256": "2.16.840.1.101.3.4.2.1",
                "SHA-384": "2.16.840.1.101.3.4.2.2",
                "SHA-512": "2.16.840.1.101.3.4.2.3",
                "SHA-1": "1.3.14.3.2.26",
            }[algorithm] || "2.16.840.1.101.3.4.2.1"
        );
    }

    _buildSignatureAlgorithmIdentifier(signatureAlgorithm) {
        const oid = this._getSignatureAlgorithmOID(signatureAlgorithm);
        const scheme = getSignatureScheme(signatureAlgorithm);
        const children = [
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.OID,
                false,
                forge.asn1.oidToDer(oid).getBytes(),
            ),
        ];

        if (scheme === "rsa") {
            children.push(
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.NULL,
                    false,
                    "",
                ),
            );
        }

        return forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            children,
        );
    }

    _getSignatureAlgorithmOID(signatureAlgorithm) {
        return {
            SHA256withRSA: "1.2.840.113549.1.1.11",
            SHA384withRSA: "1.2.840.113549.1.1.12",
            SHA512withRSA: "1.2.840.113549.1.1.13",
            SHA256withECDSA: "1.2.840.10045.4.3.2",
            SHA384withECDSA: "1.2.840.10045.4.3.3",
            SHA512withECDSA: "1.2.840.10045.4.3.4",
        }[signatureAlgorithm];
    }

    _formatUTCTime(date) {
        const pad = (n) => String(n).padStart(2, "0");
        return (
            String(date.getUTCFullYear()).slice(-2) +
            pad(date.getUTCMonth() + 1) +
            pad(date.getUTCDate()) +
            pad(date.getUTCHours()) +
            pad(date.getUTCMinutes()) +
            pad(date.getUTCSeconds()) +
            "Z"
        );
    }
}
