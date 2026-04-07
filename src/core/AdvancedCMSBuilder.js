import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { setupPkijs } from "../utils/pkijs-setup.js";
import {
    getHashAlgorithm,
    getHashOID,
    getSignatureAlgorithmOID,
    assertSupportedSignatureAlgorithm,
    OIDS,
} from "./algorithms.js";

// Initialize pkijs with Node.js crypto engine
setupPkijs();

/**
 * Builds CMS SignedData using pkijs
 */
export class AdvancedCMSBuilder {
    buildAuthenticatedAttributesBytes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        signerCert = null,
    }) {
        const attributes = this.buildAuthenticatedAttributes({
            contentBuffer,
            hashAlgorithm,
            signingTime,
            signerCert,
        });

        const signedAttributesSet = new asn1js.Set({
            value: attributes.map(attr => attr.toSchema()),
        });

        return Buffer.from(signedAttributesSet.toBER(false));
    }

    buildAuthenticatedAttributes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        signerCert = null,
    }) {
        const hashAlgName = hashAlgorithm.toLowerCase().replace("-", "");
        const contentDigest = crypto
            .createHash(hashAlgName)
            .update(contentBuffer)
            .digest();

        const attributes = [
            new pkijs.Attribute({
                type: OIDS.CONTENT_TYPE,
                values: [new asn1js.ObjectIdentifier({ value: OIDS.PKCS7_DATA })],
            }),
            new pkijs.Attribute({
                type: OIDS.MESSAGE_DIGEST,
                values: [new asn1js.OctetString({ valueHex: contentDigest.buffer.slice(contentDigest.byteOffset, contentDigest.byteOffset + contentDigest.byteLength) })],
            }),
            new pkijs.Attribute({
                type: OIDS.SIGNING_TIME,
                values: [new asn1js.UTCTime({ valueDate: signingTime })],
            }),
        ];

        if (signerCert) {
            const certDer = signerCert.toSchema().toBER(false);
            const certHash = crypto.createHash("sha256").update(Buffer.from(certDer)).digest();

            const essCertIdv2 = new asn1js.Sequence({
                value: [
                    new asn1js.Sequence({
                        value: [
                            new asn1js.OctetString({ valueHex: certHash.buffer.slice(certHash.byteOffset, certHash.byteOffset + certHash.byteLength) }),
                        ],
                    }),
                ],
            });

            attributes.push(new pkijs.Attribute({
                type: OIDS.SIGNING_CERTIFICATE_V2,
                values: [essCertIdv2],
            }));
        }

        return attributes.sort((a, b) => a.type.localeCompare(b.type));
    }

    async buildSignedData({
        contentBuffer,
        signature,
        certChainPems,
        signatureAlgorithm = "SHA256withRSA",
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        tsaResponse = null,
    }) {
        assertSupportedSignatureAlgorithm(signatureAlgorithm);
        const leafCert = this.certToPkijs(certChainPems[0]);

        const attributes = this.buildAuthenticatedAttributes({
            contentBuffer,
            hashAlgorithm,
            signingTime,
            signerCert: leafCert,
        });

        const cmsSignedData = new pkijs.SignedData({
            version: 1,
            encapContentInfo: new pkijs.EncapsulatedContentInfo({
                eContentType: OIDS.PKCS7_DATA,
            }),
            signerInfos: [
                new pkijs.SignerInfo({
                    version: 1,
                    sid: new pkijs.IssuerAndSerialNumber({
                        issuer: leafCert.issuer,
                        serialNumber: leafCert.serialNumber,
                    }),
                    digestAlgorithm: new pkijs.AlgorithmIdentifier({
                        algorithmId: getHashOID(hashAlgorithm),
                    }),
                    signatureAlgorithm: new pkijs.AlgorithmIdentifier({
                        algorithmId: getSignatureAlgorithmOID(signatureAlgorithm),
                    }),
                    signature: new asn1js.OctetString({ valueHex: signature.buffer.slice(signature.byteOffset, signature.byteOffset + signature.byteLength) }),
                    signedAttrs: new pkijs.SignedAndUnsignedAttributes({
                        type: 0,
                        attributes: attributes
                    }),
                }),
            ],
            certificates: certChainPems.map((pem, i) => i === 0 ? leafCert : this.certToPkijs(pem)),
        });

        if (tsaResponse) {
            const signerInfo = cmsSignedData.signerInfos[0];
            signerInfo.unsignedAttrs = new pkijs.SignedAndUnsignedAttributes({
                type: 1,
                attributes: [
                    new pkijs.Attribute({
                        type: OIDS.TIMESTAMP_TOKEN,
                        values: [asn1js.fromBER(tsaResponse.buffer.slice(tsaResponse.byteOffset, tsaResponse.byteOffset + tsaResponse.byteLength)).result],
                    })
                ]
            });
        }

        const cmsContentInfo = new pkijs.ContentInfo({
            contentType: OIDS.PKCS7_SIGNED_DATA,
            content: cmsSignedData.toSchema(true),
        });

        return Buffer.from(cmsContentInfo.toSchema().toBER(false));
    }

    certToPkijs(pem) {
        const b64 = pem.replace(/(-----(BEGIN|END) CERTIFICATE-----|[\n\r])/g, "");
        const der = Buffer.from(b64, "base64");
        return pkijs.Certificate.fromBER(der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength));
    }
}
