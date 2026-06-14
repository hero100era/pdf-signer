import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import {
    getHashOID,
    getSignatureAlgorithmOID,
    assertSupportedSignatureAlgorithm,
    getSignatureScheme,
    normalizeHashName,
} from "./algorithms.js";
import { CMS_CONTENT_TYPES, CMS_ATTRIBUTES, OCSP_OIDS } from "./oids.js";
import { ValidationError } from "../utils/Errors.js";
import { buildCMSBuilderPSSParams } from "./PSSParams.js";
/**
 * Builds CMS SignedData using pkijs.
 *
 * Pure CMS structure builder — has no knowledge of eIDAS policy.
 * Callers are responsible for SHA-1 enforcement and deciding which
 * authenticated attributes to include.
 */
export class AdvancedCMSBuilder {
    /**
     * Build authenticated attributes and return them as DER-encoded bytes.
     * These bytes are what gets signed (the "signed attributes" in CMS).
     *
     * @param {object} opts
     * @param {Buffer} opts.contentBuffer
     * @param {string} [opts.hashAlgorithm="SHA-256"]
     * @param {Date} [opts.signingTime]
     * @param {pkijs.Certificate} [opts.signerCert]
     * @param {pkijs.Attribute[]} [opts.extraAttributes] - caller-supplied attributes
     *   (e.g. signing-certificate-v2). Always included, never filtered.
     */
    buildAuthenticatedAttributesBytes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        signerCert = null,
        extraAttributes = [],
    }) {
        const result = this.buildAuthenticatedAttributesWithBytes({
            contentBuffer,
            hashAlgorithm,
            signingTime,
            signerCert,
            extraAttributes,
        });
        return result.bytes;
    }

    /**
     * Build authenticated attributes and return both the DER-encoded bytes AND the attribute array.
     * This avoids a second attribute construction in the caller (e.g. CmsSigningService).
     *
     * @param {object} opts
     * @param {Buffer} opts.contentBuffer
     * @param {string} [opts.hashAlgorithm="SHA-256"]
     * @param {Date} [opts.signingTime]
     * @param {pkijs.Certificate} [opts.signerCert]
     * @param {pkijs.Attribute[]} [opts.extraAttributes]
     * @returns {{ bytes: Buffer, attributes: pkijs.Attribute[] }}
     */
    buildAuthenticatedAttributesWithBytes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        signerCert = null,
        extraAttributes = [],
    }) {
        const attributes = this.buildAuthenticatedAttributes({
            contentBuffer,
            hashAlgorithm,
            signingTime,
            signerCert,
            extraAttributes,
        });

        const signedAttributesSet = new asn1js.Set({
            value: attributes.map((attr) => attr.toSchema()),
        });

        return {
            bytes: Buffer.from(signedAttributesSet.toBER(false)),
            attributes,
        };
    }

    buildAuthenticatedAttributes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime,
        signerCert: _signerCert = null,
        extraAttributes = [],
    }) {
        const contentDigest = crypto
            .createHash(normalizeHashName(hashAlgorithm))
            .update(contentBuffer)
            .digest();

        const attributes = [
            new pkijs.Attribute({
                type: CMS_ATTRIBUTES.CONTENT_TYPE,
                values: [
                    new asn1js.ObjectIdentifier({
                        value: CMS_CONTENT_TYPES.DATA,
                    }),
                ],
            }),
            new pkijs.Attribute({
                type: CMS_ATTRIBUTES.MESSAGE_DIGEST,
                values: [
                    new asn1js.OctetString({
                        valueHex: BufferUtils.toArrayBuffer(contentDigest),
                    }),
                ],
            }),
        ];

        if (signingTime) {
            attributes.push(
                new pkijs.Attribute({
                    type: CMS_ATTRIBUTES.SIGNING_TIME,
                    values: [new asn1js.UTCTime({ valueDate: signingTime })],
                }),
            );
        }

        attributes.push(...extraAttributes);

        // DER requirement: members of a SET must be sorted by their encoded octets
        return attributes.sort((a, b) => {
            const aEncoded = Buffer.from(a.toSchema().toBER(false));
            const bEncoded = Buffer.from(b.toSchema().toBER(false));
            return aEncoded.compare(bEncoded);
        });
    }

    async buildSignedData({
        contentBuffer,
        signature,
        certChainPems,
        signatureAlgorithm = "SHA256withRSA",
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        tsaResponse = null,
        ltvData = null,
        extraAttributes = [],
        prebuiltAttributes = null,
    }) {
        if (!contentBuffer || !Buffer.isBuffer(contentBuffer)) {
            throw new ValidationError("contentBuffer must be a Buffer");
        }
        if (!signature || !Buffer.isBuffer(signature)) {
            throw new ValidationError("signature must be a Buffer");
        }
        if (!Array.isArray(certChainPems) || certChainPems.length === 0) {
            throw new ValidationError(
                "certChainPems must be a non-empty array of PEM strings",
            );
        }
        assertSupportedSignatureAlgorithm(signatureAlgorithm);
        const leafCert = CertificateUtils.fromPem(certChainPems[0]);

        const attributes =
            prebuiltAttributes ||
            this.buildAuthenticatedAttributes({
                contentBuffer,
                hashAlgorithm,
                signingTime,
                signerCert: leafCert,
                extraAttributes,
            });

        const sigAlgOid = getSignatureAlgorithmOID(signatureAlgorithm);
        const scheme = getSignatureScheme(signatureAlgorithm);

        const signerInfo = new pkijs.SignerInfo({
            version: 1,
            sid: new pkijs.IssuerAndSerialNumber({
                issuer: leafCert.issuer,
                serialNumber: leafCert.serialNumber,
            }),
            digestAlgorithm: new pkijs.AlgorithmIdentifier({
                algorithmId: getHashOID(hashAlgorithm),
            }),
            signatureAlgorithm: new pkijs.AlgorithmIdentifier({
                algorithmId: sigAlgOid,
            }),
            signature: new asn1js.OctetString({
                valueHex: BufferUtils.toArrayBuffer(signature),
            }),
            signedAttrs: new pkijs.SignedAndUnsignedAttributes({
                type: 0,
                attributes: attributes,
            }),
        });

        if (scheme === "pss") {
            signerInfo.signatureAlgorithm.algorithmParams =
                buildCMSBuilderPSSParams(hashAlgorithm);
        }

        const cmsSignedData = new pkijs.SignedData({
            version: 1,
            encapContentInfo: new pkijs.EncapsulatedContentInfo({
                eContentType: CMS_CONTENT_TYPES.DATA,
            }),
            signerInfos: [signerInfo],
            certificates: certChainPems.map((pem) =>
                CertificateUtils.fromPem(pem),
            ),
        });

        if (ltvData) {
            const crls = [];

            // Add CRLs
            if (ltvData.crls) {
                for (const crlBuffer of ltvData.crls) {
                    const crlAsn1 = asn1js.fromBER(
                        BufferUtils.toArrayBuffer(crlBuffer),
                    );
                    crls.push(
                        new pkijs.CertificateRevocationList({
                            schema: crlAsn1.result,
                        }),
                    );
                }
            }

            // Add OCSPs (as OtherRevocationInfoFormat)
            if (ltvData.ocsps) {
                for (const ocspBuffer of ltvData.ocsps) {
                    const otherRevInfo = new pkijs.OtherRevocationInfoFormat({
                        otherRevInfoFormat: OCSP_OIDS.BASIC_RESPONSE_FORMAT, // id-pkix-ocsp-basic
                        otherRevInfo: asn1js.fromBER(
                            BufferUtils.toArrayBuffer(ocspBuffer),
                        ).result,
                    });
                    crls.push(otherRevInfo);
                }
            }

            if (crls.length > 0) {
                cmsSignedData.crls = crls;
            }
        }

        if (tsaResponse) {
            signerInfo.unsignedAttrs = new pkijs.SignedAndUnsignedAttributes({
                type: 1,
                attributes: [
                    new pkijs.Attribute({
                        type: CMS_ATTRIBUTES.TIMESTAMP_TOKEN,
                        values: [
                            asn1js.fromBER(
                                BufferUtils.toArrayBuffer(tsaResponse),
                            ).result,
                        ],
                    }),
                ],
            });
        }

        const cmsContentInfo = new pkijs.ContentInfo({
            contentType: CMS_CONTENT_TYPES.SIGNED_DATA,
            content: cmsSignedData.toSchema(true),
        });

        return Buffer.from(cmsContentInfo.toSchema().toBER(false));
    }
}
