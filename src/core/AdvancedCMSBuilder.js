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
} from "./algorithms.js";
import {
    CMS_CONTENT_TYPES,
    CMS_ATTRIBUTES,
    OCSP_OIDS,
    SIGNATURE_ALGORITHMS,
} from "./oids.js";
import {
    buildSigningCertificateV2Attribute,
    EIDAS_LEVELS,
} from "./eidas.js";

/**
 * Builds CMS SignedData using pkijs
 */
export class AdvancedCMSBuilder {
    buildAuthenticatedAttributesBytes({
        contentBuffer,
        hashAlgorithm = "SHA-256",
        signingTime = new Date(),
        signerCert = null,
        eidasLevel = EIDAS_LEVELS.BASELINE,
    }) {
        const attributes = this.buildAuthenticatedAttributes({
            contentBuffer,
            hashAlgorithm,
            signingTime,
            signerCert,
            eidasLevel,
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
        eidasLevel = EIDAS_LEVELS.BASELINE,
    }) {
        const hashAlgName = hashAlgorithm.toLowerCase().replace("-", "");
        if (hashAlgName === "sha1" && eidasLevel !== EIDAS_LEVELS.LEGACY) {
            throw new Error(`SHA-1 is not permitted for eIDAS ${eidasLevel} signatures. Use SHA-256 or higher.`);
        }

        const contentDigest = crypto
            .createHash(hashAlgName)
            .update(contentBuffer)
            .digest();

        const attributes = [
            new pkijs.Attribute({
                type: CMS_ATTRIBUTES.CONTENT_TYPE,
                values: [new asn1js.ObjectIdentifier({ value: CMS_CONTENT_TYPES.DATA })],
            }),
            new pkijs.Attribute({
                type: CMS_ATTRIBUTES.MESSAGE_DIGEST,
                values: [new asn1js.OctetString({ valueHex: BufferUtils.toArrayBuffer(contentDigest) })],
            }),
        ];

        // signing-time attribute is OPTIONAL for CAdES-BES per ETSI EN 319 122-1
        // but recommended for general use
        if (signingTime) {
            attributes.push(new pkijs.Attribute({
                type: CMS_ATTRIBUTES.SIGNING_TIME,
                values: [new asn1js.UTCTime({ valueDate: signingTime })],
            }));
        }

        // signing-certificate-v2 is REQUIRED for CAdES-BES/PAdES-B-Baseline
        // per ETSI EN 319 122-1 Section 5.2.2
        if (signerCert && eidasLevel !== EIDAS_LEVELS.LEGACY) {
            const signingCertAttr = buildSigningCertificateV2Attribute(signerCert, hashAlgorithm);
            attributes.push(signingCertAttr);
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
        ltvData = null,
        eidasLevel = EIDAS_LEVELS.BASELINE,
    }) {
        assertSupportedSignatureAlgorithm(signatureAlgorithm);
        const leafCert = CertificateUtils.fromPem(certChainPems[0]);

        const attributes = this.buildAuthenticatedAttributes({
            contentBuffer,
            hashAlgorithm,
            signingTime,
            signerCert: leafCert,
            eidasLevel,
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
            signature: new asn1js.OctetString({ valueHex: BufferUtils.toArrayBuffer(signature) }),
            signedAttrs: new pkijs.SignedAndUnsignedAttributes({
                type: 0,
                attributes: attributes
            }),
        });

        if (scheme === "pss") {
            signerInfo.signatureAlgorithm.algorithmParams = this._buildPSSParams(hashAlgorithm);
        }

        const cmsSignedData = new pkijs.SignedData({
            version: 1,
            encapContentInfo: new pkijs.EncapsulatedContentInfo({
                eContentType: CMS_CONTENT_TYPES.DATA,
            }),
            signerInfos: [signerInfo],
            certificates: certChainPems.map(pem => CertificateUtils.fromPem(pem)),
        });

        if (ltvData) {
            const crls = [];
            
            // Add CRLs
            if (ltvData.crls) {
                for (const crlBuffer of ltvData.crls) {
                    const crlAsn1 = asn1js.fromBER(BufferUtils.toArrayBuffer(crlBuffer));
                    crls.push(new pkijs.CertificateRevocationList({ schema: crlAsn1.result }));
                }
            }

            // Add OCSPs (as OtherRevocationInfoFormat)
            if (ltvData.ocsps) {
                for (const ocspBuffer of ltvData.ocsps) {
                    const otherRevInfo = new pkijs.OtherRevocationInfoFormat({
                        otherRevInfoFormat: OCSP_OIDS.BASIC_RESPONSE_FORMAT, // id-pkix-ocsp-basic
                        otherRevInfo: asn1js.fromBER(BufferUtils.toArrayBuffer(ocspBuffer)).result,
                    });
                    crls.push(otherRevInfo);
                }
            }
            
            if (crls.length > 0) {
                cmsSignedData.crls = crls;
            }
        }

        if (tsaResponse) {
            const signerInfo = cmsSignedData.signerInfos[0];
            signerInfo.unsignedAttrs = new pkijs.SignedAndUnsignedAttributes({
                type: 1,
                attributes: [
                    new pkijs.Attribute({
                        type: CMS_ATTRIBUTES.TIMESTAMP_TOKEN,
                        values: [asn1js.fromBER(BufferUtils.toArrayBuffer(tsaResponse)).result],
                    })
                ]
            });
        }

        const cmsContentInfo = new pkijs.ContentInfo({
            contentType: CMS_CONTENT_TYPES.SIGNED_DATA,
            content: cmsSignedData.toSchema(true),
        });

        return Buffer.from(cmsContentInfo.toSchema().toBER(false));
    }

    _buildPSSParams(hashAlgorithm) {
        const hashOID = getHashOID(hashAlgorithm);
        
        // MGF1 with the same hash algorithm
        const mgf1Params = new pkijs.AlgorithmIdentifier({
            algorithmId: hashOID,
            algorithmParams: new asn1js.Null(),
        });

        const params = new pkijs.RSASSAPSSParams({
            hashAlgorithm: new pkijs.AlgorithmIdentifier({
                algorithmId: hashOID,
                algorithmParams: new asn1js.Null(),
            }),
            maskGenAlgorithm: new pkijs.AlgorithmIdentifier({
                algorithmId: SIGNATURE_ALGORITHMS.MGF1,
                algorithmParams: mgf1Params.toSchema(),
            }),
            saltLength: hashAlgorithm === "SHA-512" ? 64 : (hashAlgorithm === "SHA-384" ? 48 : 32),
            trailerField: 1,
        });

        return params.toSchema();
    }
}
