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
import { CryptoError, ValidationError } from "../utils/Errors.js";
import { buildCMSBuilderPSSParams } from "./PSSParams.js";

/**
 * Encode a CMS SigningTime value per RFC 5652 §11.3.1:
 * UTCTime for years 1950–2049, GeneralizedTime for years >= 2050.
 */
function encodeSigningTime(date) {
  const year = date.getUTCFullYear();
  if (year >= 1950 && year <= 2049) {
    return new asn1js.UTCTime({ valueDate: date });
  }
  return new asn1js.GeneralizedTime({ valueDate: date });
}

/**
 * Unwrap a BasicOCSPResponse ASN.1 schema from either a full OCSPResponse
 * or an already-unwrapped BasicOCSPResponse buffer.
 */
function parseBasicOcspSchema(ocspBuffer) {
  const parsed = asn1js.fromBER(BufferUtils.toArrayBuffer(ocspBuffer));
  if (parsed.offset === -1) {
    throw new CryptoError("Failed to parse OCSP response ASN.1", "cms_ltv");
  }
  try {
    const ocspRes = new pkijs.OCSPResponse({ schema: parsed.result });
    if (ocspRes.responseBytes?.response?.valueBlock?.valueHex) {
      const inner = asn1js.fromBER(ocspRes.responseBytes.response.valueBlock.valueHex);
      if (inner.offset !== -1) {
        return inner.result;
      }
    }
  } catch {
    // Already a BasicOCSPResponse or raw ASN.1 schema
  }
  return parsed.result;
}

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
   * @param {Date|null} [opts.signingTime]
   * @param {pkijs.Certificate} [opts.signerCert]
   * @param {pkijs.Attribute[]} [opts.extraAttributes] - caller-supplied attributes
   *   (e.g. signing-certificate-v2). Always included, never filtered.
   */
  buildAuthenticatedAttributesBytes({
    contentBuffer,
    hashAlgorithm = "SHA-256",
    signingTime = null,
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
   * @param {Date|null} [opts.signingTime]
   * @param {pkijs.Certificate} [opts.signerCert]
   * @param {pkijs.Attribute[]} [opts.extraAttributes]
   * @returns {{ bytes: Buffer, attributes: pkijs.Attribute[] }}
   */
  buildAuthenticatedAttributesWithBytes({
    contentBuffer,
    hashAlgorithm = "SHA-256",
    signingTime = null,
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
    signingTime = null,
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
          values: [encodeSigningTime(signingTime)],
        }),
      );
    }

    attributes.push(...extraAttributes);

    // DER requirement: members of a SET must be sorted by their encoded octets
    const encoded = attributes.map((attr) => ({
      attr,
      der: Buffer.from(attr.toSchema().toBER(false)),
    }));
    encoded.sort((a, b) => a.der.compare(b.der));
    return encoded.map((entry) => entry.attr);
  }

  async buildSignedData({
    contentBuffer,
    signature,
    certChainPems,
    signatureAlgorithm = "SHA256withRSA",
    hashAlgorithm = "SHA-256",
    signingTime = null,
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
      throw new ValidationError("certChainPems must be a non-empty array of PEM strings");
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

    const digestAlgorithm = new pkijs.AlgorithmIdentifier({
      algorithmId: getHashOID(hashAlgorithm),
    });

    const signerInfo = new pkijs.SignerInfo({
      version: 1,
      sid: new pkijs.IssuerAndSerialNumber({
        issuer: leafCert.issuer,
        serialNumber: leafCert.serialNumber,
      }),
      digestAlgorithm,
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
      signerInfo.signatureAlgorithm.algorithmParams = buildCMSBuilderPSSParams(hashAlgorithm);
    }

    const cmsSignedData = new pkijs.SignedData({
      version: 1,
      digestAlgorithms: [digestAlgorithm],
      encapContentInfo: new pkijs.EncapsulatedContentInfo({
        eContentType: CMS_CONTENT_TYPES.DATA,
      }),
      signerInfos: [signerInfo],
      certificates: certChainPems.map((pem) => CertificateUtils.fromPem(pem)),
    });

    if (ltvData) {
      const crls = [];
      let hasOtherRevInfo = false;

      // Add CRLs
      if (ltvData.crls) {
        for (const crlBuffer of ltvData.crls) {
          const crlAsn1 = asn1js.fromBER(BufferUtils.toArrayBuffer(crlBuffer));
          if (crlAsn1.offset === -1) {
            throw new CryptoError("Failed to parse CRL ASN.1 for CMS embedding", "cms_ltv");
          }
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
            otherRevInfo: parseBasicOcspSchema(ocspBuffer),
          });
          crls.push(otherRevInfo);
          hasOtherRevInfo = true;
        }
      }

      if (crls.length > 0) {
        cmsSignedData.crls = crls;
        // RFC 5652 §5.1: SignedData.version MUST be 5 when crls contains OtherRevocationInfoFormat
        if (hasOtherRevInfo) {
          cmsSignedData.version = 5;
        }
      }
    }

    if (tsaResponse) {
      const tsaAsn1 = asn1js.fromBER(BufferUtils.toArrayBuffer(tsaResponse));
      if (tsaAsn1.offset === -1) {
        throw new CryptoError("Failed to parse TSA response ASN.1 for CMS embedding", "cms_tsa");
      }
      signerInfo.unsignedAttrs = new pkijs.SignedAndUnsignedAttributes({
        type: 1,
        attributes: [
          new pkijs.Attribute({
            type: CMS_ATTRIBUTES.TIMESTAMP_TOKEN,
            values: [tsaAsn1.result],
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
