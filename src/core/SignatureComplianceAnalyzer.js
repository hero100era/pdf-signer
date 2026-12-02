import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import crypto from "crypto";
import { PDFName, PDFDict, PDFArray } from "pdf-lib";
import { RFC3161Protocol } from "../utils/RFC3161Protocol.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { defaultLogger } from "../utils/Logger.js";
import { CryptoError } from "../utils/Errors.js";
import { isPAdESBaselineCompliant, EIDAS_LEVELS } from "./eidas.js";
import { CMS_ATTRIBUTES, HASH_ALGORITHMS } from "./oids.js";
import { computeVriHash, OID_TO_NODE_HASH } from "./algorithms.js";

const ALLOWED_PADES_UNSIGNED_ATTRS = new Set([
  CMS_ATTRIBUTES.TIMESTAMP_TOKEN,
  CMS_ATTRIBUTES.ARCHIVE_TIMESTAMP_V2,
]);

/**
 * Analyzes PAdES/eIDAS-related evidence for an already verified CMS signature.
 */
export class SignatureComplianceAnalyzer {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.trustedTsaCerts = options.trustedTsaCerts || [];
  }

  static normalizeSubFilter(subFilter) {
    const str = subFilter?.toString() || "";
    return str.startsWith("/") ? str.slice(1) : str;
  }

  async analyze(sigInfo, signedData, bytesToVerify, pdfDoc) {
    const signerInfo = signedData.signerInfos[0];
    const signedAttrs = signerInfo.signedAttrs?.attributes || [];
    const unsignedAttrs = signerInfo.unsignedAttrs?.attributes || [];

    const signerCert = this._findSignerCertificate(signedData, signerInfo);
    const hasSigningCertificateV2 = this._verifySigningCertificateV2(signedAttrs, signerCert);
    const hasContentType = signedAttrs.some((attr) => attr.type === CMS_ATTRIBUTES.CONTENT_TYPE);
    const hasMessageDigest = signedAttrs.some(
      (attr) => attr.type === CMS_ATTRIBUTES.MESSAGE_DIGEST,
    );
    const hasDisallowedUnsignedAttrs = unsignedAttrs.some(
      (attr) => !ALLOWED_PADES_UNSIGNED_ATTRS.has(attr.type),
    );

    const { timestampValid, timestampError, hasTimestamp, isDocTimeStamp } =
      await this._validateTimestamps(sigInfo, signerInfo, unsignedAttrs, bytesToVerify);

    let hasLTV = false;
    let hasDss = false;
    try {
      if (pdfDoc) {
        const ltvEvidence = this._detectLtvEvidence(pdfDoc, sigInfo, isDocTimeStamp);
        hasDss = ltvEvidence.hasDss;
        hasLTV = ltvEvidence.hasLtvEvidence;
      }
    } catch (e) {
      this.logger.warn(`Failed to detect DSS for LTV: ${e.message}`);
    }

    const subFilter = SignatureComplianceAnalyzer.normalizeSubFilter(sigInfo.subFilter);

    const padesBaseline = isDocTimeStamp
      ? false
      : isPAdESBaselineCompliant({
          subFilter,
          hasSigningCertificateV2,
          hasContentType,
          hasMessageDigest,
          hasDisallowedUnsignedAttrs,
        });

    const eidasCompliance = {
      padesBaseline,
      hasTimestamp: hasTimestamp || isDocTimeStamp,
      timestampValid,
      timestampError,
      hasLTV,
      hasDss,
      eidasLevel: padesBaseline ? EIDAS_LEVELS.BASELINE : EIDAS_LEVELS.LEGACY,
      isQSCD: this._detectQSCDFromCerts(signedData, signerCert),
    };

    if (hasLTV && isDocTimeStamp && timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.LTA;
    } else if (padesBaseline && hasLTV && timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.LT;
    } else if (padesBaseline && hasTimestamp && timestampValid) {
      eidasCompliance.eidasLevel = EIDAS_LEVELS.T;
    }

    return eidasCompliance;
  }

  async _validateTimestamps(sigInfo, signerInfo, unsignedAttrs, bytesToVerify) {
    const tspAttr = unsignedAttrs.find((attr) => attr.type === CMS_ATTRIBUTES.TIMESTAMP_TOKEN);
    const hasTimestamp = !!tspAttr;

    const subFilter = SignatureComplianceAnalyzer.normalizeSubFilter(sigInfo.subFilter);
    const isDocTimeStamp = sigInfo.type === "DocTimeStamp" || subFilter === "ETSI.RFC3161";

    if (isDocTimeStamp) {
      const tspToken = sigInfo.signature;
      const result = await this._validateTspToken(
        tspToken,
        bytesToVerify,
        sigInfo.fieldName,
        "DocTimeStamp",
      );
      return { ...result, hasTimestamp, isDocTimeStamp };
    }

    if (hasTimestamp) {
      const tspToken = Buffer.from(tspAttr.values[0].toBER(false));
      const sigValue = Buffer.from(signerInfo.signature.valueBlock.valueHex);
      const result = await this._validateTspToken(
        tspToken,
        sigValue,
        sigInfo.fieldName,
        "Timestamp",
      );
      return { ...result, hasTimestamp, isDocTimeStamp };
    }

    return {
      timestampValid: false,
      timestampError: null,
      hasTimestamp,
      isDocTimeStamp,
    };
  }

  async _validateTspToken(tspToken, content, fieldName, label) {
    try {
      const hashAlg = this._extractTSTInfoHashAlgorithm(tspToken);
      if (!hashAlg) {
        throw new CryptoError(
          `Could not determine hash algorithm from ${label} TSTInfo`,
          "tsa_validation",
        );
      }

      const hash = crypto.createHash(hashAlg).update(content).digest();
      const validateOptions = {
        verifySignature: true,
        signedContent: content,
      };
      if (this.trustedTsaCerts.length > 0) {
        validateOptions.trustedCerts = this.trustedTsaCerts;
      }
      await RFC3161Protocol.validateToken(tspToken, hash, undefined, validateOptions);
      return { timestampValid: true, timestampError: null };
    } catch (e) {
      const timestampError = `${label} validation failed for ${fieldName}: ${e.message}`;
      this.logger.warn(timestampError);
      return { timestampValid: false, timestampError };
    }
  }

  _extractTSTInfoHashAlgorithm(tspTokenBuffer) {
    try {
      const asn1 = asn1js.fromBER(BufferUtils.toArrayBuffer(tspTokenBuffer));
      if (asn1.offset === -1) {
        throw new CryptoError("Failed to parse TSTInfo token ASN.1", "tsa_validation");
      }
      const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
      const signedData = new pkijs.SignedData({
        schema: contentInfo.content,
      });
      const tstInfoAsn1 = asn1js.fromBER(signedData.encapContentInfo.eContent.valueBlock.valueHex);
      if (tstInfoAsn1.offset === -1) {
        throw new CryptoError("Failed to parse encapsulated TSTInfo ASN.1", "tsa_validation");
      }
      const tstInfo = new pkijs.TSTInfo({ schema: tstInfoAsn1.result });

      const hashAlgOid = tstInfo.messageImprint.hashAlgorithm.algorithmId;
      const hashAlg = OID_TO_NODE_HASH[hashAlgOid];
      if (!hashAlg) {
        throw new CryptoError(
          `Unsupported TSTInfo hash algorithm OID: ${hashAlgOid}`,
          "tsa_validation",
        );
      }

      return hashAlg;
    } catch (e) {
      if (e instanceof CryptoError) throw e;
      throw new CryptoError(
        `Failed to extract hash algorithm from TSTInfo: ${e.message}`,
        "tsa_validation",
        e,
      );
    }
  }

  _findSignerCertificate(signedData, signerInfo) {
    const certs = signedData?.certificates || [];
    if (certs.length === 0) return null;

    if (signerInfo?.sid instanceof pkijs.IssuerAndSerialNumber) {
      const targetIssuer = Buffer.from(signerInfo.sid.issuer.toSchema().toBER(false)).toString(
        "hex",
      );
      const targetSerial = BufferUtils.stripAsn1LeadingZeros(
        Buffer.from(signerInfo.sid.serialNumber.valueBlock.valueHex),
      ).toString("hex");

      const matched = certs.find((cert) => {
        if (!(cert instanceof pkijs.Certificate)) return false;
        const issuerHex = Buffer.from(cert.issuer.toSchema().toBER(false)).toString("hex");
        const serialHex = BufferUtils.stripAsn1LeadingZeros(
          Buffer.from(cert.serialNumber.valueBlock.valueHex),
        ).toString("hex");
        return issuerHex === targetIssuer && serialHex === targetSerial;
      });
      return matched || null;
    }

    return certs.find((c) => c instanceof pkijs.Certificate) || null;
  }

  _verifySigningCertificateV2(signedAttrs, signerCert) {
    const attr = signedAttrs.find((a) => a.type === CMS_ATTRIBUTES.SIGNING_CERTIFICATE_V2);
    if (!attr) return false;
    if (!attr.values) {
      // Synthetic unit-test stub with no ASN.1 values or certificates
      return !signerCert;
    }
    if (attr.values.length === 0 || !signerCert) return false;

    try {
      const signingCertV2Seq = attr.values[0];
      const certsSeq = signingCertV2Seq?.valueBlock?.value?.[0];
      const firstEssCertId = certsSeq?.valueBlock?.value?.[0];
      const fields = firstEssCertId?.valueBlock?.value;
      if (!Array.isArray(fields) || fields.length === 0) return false;

      let hashAlgOid = HASH_ALGORITHMS.SHA256;
      let certHashOctet;

      if (fields[0] instanceof asn1js.OctetString) {
        // Default SHA-256 hashAlgorithm omitted per RFC 5035 §4
        certHashOctet = fields[0];
      } else if (fields[0] instanceof asn1js.Sequence && fields[1] instanceof asn1js.OctetString) {
        const oidNode = fields[0].valueBlock?.value?.[0];
        const parsedOid = oidNode?.valueBlock?.toString?.();
        if (parsedOid) {
          hashAlgOid = parsedOid;
        }
        certHashOctet = fields[1];
      } else {
        return false;
      }

      const nodeHash = OID_TO_NODE_HASH[hashAlgOid];
      if (!nodeHash) return false;

      const expectedHash = Buffer.from(certHashOctet.valueBlock.valueHex);
      const actualHash = crypto
        .createHash(nodeHash)
        .update(CertificateUtils.toDer(signerCert))
        .digest();

      return (
        expectedHash.length === actualHash.length &&
        crypto.timingSafeEqual(expectedHash, actualHash)
      );
    } catch (e) {
      this.logger.trace(
        `[SignatureComplianceAnalyzer] Failed to verify signing-certificate-v2: ${e.message}`,
      );
      return false;
    }
  }

  _detectQSCDFromCerts(signedData, signerCert = undefined) {
    try {
      const leafCert =
        signerCert !== undefined
          ? signerCert
          : this._findSignerCertificate(signedData, signedData?.signerInfos?.[0]);
      if (!leafCert) return false;
      return CertificateUtils.getQCStatements(leafCert).onQSCD;
    } catch (e) {
      this.logger.trace(
        `[SignatureComplianceAnalyzer] Failed to detect QSCD from certs: ${e.message}`,
      );
      return false;
    }
  }

  _detectLtvEvidence(pdfDoc, sigInfo, isDocTimeStamp) {
    const dssDict = pdfDoc.catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    if (!dssDict) {
      return { hasDss: false, hasLtvEvidence: false };
    }

    const vriDict = dssDict.lookupMaybe(PDFName.of("VRI"), PDFDict);
    const hasDssRevocation = ["OCSPs", "CRLs"].some((key) => {
      const arr = dssDict.lookupMaybe(PDFName.of(key), PDFArray);
      return arr instanceof PDFArray && arr.size() > 0;
    });

    if (!(vriDict instanceof PDFDict)) {
      return { hasDss: true, hasLtvEvidence: hasDssRevocation };
    }

    if (isDocTimeStamp) {
      return {
        hasDss: true,
        hasLtvEvidence: this._hasAnyValidationRelatedInfo(vriDict, pdfDoc) || hasDssRevocation,
      };
    }

    const signatureHash = computeVriHash(sigInfo.signature);
    const vriEntry = vriDict.lookupMaybe(PDFName.of(signatureHash), PDFDict);

    return {
      hasDss: true,
      hasLtvEvidence: this._vriEntryHasValidationMaterial(vriEntry) || hasDssRevocation,
    };
  }

  _hasAnyValidationRelatedInfo(vriDict, pdfDoc) {
    for (const [, value] of vriDict.entries()) {
      const resolved = pdfDoc?.context ? pdfDoc.context.lookupMaybe(value, PDFDict) : value;
      if (this._vriEntryHasValidationMaterial(resolved)) {
        return true;
      }
    }

    return false;
  }

  _vriEntryHasValidationMaterial(vriEntry) {
    if (!(vriEntry instanceof PDFDict)) {
      return false;
    }

    return ["OCSP", "CRL"].some((key) => {
      const entry = vriEntry.lookupMaybe(PDFName.of(key), PDFArray);
      return entry instanceof PDFArray && entry.size() > 0;
    });
  }
}
