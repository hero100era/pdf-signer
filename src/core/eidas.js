/**
 * EU Regulation 910/2014 (eIDAS) Compliance Module
 *
 * This module provides support for PAdES (PDF Advanced Electronic Signatures)
 * compliant with EU Regulation 910/2014.
 *
 * PAdES Profiles:
 * - PAdES-B-Baseline: Basic signature with signing certificate identification
 * - PAdES-T: Adds timestamp for trusted signing time
 * - PAdES-LT: Adds validation data (certificates, OCSP/CRL responses)
 * - PAdES-LTA: Adds archival timestamp for long-term preservation
 *
 * @see ETSI EN 319 142-1
 * @see ETSI EN 319 122-1 (CAdES)
 */

import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import crypto from "crypto";
import { BufferUtils } from "../utils/BufferUtils.js";
import { CMS_ATTRIBUTES } from "./oids.js";
import { getHashOID, normalizeHashName } from "./algorithms.js";
import { ValidationError } from "../utils/Errors.js";

// PAdES SubFilter value per ETSI EN 319 142-1
export const PADES_SUBFILTERS = {
  BASIC: "ETSI.CAdES.detached",
};

// Legacy Adobe SubFilter (not eIDAS compliant but widely supported)
export const LEGACY_SUBFILTER = "adbe.pkcs7.detached";

/**
 * eIDAS compliance levels
 */
export const EIDAS_LEVELS = {
  /** Not eIDAS compliant - legacy Adobe PPKLite */
  LEGACY: "legacy",
  /** PAdES-B-Baseline - basic CAdES-BES signature */
  BASELINE: "baseline",
  /** PAdES-T - includes trusted timestamp */
  T: "t-level",
  /** PAdES-LT - includes validation data (DSS) */
  LT: "lt-level",
  /** PAdES-LTA - includes archival timestamp */
  LTA: "lta-level",
};

/**
 * Build ESSCertIDv2 structure for signing-certificate-v2 attribute
 * Required for CAdES-BES compliance per ETSI EN 319 122-1 / RFC 5035
 *
 * @param {pkijs.Certificate} cert - Signing certificate
 * @param {string} hashAlgorithm - Hash algorithm (default: SHA-256)
 * @returns {asn1js.Sequence} ESSCertIDv2 structure
 * @throws {ValidationError} If SHA-1 is used (not allowed for eIDAS)
 */
export function buildESSCertIDv2(cert, hashAlgorithm = "SHA-256") {
  const normalizedHash = normalizeHashName(hashAlgorithm);
  if (normalizedHash === "sha1") {
    throw new ValidationError(
      "SHA-1 is not permitted for eIDAS compliant signatures per ETSI TS 119 312",
    );
  }

  const certDer = cert.toSchema().toBER(false);
  const certHash = crypto.createHash(normalizedHash).update(Buffer.from(certDer)).digest();

  // IssuerSerial structure
  // GeneralName.directoryName is [4] EXPLICIT Name (CONTEXT-SPECIFIC tagClass = 3)
  const issuerSerial = new asn1js.Sequence({
    value: [
      // GeneralNames containing the issuer name
      new asn1js.Sequence({
        value: [
          new asn1js.Constructed({
            idBlock: { tagClass: 3, tagNumber: 4 },
            value: [cert.issuer.toSchema()],
          }),
        ],
      }),
      // Serial number
      new asn1js.Integer({
        valueHex: cert.serialNumber.valueBlock.valueHex,
      }),
    ],
  });

  const sequenceValues = [];

  // Per RFC 5035 §4 / DER X.690 §11.5, hashAlgorithm defaults to id-sha256 and MUST be omitted when SHA-256
  if (normalizedHash !== "sha256") {
    const hashAlgOid = getHashOID(hashAlgorithm);
    sequenceValues.push(
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: hashAlgOid }), new asn1js.Null()],
      }),
    );
  }

  sequenceValues.push(
    new asn1js.OctetString({
      valueHex: BufferUtils.toArrayBuffer(certHash),
    }),
    issuerSerial,
  );

  return new asn1js.Sequence({
    value: sequenceValues,
  });
}

/**
 * Build SigningCertificateV2 attribute (id-aa-signingCertificateV2)
 * Required for CAdES-BES compliance per ETSI EN 319 122-1
 *
 * SigningCertificateV2 ::= SEQUENCE {
 *   certs SEQUENCE OF ESSCertIDv2,
 *   policies SEQUENCE OF PolicyInformation OPTIONAL
 * }
 *
 * @param {pkijs.Certificate} cert - Signing certificate
 * @param {string} hashAlgorithm - Hash algorithm (default: SHA-256)
 * @returns {pkijs.Attribute} SigningCertificateV2 attribute
 */
export function buildSigningCertificateV2Attribute(cert, hashAlgorithm = "SHA-256") {
  const essCertId = buildESSCertIDv2(cert, hashAlgorithm);

  const signingCertV2 = new asn1js.Sequence({
    value: [
      // certs: SEQUENCE OF ESSCertIDv2
      new asn1js.Sequence({
        value: [essCertId],
      }),
    ],
  });

  return new pkijs.Attribute({
    type: CMS_ATTRIBUTES.SIGNING_CERTIFICATE_V2,
    values: [signingCertV2],
  });
}

/**
 * Validate if signature meets eIDAS PAdES-B-Baseline requirements
 *
 * PAdES-B-Baseline requires:
 * 1. CAdES-BES signature form
 * 2. signing-certificate-v2 attribute (matching signer cert digest)
 * 3. No unsigned attributes except timestamps
 * 4. Proper SubFilter (ETSI.CAdES.detached)
 *
 * @param {Object} options - Validation options
 * @param {string} options.subFilter - PDF SubFilter value
 * @param {boolean} options.hasSigningCertificateV2 - Has valid signing-certificate-v2 attr
 * @param {boolean} options.hasContentType - Has content-type attribute
 * @param {boolean} options.hasMessageDigest - Has message-digest attribute
 * @param {boolean} [options.hasDisallowedUnsignedAttrs=false] - Has non-timestamp unsigned attributes
 * @returns {boolean} True if PAdES-B-Baseline compliant
 */
export function isPAdESBaselineCompliant(options) {
  return (
    options.subFilter === PADES_SUBFILTERS.BASIC &&
    options.hasSigningCertificateV2 === true &&
    options.hasContentType === true &&
    options.hasMessageDigest === true &&
    options.hasDisallowedUnsignedAttrs !== true
  );
}

/**
 * Get the appropriate SubFilter for the desired eIDAS level
 *
 * @param {string} level - eIDAS level from EIDAS_LEVELS
 * @returns {string} PDF SubFilter value
 */
export function getPAdESSubFilter(level = EIDAS_LEVELS.BASELINE) {
  if (level === EIDAS_LEVELS.LEGACY) {
    return LEGACY_SUBFILTER;
  }
  return PADES_SUBFILTERS.BASIC;
}

/**
 * Create signature parameters for eIDAS compliance
 *
 * @param {Object} options - Options
 * @param {string} options.level - eIDAS compliance level
 * @param {boolean} options.includeTimestamp - Whether to include timestamp
 * @returns {Object} Signature parameters
 */
export function createEIDASParameters(options = {}) {
  const level = options.level || EIDAS_LEVELS.BASELINE;
  const needsTimestamp =
    level === EIDAS_LEVELS.T || level === EIDAS_LEVELS.LT || level === EIDAS_LEVELS.LTA;
  const needsValidationData = level === EIDAS_LEVELS.LT || level === EIDAS_LEVELS.LTA;

  return {
    level,
    subFilter: getPAdESSubFilter(level),
    includeTimestamp: options.includeTimestamp ?? needsTimestamp,
    includeValidationData: needsValidationData,
    includeArchivalTimestamp: level === EIDAS_LEVELS.LTA,
    requireSigningCertificateV2: level !== EIDAS_LEVELS.LEGACY,
  };
}
