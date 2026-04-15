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

// PAdES SubFilter values per ETSI EN 319 142-1
export const PADES_SUBFILTERS = {
    BASIC: "ETSI.CAdES.detached",
    BASELINE: "ETSI.CAdES.detached",
    T_LEVEL: "ETSI.CAdES.detached",
    LT_LEVEL: "ETSI.CAdES.detached",
    LTA_LEVEL: "ETSI.CAdES.detached",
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
 * OID for id-aa-signingCertificateV2 (required for CAdES-BES)
 * RFC 5035 / ETSI EN 319 122-01
 */
export const OID_SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47";

/**
 * OID for id-aa-ets-archiveTimestampV2 (for PAdES-LTA)
 * ETSI EN 319 122-1
 */
export const OID_ARCHIVE_TIMESTAMP_V2 = "1.2.840.113549.1.9.16.2.48";

/**
 * Build ESSCertIDv2 structure for signing-certificate-v2 attribute
 * Required for CAdES-BES compliance per ETSI EN 319 122-1
 *
 * @param {pkijs.Certificate} cert - Signing certificate
 * @param {string} hashAlgorithm - Hash algorithm (default: SHA-256)
 * @returns {asn1js.Sequence} ESSCertIDv2 structure
 * @throws {Error} If SHA-1 is used (not allowed for eIDAS)
 */
export function buildESSCertIDv2(cert, hashAlgorithm = "SHA-256") {
    if (hashAlgorithm.toUpperCase() === "SHA-1" || hashAlgorithm.toUpperCase() === "SHA1") {
        throw new Error("SHA-1 is not permitted for eIDAS compliant signatures per ETSI TS 119 312");
    }

    const certDer = cert.toSchema().toBER(false);
    const certHash = crypto.createHash(hashAlgorithm.toLowerCase().replace("-", ""))
        .update(Buffer.from(certDer))
        .digest();

    // Algorithm identifier for SHA-256
    const hashAlgOid = getHashAlgorithmOID(hashAlgorithm);
    const algorithmIdentifier = new asn1js.Sequence({
        value: [
            new asn1js.ObjectIdentifier({ value: hashAlgOid }),
            new asn1js.Null(),
        ],
    });

    // IssuerSerial structure
    const issuerSerial = new asn1js.Sequence({
        value: [
            // GeneralNames containing the issuer name
            new asn1js.Sequence({
                value: [
                    new asn1js.Constructed({
                        idBlock: { tagClass: 2, tagNumber: 4 },
                        value: [cert.issuer.toSchema()],
                    }),
                ],
            }),
            // Serial number
            new asn1js.Integer({ valueHex: cert.serialNumber.valueBlock.valueHex }),
        ],
    });

    return new asn1js.Sequence({
        value: [
            algorithmIdentifier,
            new asn1js.OctetString({ valueHex: BufferUtils.toArrayBuffer(certHash) }),
            issuerSerial,
        ],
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
        type: OID_SIGNING_CERTIFICATE_V2,
        values: [signingCertV2],
    });
}

/**
 * Get hash algorithm OID
 * @param {string} hashAlgorithm - Hash algorithm name
 * @returns {string} OID string
 */
function getHashAlgorithmOID(hashAlgorithm) {
    // SHA-1 intentionally excluded — not permitted for eIDAS signatures per ETSI TS 119 312
    const oidMap = {
        "SHA-256": "2.16.840.1.101.3.4.2.1",
        "SHA-384": "2.16.840.1.101.3.4.2.2",
        "SHA-512": "2.16.840.1.101.3.4.2.3",
    };
    return oidMap[hashAlgorithm] || oidMap["SHA-256"];
}

/**
 * Validate if signature meets eIDAS PAdES-B-Baseline requirements
 *
 * PAdES-B-Baseline requires:
 * 1. CAdES-BES signature form
 * 2. signing-certificate-v2 attribute
 * 3. No unsigned attributes except timestamps
 * 4. Proper SubFilter (ETSI.CAdES.detached)
 *
 * @param {Object} options - Validation options
 * @param {string} options.subFilter - PDF SubFilter value
 * @param {boolean} options.hasSigningCertificateV2 - Has signing-certificate-v2 attr
 * @param {boolean} options.hasContentType - Has content-type attribute
 * @param {boolean} options.hasMessageDigest - Has message-digest attribute
 * @param {boolean} options.hasSigningTime - Has signing-time attribute
 * @returns {boolean} True if PAdES-B-Baseline compliant
 */
export function isPAdESBaselineCompliant(options) {
    return (
        options.subFilter === PADES_SUBFILTERS.BASIC &&
        options.hasSigningCertificateV2 === true &&
        options.hasContentType === true &&
        options.hasMessageDigest === true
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
 * Check if a signature level requires a trusted timestamp
 *
 * @param {string} level - eIDAS level
 * @returns {boolean} True if timestamp required
 */
export function requiresTimestamp(level) {
    return level === EIDAS_LEVELS.T ||
           level === EIDAS_LEVELS.LT ||
           level === EIDAS_LEVELS.LTA;
}

/**
 * Check if a signature level requires validation data (DSS)
 *
 * @param {string} level - eIDAS level
 * @returns {boolean} True if DSS required
 */
export function requiresValidationData(level) {
    return level === EIDAS_LEVELS.LT ||
           level === EIDAS_LEVELS.LTA;
}

/**
 * Check if a signature level requires archival timestamp
 *
 * @param {string} level - eIDAS level
 * @returns {boolean} True if archival timestamp required
 */
export function requiresArchivalTimestamp(level) {
    return level === EIDAS_LEVELS.LTA;
}

/**
 * Build validation data (DSS) entry for PAdES-LT/LTA
 * Per ETSI EN 319 142-1 Section 5.4
 *
 * @param {Array<Buffer>} certs - Certificate chain DER buffers
 * @param {Array<Buffer>} ocsps - OCSP responses
 * @param {Array<Buffer>} crls - CRL responses
 * @returns {Object} DSS dictionary content
 */
export function buildValidationData(certs = [], ocsps = [], crls = []) {
    return {
        certs,
        ocsps,
        crls,
    };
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

    return {
        level,
        subFilter: getPAdESSubFilter(level),
        includeTimestamp: options.includeTimestamp ?? requiresTimestamp(level),
        includeValidationData: requiresValidationData(level),
        includeArchivalTimestamp: requiresArchivalTimestamp(level),
        requireSigningCertificateV2: level !== EIDAS_LEVELS.LEGACY,
    };
}
