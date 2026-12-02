/**
 * Standard OIDs used in PDF signing, certificates, and CMS structures
 *
 * Centralized registry for all Object Identifiers used throughout the codebase.
 * This provides a single source of truth and makes the code more maintainable.
 *
 * @see RFC 3279 - Algorithms and Identifiers for PKIX
 * @see RFC 3161 - Internet X.509 PKI Time-Stamp Protocol
 * @see RFC 5652 - Cryptographic Message Syntax (CMS)
 * @see ETSI EN 319 122-1 - PAdES/CAdES standards
 */

// ============================================================================
// CMS/PKCS#7 Content Types
// ============================================================================
export const CMS_CONTENT_TYPES = {
  /** id-data - Data content type */
  DATA: "1.2.840.113549.1.7.1",
  /** id-signedData - Signed data content type */
  SIGNED_DATA: "1.2.840.113549.1.7.2",
};

// ============================================================================
// Hash Algorithm OIDs
// ============================================================================
export const HASH_ALGORITHMS = {
  /** SHA-1 (deprecated for signatures, still used in some legacy contexts) */
  SHA1: "1.3.14.3.2.26",
  /** SHA-256 */
  SHA256: "2.16.840.1.101.3.4.2.1",
  /** SHA-384 */
  SHA384: "2.16.840.1.101.3.4.2.2",
  /** SHA-512 */
  SHA512: "2.16.840.1.101.3.4.2.3",
};

// ============================================================================
// Signature Algorithm OIDs
// ============================================================================
export const SIGNATURE_ALGORITHMS = {
  // RSA PKCS#1 v1.5
  SHA256_WITH_RSA: "1.2.840.113549.1.1.11",
  SHA384_WITH_RSA: "1.2.840.113549.1.1.12",
  SHA512_WITH_RSA: "1.2.840.113549.1.1.13",

  // ECDSA
  SHA256_WITH_ECDSA: "1.2.840.10045.4.3.2",
  SHA384_WITH_ECDSA: "1.2.840.10045.4.3.3",
  SHA512_WITH_ECDSA: "1.2.840.10045.4.3.4",

  // RSA-PSS
  RSASSA_PSS: "1.2.840.113549.1.1.10",
  MGF1: "1.2.840.113549.1.1.8",
};

// ============================================================================
// CMS Attribute OIDs
// ============================================================================
export const CMS_ATTRIBUTES = {
  /** id-contentType - Content type attribute */
  CONTENT_TYPE: "1.2.840.113549.1.9.3",
  /** id-messageDigest - Message digest attribute */
  MESSAGE_DIGEST: "1.2.840.113549.1.9.4",
  /** id-signingTime - Signing time attribute */
  SIGNING_TIME: "1.2.840.113549.1.9.5",
  /** id-aa-signingCertificateV2 - Signing certificate v2 (CAdES-BES requirement) */
  SIGNING_CERTIFICATE_V2: "1.2.840.113549.1.9.16.2.47",
  /** id-aa-timeStampToken - Timestamp token attribute */
  TIMESTAMP_TOKEN: "1.2.840.113549.1.9.16.2.14",
  /** id-aa-ets-archiveTimestampV2 - Archive timestamp v2 (PAdES-LTA) */
  ARCHIVE_TIMESTAMP_V2: "1.2.840.113549.1.9.16.2.48",
};

// ============================================================================
// TSTInfo Content Type OIDs
// ============================================================================
export const TST_CONTENT_TYPES = {
  /** id-ct-TSTInfo - Timestamp token info content type */
  TST_INFO: "1.2.840.113549.1.9.16.1.4",
};

// ============================================================================
// Certificate Extension OIDs
// ============================================================================
export const CERTIFICATE_EXTENSIONS = {
  /** Basic Constraints extension */
  BASIC_CONSTRAINTS: "2.5.29.19",
  /** Key Usage extension */
  KEY_USAGE: "2.5.29.15",
  /** Authority Information Access extension */
  AUTHORITY_INFO_ACCESS: "1.3.6.1.5.5.7.1.1",
  /** QC Statements extension (eIDAS) */
  QC_STATEMENTS: "1.3.6.1.5.5.7.1.3",
  /** Extended Key Usage extension */
  EXTENDED_KEY_USAGE: "2.5.29.37",
  /** Certificate Policies extension */
  CERTIFICATE_POLICIES: "2.5.29.32",
  /** CRL Distribution Points */
  CRL_DISTRIBUTION_POINTS: "2.5.29.31",
  /** Delta CRL Indicator */
  DELTA_CRL_INDICATOR: "2.5.29.27",
  /** Issuing Distribution Point */
  ISSUING_DISTRIBUTION_POINT: "2.5.29.28",
};

// ============================================================================
// Certificate Attribute OIDs (X.500 Distinguished Names)
// ============================================================================
export const CERTIFICATE_ATTRIBUTES = {
  /** Common Name (CN) */
  COMMON_NAME: "2.5.4.3",
  /** Organization (O) */
  ORGANIZATION: "2.5.4.10",
  /** Organizational Unit (OU) */
  ORGANIZATIONAL_UNIT: "2.5.4.11",
  /** Country (C) */
  COUNTRY: "2.5.4.6",
  /** Email Address (legacy, in subject) */
  EMAIL: "1.2.840.113549.1.9.1",
};

// ============================================================================
// Extended Key Usage OIDs
// ============================================================================
export const EXTENDED_KEY_USAGES = {
  /** id-kp-timeStamping - RFC 3161 TSA signing */
  TIME_STAMPING: "1.3.6.1.5.5.7.3.8",
  /** id-kp-OCSPSigning - Delegated OCSP responder signing */
  OCSP_SIGNING: "1.3.6.1.5.5.7.3.9",
  /** id-kp-documentSigning - Document signing (general) */
  DOCUMENT_SIGNING: "1.3.6.1.5.5.7.3.36",
  /** id-kp-pdfSigning - PDF signing (Adobe-specific) */
  PDF_SIGNING: "1.2.840.113583.1.1.5",
};

// ============================================================================
// eIDAS Certificate Policy OIDs (ETSI TS 119 411-2)
// ============================================================================
// arc 0.4.0.194112.1.X:
//   .0 = QCP-n   (natural person)
//   .1 = QCP-n-qscd (natural + SSCD)
//   .2 = QCP-l   (legal person)
//   .3 = QCP-l-qscd (legal + SSCD)
export const EIDAS_POLICY_OIDS = {
  /** QCP-l — Qualified certificate for legal persons */
  QCP_LEGAL: "0.4.0.194112.1.2",
  /** QCP-l-qscd — Qualified certificate for legal persons with SSCD */
  QCP_LEGAL_SSCD: "0.4.0.194112.1.3",
  /** QCP-n — Qualified certificate for natural persons */
  QCP_NATURAL: "0.4.0.194112.1.0",
  /** QCP-n-qscd — Qualified certificate for natural persons with SSCD */
  QCP_NATURAL_SSCD: "0.4.0.194112.1.1",
};

// ============================================================================
// QC Statement OIDs (ETSI EN 319 412-5)
// ============================================================================
export const QC_STATEMENT_OIDS = {
  /** id-etsi-qcs-QcCompliance - QC compliance statement */
  QC_COMPLIANCE: "0.4.0.1862.1.1",
  /** id-etsi-qcs-QcLimitValue - QC limit value */
  QC_LIMIT_VALUE: "0.4.0.1862.1.2",
  /** id-etsi-qcs-QcRetentionPeriod - QC retention period */
  QC_RETENTION_PERIOD: "0.4.0.1862.1.3",
  /** id-etsi-qcs-QcSSCD - QC SSCD (Secure Signature Creation Device) */
  QC_SSCD: "0.4.0.1862.1.4",
  /** id-etsi-qcs-QcPDS - QC PDS (Policy Document Statement) */
  QC_PDS: "0.4.0.1862.1.5",
  /** id-etsi-qcs-QcType - QC type */
  QC_TYPE: "0.4.0.1862.1.6",
};

// ============================================================================
// OCSP OIDs
// ============================================================================
export const OCSP_OIDS = {
  /** id-ad-ocsp - OCSP access method in AIA extension */
  ACCESS_METHOD: "1.3.6.1.5.5.7.48.1",
  /** id-pkix-ocsp-basic - Basic OCSP response format */
  BASIC_RESPONSE_FORMAT: "1.3.6.1.5.5.7.48.1.1",
  /** id-pkix-ocsp-nonce - OCSP nonce extension */
  NONCE: "1.3.6.1.5.5.7.48.1.2",
};

// ============================================================================
// Public Key Algorithm OIDs
// ============================================================================
export const PUBLIC_KEY_ALGORITHMS = {
  /** rsaEncryption */
  RSA: "1.2.840.113549.1.1.1",
  /** id-RSASSA-PSS */
  RSASSA_PSS: "1.2.840.113549.1.1.10",
  /** id-ecPublicKey - ECDSA */
  ECDSA: "1.2.840.10045.2.1",
  /** id-Ed25519 (RFC 8410 SPKI algorithm OID) */
  ED25519: "1.3.101.112",
};

// ============================================================================
// EC Curve OIDs
// ============================================================================
export const EC_CURVES = {
  /** P-256 (prime256v1, secp256r1) */
  P256: "1.2.840.10045.3.1.7",
  /** P-384 (secp384r1) */
  P384: "1.3.132.0.34",
  /** P-521 (secp521r1) */
  P521: "1.3.132.0.35",
  /** Ed25519 (legacy alias; prefer PUBLIC_KEY_ALGORITHMS.ED25519) */
  ED25519: "1.3.101.112",
};

/** Curve OID → human-readable name and bit length */
export const EC_CURVE_INFO = {
  [EC_CURVES.P256]: { name: "P-256", length: 256 },
  [EC_CURVES.P384]: { name: "P-384", length: 384 },
  [EC_CURVES.P521]: { name: "P-521", length: 521 },
  [EC_CURVES.ED25519]: { name: "Ed25519", length: 256 },
};

// ============================================================================
// Deprecated Signature Algorithm OIDs (for validation)
// ============================================================================
export const DEPRECATED_ALGORITHMS = {
  /** md5WithRSAEncryption */
  MD5_WITH_RSA: "1.2.840.113549.1.1.4",
  /** md2WithRSAEncryption */
  MD2_WITH_RSA: "1.2.840.113549.1.1.2",
  /** sha1WithRSAEncryption (PKCS#1 standard OID) */
  SHA1_WITH_RSA_PKCS1: "1.2.840.113549.1.1.5",
  /** sha1WithRSASignature (legacy OIW OID) */
  SHA1_WITH_RSA: "1.3.14.3.2.29",
  /** ecdsa-with-SHA1 */
  SHA1_WITH_ECDSA: "1.2.840.10045.4.1",
  /** dsa-with-sha1 */
  SHA1_WITH_DSA: "1.2.840.10040.4.3",
};
