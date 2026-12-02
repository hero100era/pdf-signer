// src/core/algorithms.js

import crypto from "crypto";

import { ValidationError } from "../utils/Errors.js";
import { HASH_ALGORITHMS, SIGNATURE_ALGORITHMS } from "./oids.js";

/**
 * Unified algorithm configuration.
 * Single source of truth for all algorithm mappings.
 */
export const ALGORITHMS = {
  SHA256withRSA: {
    hash: "SHA-256",
    scheme: "rsa",
    oid: SIGNATURE_ALGORITHMS.SHA256_WITH_RSA,
    aws: "RSASSA_PKCS1_V1_5_SHA_256",
    pkcs11: "CKM_SHA256_RSA_PKCS",
    azure: "RS256",
  },
  SHA384withRSA: {
    hash: "SHA-384",
    scheme: "rsa",
    oid: SIGNATURE_ALGORITHMS.SHA384_WITH_RSA,
    aws: "RSASSA_PKCS1_V1_5_SHA_384",
    pkcs11: "CKM_SHA384_RSA_PKCS",
    azure: "RS384",
  },
  SHA512withRSA: {
    hash: "SHA-512",
    scheme: "rsa",
    oid: SIGNATURE_ALGORITHMS.SHA512_WITH_RSA,
    aws: "RSASSA_PKCS1_V1_5_SHA_512",
    pkcs11: "CKM_SHA512_RSA_PKCS",
    azure: "RS512",
  },
  SHA256withRSAandMGF1: {
    hash: "SHA-256",
    scheme: "pss",
    oid: SIGNATURE_ALGORITHMS.RSASSA_PSS,
    aws: "RSASSA_PSS_SHA_256",
    pkcs11: "CKM_SHA256_RSA_PKCS_PSS",
    azure: "PS256",
  },
  SHA384withRSAandMGF1: {
    hash: "SHA-384",
    scheme: "pss",
    oid: SIGNATURE_ALGORITHMS.RSASSA_PSS,
    aws: "RSASSA_PSS_SHA_384",
    pkcs11: "CKM_SHA384_RSA_PKCS_PSS",
    azure: "PS384",
  },
  SHA512withRSAandMGF1: {
    hash: "SHA-512",
    scheme: "pss",
    oid: SIGNATURE_ALGORITHMS.RSASSA_PSS,
    aws: "RSASSA_PSS_SHA_512",
    pkcs11: "CKM_SHA512_RSA_PKCS_PSS",
    azure: "PS512",
  },
  SHA256withECDSA: {
    hash: "SHA-256",
    scheme: "ecdsa",
    oid: SIGNATURE_ALGORITHMS.SHA256_WITH_ECDSA,
    aws: "ECDSA_SHA_256",
    pkcs11: "CKM_ECDSA_SHA256",
    azure: "ES256",
  },
  SHA384withECDSA: {
    hash: "SHA-384",
    scheme: "ecdsa",
    oid: SIGNATURE_ALGORITHMS.SHA384_WITH_ECDSA,
    aws: "ECDSA_SHA_384",
    pkcs11: "CKM_ECDSA_SHA384",
    azure: "ES384",
  },
  SHA512withECDSA: {
    hash: "SHA-512",
    scheme: "ecdsa",
    oid: SIGNATURE_ALGORITHMS.SHA512_WITH_ECDSA,
    aws: "ECDSA_SHA_512",
    pkcs11: "CKM_ECDSA_SHA512",
    azure: "ES512",
  },
};

export const SUPPORTED_SIGNATURE_ALGORITHMS = new Set(Object.keys(ALGORITHMS));

export function assertSupportedSignatureAlgorithm(algorithm) {
  if (!SUPPORTED_SIGNATURE_ALGORITHMS.has(algorithm)) {
    throw new ValidationError(
      `Unsupported signature algorithm "${algorithm}". Supported: ${Array.from(SUPPORTED_SIGNATURE_ALGORITHMS).join(", ")}`,
    );
  }
}

export function getHashAlgorithm(algorithm) {
  assertSupportedSignatureAlgorithm(algorithm);
  return ALGORITHMS[algorithm].hash;
}

export function getNodeHashName(algorithm) {
  return getHashAlgorithm(algorithm).replaceAll("-", "").toLowerCase();
}

/**
 * Normalize a hash algorithm name (e.g. "SHA-256") to Node.js crypto name ("sha256").
 */
export function normalizeHashName(hashAlgorithm) {
  if (typeof hashAlgorithm !== "string" || !hashAlgorithm.trim()) {
    throw new ValidationError(`Invalid hash algorithm "${hashAlgorithm}"`);
  }
  return hashAlgorithm.trim().toLowerCase().replaceAll("-", "");
}

export function getSignatureScheme(algorithm) {
  assertSupportedSignatureAlgorithm(algorithm);
  return ALGORITHMS[algorithm].scheme;
}

export function getHashOID(algorithmOrHash) {
  const hash = ALGORITHMS[algorithmOrHash]?.hash || algorithmOrHash;
  if (typeof hash !== "string" || !hash.trim()) {
    throw new ValidationError(`Unsupported hash algorithm "${algorithmOrHash}"`);
  }
  const normalizedKey = hash.trim().toUpperCase().replaceAll("-", "");
  const oid = HASH_ALGORITHMS[normalizedKey];
  if (!oid) {
    throw new ValidationError(
      `Unsupported hash algorithm "${algorithmOrHash}". Supported: ${Object.keys(HASH_ALGORITHMS).join(", ")}`,
    );
  }
  return oid;
}

export function getSignatureAlgorithmOID(algorithm) {
  assertSupportedSignatureAlgorithm(algorithm);
  return ALGORITHMS[algorithm].oid;
}

// Provider-specific getters
export function getAWSKMSAlgorithm(algorithm) {
  assertSupportedSignatureAlgorithm(algorithm);
  return ALGORITHMS[algorithm].aws;
}

export function getPKCS11Mechanism(algorithm) {
  assertSupportedSignatureAlgorithm(algorithm);
  return ALGORITHMS[algorithm].pkcs11;
}

export function getAzureKeyVaultAlgorithm(algorithm) {
  assertSupportedSignatureAlgorithm(algorithm);
  return ALGORITHMS[algorithm].azure;
}

/**
 * Compute the VRI (Validation Related Information) hash per ETSI EN 319 142-1.
 * SHA-1 of the CMS signature octet string, uppercased hex.
 */
export function computeVriHash(cmsSignature) {
  return crypto.createHash("sha1").update(cmsSignature).digest("hex").toUpperCase();
}

export const PSS_SALT_LENGTHS = {
  "SHA-256": 32,
  "SHA-384": 48,
  "SHA-512": 64,
};

/** Map hash-algorithm OIDs to Node.js crypto hash names. */
export const OID_TO_NODE_HASH = {
  [HASH_ALGORITHMS.SHA1]: "sha1",
  [HASH_ALGORITHMS.SHA256]: "sha256",
  [HASH_ALGORITHMS.SHA384]: "sha384",
  [HASH_ALGORITHMS.SHA512]: "sha512",
};
