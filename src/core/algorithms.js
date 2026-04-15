// src/core/algorithms.js

// OID Registry
export const OIDS = {
    // Content Types
    PKCS7_DATA: "1.2.840.113549.1.7.1",
    PKCS7_SIGNED_DATA: "1.2.840.113549.1.7.2",

    // Hash Algorithms
    "SHA-1": "1.3.14.3.2.26",
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3",

    // Signature Algorithms
    SHA256withRSA: "1.2.840.113549.1.1.11",
    SHA384withRSA: "1.2.840.113549.1.1.12",
    SHA512withRSA: "1.2.840.113549.1.1.13",
    SHA256withECDSA: "1.2.840.10045.4.3.2",
    SHA384withECDSA: "1.2.840.10045.4.3.3",
    SHA512withECDSA: "1.2.840.10045.4.3.4",

    // RSA-PSS (RSASSA-PSS)
    RSASSA_PSS: "1.2.840.113549.1.1.10",
    MGF1: "1.2.840.113549.1.1.8",

    // Attributes
    CONTENT_TYPE: "1.2.840.113549.1.9.3",
    MESSAGE_DIGEST: "1.2.840.113549.1.9.4",
    SIGNING_TIME: "1.2.840.113549.1.9.5",
    SIGNING_CERTIFICATE_V2: "1.2.840.113549.1.9.16.2.47",
    TIMESTAMP_TOKEN: "1.2.840.113549.1.9.16.2.14",
};

/**
 * Unified algorithm configuration.
 * Single source of truth for all algorithm mappings.
 */
export const ALGORITHMS = {
    SHA256withRSA: {
        hash: "SHA-256",
        scheme: "rsa",
        oid: "1.2.840.113549.1.1.11",
        aws: "RSASSA_PKCS1_V1_5_SHA_256",
        pkcs11: "CKM_SHA256_RSA_PKCS",
        azure: "RS256",
    },
    SHA384withRSA: {
        hash: "SHA-384",
        scheme: "rsa",
        oid: "1.2.840.113549.1.1.12",
        aws: "RSASSA_PKCS1_V1_5_SHA_384",
        pkcs11: "CKM_SHA384_RSA_PKCS",
        azure: "RS384",
    },
    SHA512withRSA: {
        hash: "SHA-512",
        scheme: "rsa",
        oid: "1.2.840.113549.1.1.13",
        aws: "RSASSA_PKCS1_V1_5_SHA_512",
        pkcs11: "CKM_SHA512_RSA_PKCS",
        azure: "RS512",
    },
    SHA256withRSAandMGF1: {
        hash: "SHA-256",
        scheme: "pss",
        oid: "1.2.840.113549.1.1.10",
        aws: "RSASSA_PSS_SHA_256",
        pkcs11: "CKM_SHA256_RSA_PKCS_PSS",
        azure: "PS256",
    },
    SHA384withRSAandMGF1: {
        hash: "SHA-384",
        scheme: "pss",
        oid: "1.2.840.113549.1.1.10",
        aws: "RSASSA_PSS_SHA_384",
        pkcs11: "CKM_SHA384_RSA_PKCS_PSS",
        azure: "PS384",
    },
    SHA512withRSAandMGF1: {
        hash: "SHA-512",
        scheme: "pss",
        oid: "1.2.840.113549.1.1.10",
        aws: "RSASSA_PSS_SHA_512",
        pkcs11: "CKM_SHA512_RSA_PKCS_PSS",
        azure: "PS512",
    },
    SHA256withECDSA: {
        hash: "SHA-256",
        scheme: "ecdsa",
        oid: "1.2.840.10045.4.3.2",
        aws: "ECDSA_SHA_256",
        pkcs11: "CKM_ECDSA_SHA256",
        azure: "ES256",
    },
    SHA384withECDSA: {
        hash: "SHA-384",
        scheme: "ecdsa",
        oid: "1.2.840.10045.4.3.3",
        aws: "ECDSA_SHA_384",
        pkcs11: "CKM_ECDSA_SHA384",
        azure: "ES384",
    },
    SHA512withECDSA: {
        hash: "SHA-512",
        scheme: "ecdsa",
        oid: "1.2.840.10045.4.3.4",
        aws: "ECDSA_SHA_512",
        pkcs11: "CKM_ECDSA_SHA512",
        azure: "ES512",
    },
};

export const SUPPORTED_SIGNATURE_ALGORITHMS = new Set(Object.keys(ALGORITHMS));

export function assertSupportedSignatureAlgorithm(algorithm) {
    if (!SUPPORTED_SIGNATURE_ALGORITHMS.has(algorithm)) {
        throw new Error(
            `Unsupported signature algorithm "${algorithm}". Supported: ${Array.from(SUPPORTED_SIGNATURE_ALGORITHMS).join(", ")}`
        );
    }
}

export function getHashAlgorithm(algorithm) {
    assertSupportedSignatureAlgorithm(algorithm);
    return ALGORITHMS[algorithm].hash;
}

export function getNodeHashName(algorithm) {
    return getHashAlgorithm(algorithm).replace("-", "").toLowerCase();
}

export function getSignatureScheme(algorithm) {
    assertSupportedSignatureAlgorithm(algorithm);
    return ALGORITHMS[algorithm].scheme;
}

export function getHashOID(algorithmOrHash) {
    const hash = ALGORITHMS[algorithmOrHash]?.hash || algorithmOrHash;
    return OIDS[hash] || OIDS["SHA-256"];
}

export function getSignatureAlgorithmOID(algorithm) {
    return ALGORITHMS[algorithm]?.oid;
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
