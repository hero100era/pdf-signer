// src/core/algorithms.js

export const SUPPORTED_SIGNATURE_ALGORITHMS = new Set([
    "SHA256withRSA",
    "SHA384withRSA",
    "SHA512withRSA",
    "SHA256withECDSA",
    "SHA384withECDSA",
    "SHA512withECDSA",
]);

export const HASH_ALGORITHM_MAP = {
    SHA256withRSA: "SHA-256",
    SHA384withRSA: "SHA-384",
    SHA512withRSA: "SHA-512",
    SHA256withECDSA: "SHA-256",
    SHA384withECDSA: "SHA-384",
    SHA512withECDSA: "SHA-512",
};

export const SIGNATURE_SCHEME_MAP = {
    SHA256withRSA: "rsa",
    SHA384withRSA: "rsa",
    SHA512withRSA: "rsa",
    SHA256withECDSA: "ecdsa",
    SHA384withECDSA: "ecdsa",
    SHA512withECDSA: "ecdsa",
};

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

    // Attributes
    CONTENT_TYPE: "1.2.840.113549.1.9.3",
    MESSAGE_DIGEST: "1.2.840.113549.1.9.4",
    SIGNING_TIME: "1.2.840.113549.1.9.5",
    SIGNING_CERTIFICATE_V2: "1.2.840.113549.1.9.16.2.47",
    TIMESTAMP_TOKEN: "1.2.840.113549.1.9.16.2.14",
};

export function assertSupportedSignatureAlgorithm(algorithm) {
    if (!SUPPORTED_SIGNATURE_ALGORITHMS.has(algorithm)) {
        throw new Error(
            `Unsupported signature algorithm "${algorithm}". Supported algorithms: ${Array.from(
                SUPPORTED_SIGNATURE_ALGORITHMS,
            ).join(", ")}`,
        );
    }
}

export function getHashAlgorithm(algorithm) {
    assertSupportedSignatureAlgorithm(algorithm);
    return HASH_ALGORITHM_MAP[algorithm];
}

export function getNodeHashName(algorithm) {
    return getHashAlgorithm(algorithm).replace("-", "").toLowerCase();
}

export function getSignatureScheme(algorithm) {
    assertSupportedSignatureAlgorithm(algorithm);
    return SIGNATURE_SCHEME_MAP[algorithm];
}

export function getHashOID(algorithmOrHash) {
    const hash = HASH_ALGORITHM_MAP[algorithmOrHash] || algorithmOrHash;
    return OIDS[hash] || OIDS["SHA-256"];
}

export function getSignatureAlgorithmOID(algorithm) {
    return OIDS[algorithm];
}
