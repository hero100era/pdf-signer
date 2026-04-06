// src/core/algorithms.js

const SUPPORTED_SIGNATURE_ALGORITHMS = new Set([
    "SHA256withRSA",
    "SHA384withRSA",
    "SHA512withRSA",
    "SHA256withECDSA",
    "SHA384withECDSA",
    "SHA512withECDSA",
]);

const HASH_ALGORITHM_MAP = {
    SHA256withRSA: "SHA-256",
    SHA384withRSA: "SHA-384",
    SHA512withRSA: "SHA-512",
    SHA256withECDSA: "SHA-256",
    SHA384withECDSA: "SHA-384",
    SHA512withECDSA: "SHA-512",
};

const SIGNATURE_SCHEME_MAP = {
    SHA256withRSA: "rsa",
    SHA384withRSA: "rsa",
    SHA512withRSA: "rsa",
    SHA256withECDSA: "ecdsa",
    SHA384withECDSA: "ecdsa",
    SHA512withECDSA: "ecdsa",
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
