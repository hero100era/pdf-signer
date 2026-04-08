// src/utils/Errors.js

export class PdfSignerError extends Error {
    constructor(message, code = "UNKNOWN_ERROR") {
        super(message);
        this.name = "PdfSignerError";
        this.code = code;
    }
}

export class ProviderError extends PdfSignerError {
    constructor(message, provider, originalError = null) {
        super(message, "PROVIDER_ERROR");
        this.name = "ProviderError";
        this.provider = provider;
        this.originalError = originalError;
    }
}

export class ValidationError extends PdfSignerError {
    constructor(message) {
        super(message, "VALIDATION_ERROR");
        this.name = "ValidationError";
    }
}

export class SignatureError extends PdfSignerError {
    constructor(message) {
        super(message, "SIGNATURE_ERROR");
        this.name = "SignatureError";
    }
}

/**
 * Network-related errors (TSA, OCSP, CRL timeouts, HTTP failures)
 * Useful for consumers to determine if retry is appropriate
 */
export class NetworkError extends PdfSignerError {
    constructor(message, service = null, originalError = null, isRetryable = true) {
        super(message, "NETWORK_ERROR");
        this.name = "NetworkError";
        this.service = service; // e.g., "TSA", "OCSP", "CRL"
        this.originalError = originalError;
        this.isRetryable = isRetryable; // true for timeouts, false for permanent DNS failures
    }
}

/**
 * PDF structure and parsing errors (corrupted PDFs, invalid fields, parsing failures)
 */
export class StructureError extends PdfSignerError {
    constructor(message, detail = null, originalError = null) {
        super(message, "STRUCTURE_ERROR");
        this.name = "StructureError";
        this.detail = detail; // e.g., "missing /AcroForm", "invalid /ByteRange"
        this.originalError = originalError;
    }
}

/**
 * Cryptographic operation errors (key derivation, signing, verification, CMS building)
 */
export class CryptoError extends PdfSignerError {
    constructor(message, operation = null, originalError = null) {
        super(message, "CRYPTO_ERROR");
        this.name = "CryptoError";
        this.operation = operation; // e.g., "sign", "verify", "build_cms"
        this.originalError = originalError;
    }
}
