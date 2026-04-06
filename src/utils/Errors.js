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
