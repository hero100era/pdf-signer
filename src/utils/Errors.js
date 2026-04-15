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

/**
 * PDF structure and parsing errors (corrupted PDFs, invalid fields, parsing failures)
 */
export class StructureError extends PdfSignerError {
    constructor(message, detail = null, originalError = null) {
        super(message, "STRUCTURE_ERROR");
        this.name = "StructureError";
        this.detail = detail;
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
        this.operation = operation;
        this.originalError = originalError;
    }
}

// ============================================================================
// Error Factory Functions
// Standardized error creation for consistent error handling across providers
// ============================================================================

/**
 * Create a provider initialization error.
 * @param {string} providerName - Name of the provider (e.g., "AWSKMSProvider")
 * @param {string} message - Error description
 * @param {Error} [originalError] - Original caught error
 * @returns {ProviderError}
 */
export function createInitError(providerName, message, originalError = null) {
    return new ProviderError(
        `${providerName} initialization failed: ${message}`,
        providerName,
        originalError
    );
}

/**
 * Create a provider signing error.
 * @param {string} providerName - Name of the provider
 * @param {string} message - Error description
 * @param {Error} [originalError] - Original caught error
 * @returns {ProviderError}
 */
export function createSignError(providerName, message, originalError = null) {
    return new ProviderError(
        `${providerName} signing failed: ${message}`,
        providerName,
        originalError
    );
}

/**
 * Create a validation error for missing configuration.
 * @param {string} providerName - Name of the provider
 * @param {string} configKey - Missing configuration key
 * @returns {ValidationError}
 */
export function createMissingConfigError(providerName, configKey) {
    return new ValidationError(
        `${providerName} requires ${configKey} configuration. ` +
        "KMS providers manage private keys remotely, but you must provide the certificate."
    );
}

/**
 * Create a crypto error with operation context.
 * @param {string} message - Error description
 * @param {string} operation - Operation that failed (e.g., "hash computation")
 * @param {Error} [originalError] - Original caught error
 * @returns {CryptoError}
 */
export function createCryptoError(message, operation, originalError = null) {
    return new CryptoError(message, operation, originalError);
}
