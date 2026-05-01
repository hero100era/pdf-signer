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
// ============================================================================

/**
 * Create a validation error for missing configuration.
 * @param {string} providerName - Name of the provider
 * @param {string} configKey - Missing configuration key
 * @returns {ValidationError}
 */
export function createMissingConfigError(providerName, configKey) {
  return new ValidationError(
    `${providerName} requires ${configKey} configuration. ` +
      "KMS providers manage private keys remotely, but you must provide the certificate.",
  );
}
