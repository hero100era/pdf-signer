// src/core/SigningConfig.js
import { defaultLogger } from "../utils/Logger.js";
import { ValidationError } from "../utils/Errors.js";
import { assertSupportedSignatureAlgorithm } from "./algorithms.js";
import {
  SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
  SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP,
} from "./constants.js";
import { EIDAS_LEVELS, createEIDASParameters } from "./eidas.js";

const VALID_EIDAS_LEVELS = new Set(Object.values(EIDAS_LEVELS));

function normalizeLogger(customLogger) {
  if (!customLogger || typeof customLogger.info !== "function") {
    return defaultLogger;
  }
  return {
    info: (...args) => customLogger.info(...args),
    warn: (...args) =>
      typeof customLogger.warn === "function"
        ? customLogger.warn(...args)
        : customLogger.info(...args),
    error: (...args) =>
      typeof customLogger.error === "function"
        ? customLogger.error(...args)
        : customLogger.info(...args),
    trace: (...args) =>
      typeof customLogger.trace === "function" ? customLogger.trace(...args) : undefined,
  };
}

/**
 * Resolves and normalizes all signing configuration.
 *
 * Consolidates user options, eIDAS parameters, and environment variables
 * into a single validated config object. Removes this complexity from PdfSigner.
 */
export class SigningConfig {
  /**
   * @param {object} [options={}] - Raw user options
   * @returns {object} Normalized, validated config
   */
  static resolve(options = {}) {
    const safeOptions = options && typeof options === "object" ? options : {};

    const requestedLevel = safeOptions.eidasLevel || EIDAS_LEVELS.BASELINE;
    if (!VALID_EIDAS_LEVELS.has(requestedLevel)) {
      throw new ValidationError(
        `Unsupported eidasLevel "${requestedLevel}". Supported: ${Array.from(VALID_EIDAS_LEVELS).join(", ")}`,
      );
    }

    const eidasParams = createEIDASParameters({ level: requestedLevel });
    const tsaUrl = safeOptions.tsaUrl || process.env.TSA_URL || null;

    const includeTimestamp =
      safeOptions.includeTimestamp ?? (eidasParams.includeTimestamp || !!tsaUrl);

    const includeLTV = safeOptions.includeLTV ?? eidasParams.includeValidationData;

    const signingTime = safeOptions.signingTime ?? null;
    if (
      signingTime !== null &&
      (!(signingTime instanceof Date) || Number.isNaN(signingTime.getTime()))
    ) {
      throw new ValidationError("signingTime must be a valid Date instance.");
    }

    const placeholderSize =
      safeOptions.signaturePlaceholderSize ??
      (includeTimestamp
        ? SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP
        : SIGNATURE_PLACEHOLDER_SIZE_DEFAULT);

    if (!Number.isInteger(placeholderSize) || placeholderSize <= 0 || placeholderSize % 2 !== 0) {
      throw new ValidationError(
        `signaturePlaceholderSize must be a positive even integer, got "${placeholderSize}"`,
      );
    }

    const config = {
      algorithm: safeOptions.algorithm || "SHA256withRSA",
      includeTimestamp,
      verifyChain: safeOptions.verifyChain ?? true,
      trustedCerts: safeOptions.trustedCerts || null,
      trustedTsaCerts: safeOptions.trustedTsaCerts || null,
      tsaUrl,
      tsaUsername: safeOptions.tsaUsername || process.env.TSA_USERNAME || null,
      tsaPassword: safeOptions.tsaPassword || process.env.TSA_PASSWORD || null,
      signingTime,
      signaturePlaceholderSize: placeholderSize,
      includeLTV,
      strictLTV: safeOptions.strictLTV ?? false,
      eidasLevel: eidasParams.level,
      subFilter: safeOptions.subFilter || eidasParams.subFilter,
      logger: normalizeLogger(safeOptions.logger),
    };

    assertSupportedSignatureAlgorithm(config.algorithm);
    return config;
  }
}
