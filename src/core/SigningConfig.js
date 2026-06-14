// src/core/SigningConfig.js
import { defaultLogger } from "../utils/Logger.js";
import { assertSupportedSignatureAlgorithm } from "./algorithms.js";
import {
    SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
    SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP,
} from "./constants.js";
import { EIDAS_LEVELS, createEIDASParameters } from "./eidas.js";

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
        const eidasParams = createEIDASParameters({
            level: options.eidasLevel || EIDAS_LEVELS.BASELINE,
            includeTimestamp: options.includeTimestamp,
        });

        const includeTimestamp =
            options.includeTimestamp ??
            (eidasParams.includeTimestamp ||
                !!(options.tsaUrl || process.env.TSA_URL));

        const includeLTV =
            options.includeLTV ?? eidasParams.includeValidationData ?? false;

        const config = {
            algorithm: options.algorithm || "SHA256withRSA",
            includeTimestamp,
            verifyChain: options.verifyChain ?? true,
            tsaUrl: options.tsaUrl || process.env.TSA_URL || null,
            tsaUsername:
                options.tsaUsername || process.env.TSA_USERNAME || null,
            tsaPassword:
                options.tsaPassword || process.env.TSA_PASSWORD || null,
            signingTime: options.signingTime ?? null,
            signaturePlaceholderSize:
                options.signaturePlaceholderSize ||
                (includeTimestamp
                    ? SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP
                    : SIGNATURE_PLACEHOLDER_SIZE_DEFAULT),
            includeLTV,
            strictLTV: options.strictLTV ?? false,
            eidasLevel: eidasParams.level,
            subFilter: options.subFilter || eidasParams.subFilter,
            logger:
                options.logger && typeof options.logger.info === "function"
                    ? options.logger
                    : defaultLogger,
        };

        assertSupportedSignatureAlgorithm(config.algorithm);
        return config;
    }
}
