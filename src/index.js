// src/index.js

// ============================================================================
// PUBLIC API
// ============================================================================

// Main signer class
export { PdfSigner } from "./core/PdfSigner.js";

// Signature providers
export { BaseProvider } from "./providers/BaseProvider.js";
export { P12Provider } from "./providers/P12Provider.js";
export { PemProvider } from "./providers/PemProvider.js";
export { SoftHSMProvider } from "./providers/SoftHSMProvider.js";
export { CloudKMSProvider } from "./providers/CloudKMSProvider.js";
export { AWSKMSProvider } from "./providers/AWSKMSProvider.js";
export { AzureKeyVaultProvider } from "./providers/AzureKeyVaultProvider.js";

// Timestamp support
export { TimestampProvider } from "./utils/TimestampProvider.js";

// Certificate utilities
export { CertificateUtils, ATTRIBUTE_OIDS, EXTENSION_OIDS } from "./utils/CertificateUtils.js";

// Configuration constants
export * from "./core/constants.js";

// eIDAS Regulation 910/2014 compliance
export {
    EIDAS_LEVELS,
    PADES_SUBFILTERS,
    buildESSCertIDv2,
    buildSigningCertificateV2Attribute,
    isPAdESBaselineCompliant,
    getPAdESSubFilter,
    createEIDASParameters,
} from "./core/eidas.js";

// ============================================================================
// ADVANCED/INTERNAL API
// ============================================================================

// Signature internals (for advanced customization)
export { PdfProcessor } from "./core/PdfProcessor.js";
export { SignatureContext } from "./core/SignatureContext.js";
export { LtvManager } from "./core/LtvManager.js";
export { SignatureExtractor } from "./core/SignatureExtractor.js";
export { AdvancedCMSBuilder } from "./core/AdvancedCMSBuilder.js";
export { SignatureAppearanceBuilder } from "./core/SignatureAppearanceBuilder.js";
export { SignatureVerifier } from "./core/SignatureVerifier.js";
export { PdfIncrementalUpdater } from "./core/PdfIncrementalUpdater.js";

// Provider configuration
import { 
    ProviderType,
    validateProviderConfig,
    createProviderConfig,
} from "./core/ProviderConfigSchema.js";

export { ProviderType, validateProviderConfig, createProviderConfig };

// Provider pooling (for high-performance scenarios)
export { ProviderPool } from "./core/ProviderPool.js";

// Buffer utilities
export { BufferUtils } from "./utils/BufferUtils.js";

// OCSP utilities
export { OCSPBatcher } from "./utils/OCSPBatcher.js";
export { OCSPChecker } from "./utils/OCSPChecker.js";

// Timestamp internals
export { RFC3161Protocol } from "./utils/RFC3161Protocol.js";
export { HttpTimestampClient } from "./utils/HttpTimestampClient.js";

// ============================================================================
// FACTORY FUNCTION
// ============================================================================

/**
 * Factory - lazily imports provider to avoid loading unused dependencies
 * @param {'pem'|'p12'|'softhsm'|'aws-kms'|'cloud-kms'|'azure-kv'} type
 * @param {object} config
 * @returns {Promise<BaseProvider>}
 */
export async function createProvider(type, config = {}) {
    const normalizedConfig = createProviderConfig(type, config);

    const factories = {
        pem: async () => {
            const { PemProvider } = await import("./providers/PemProvider.js");
            return new PemProvider(normalizedConfig);
        },
        p12: async () => {
            const { P12Provider } = await import("./providers/P12Provider.js");
            return new P12Provider(normalizedConfig);
        },
        softhsm: async () => {
            const { SoftHSMProvider } =
                await import("./providers/SoftHSMProvider.js");
            return new SoftHSMProvider(normalizedConfig);
        },
        "aws-kms": async () => {
            const { AWSKMSProvider } =
                await import("./providers/AWSKMSProvider.js");
            return new AWSKMSProvider(normalizedConfig);
        },
        "cloud-kms": async () => {
            const { CloudKMSProvider } =
                await import("./providers/CloudKMSProvider.js");
            return new CloudKMSProvider(normalizedConfig);
        },
        "azure-kv": async () => {
            const { AzureKeyVaultProvider } =
                await import("./providers/AzureKeyVaultProvider.js");
            return new AzureKeyVaultProvider(normalizedConfig);
        },
    };

    const factory = factories[type];
    if (!factory) {
        throw new Error(
            `Unknown provider: "${type}". Valid options: ${Object.keys(factories).join(", ")}`,
        );
    }

    return factory();
}
