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
export { KMSProvider } from "./providers/KMSProvider.js";
export { awsDriver, cloudKMSDriver, azureKeyVaultDriver } from "./providers/drivers/index.js";

// Timestamp support
export { TimestampProvider } from "./utils/TimestampProvider.js";

// Certificate utilities
export { CertificateUtils, ATTRIBUTE_OIDS, EXTENSION_OIDS } from "./utils/CertificateUtils.js";
export { CertificateValidator } from "./utils/CertificateValidator.js";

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
export { SigningConfig } from "./core/SigningConfig.js";
export { ByteRangeManager } from "./core/ByteRangeManager.js";
export { PdfProcessor } from "./core/PdfProcessor.js";
export { SignatureContext } from "./core/SignatureContext.js";
export { SigningPipeline } from "./core/SigningPipeline.js";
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
    resolveFileOrInline,
} from "./core/ProviderConfigSchema.js";

export { ProviderType, validateProviderConfig, createProviderConfig, resolveFileOrInline };

// Provider pooling (for high-performance scenarios)
export { ProviderPool } from "./core/ProviderPool.js";

// Buffer utilities
export { BufferUtils } from "./utils/BufferUtils.js";

// Revocation checking
export { RevocationChecker } from "./utils/RevocationChecker.js";
export { OCSPChecker } from "./utils/OCSPChecker.js";
export { CRLChecker } from "./utils/CRLChecker.js";

// OCSP utilities
export { OCSPBatcher } from "./utils/OCSPBatcher.js";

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
            const { KMSProvider } = await import("./providers/KMSProvider.js");
            const { awsDriver } = await import("./providers/drivers/AWSDriver.js");
            return new KMSProvider({ ...normalizedConfig, driver: awsDriver });
        },
        "cloud-kms": async () => {
            const { KMSProvider } = await import("./providers/KMSProvider.js");
            const { cloudKMSDriver } = await import("./providers/drivers/CloudKMSDriver.js");
            return new KMSProvider({ ...normalizedConfig, driver: cloudKMSDriver });
        },
        "azure-kv": async () => {
            const { KMSProvider } = await import("./providers/KMSProvider.js");
            const { azureKeyVaultDriver } = await import("./providers/drivers/AzureKeyVaultDriver.js");
            return new KMSProvider({ ...normalizedConfig, driver: azureKeyVaultDriver });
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
