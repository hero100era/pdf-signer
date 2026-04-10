// src/index.js
export { PdfSigner } from "./core/PdfSigner.js";
export { SignatureHandler } from "./core/SignatureHandler.js";
export { SignatureExtractor } from "./core/SignatureExtractor.js";
export { AdvancedCMSBuilder } from "./core/AdvancedCMSBuilder.js";
export { PdfFormHandler } from "./core/PdfFormHandler.js";
export { SignatureAppearanceBuilder } from "./core/SignatureAppearanceBuilder.js";
export { PdfIncrementalUpdater } from "./core/PdfIncrementalUpdater.js";
export { ProviderPool, providerPool } from "./core/ProviderPool.js";
export * from "./core/constants.js";

// Config Schema
export { 
    ProviderType, 
    ProviderConfigSchema,
    validateProviderConfig,
    normalizeProviderConfig,
    createProviderConfig,
} from "./core/ProviderConfigSchema.js";

// Providers
export { BaseProvider } from "./providers/BaseProvider.js";
export { P12Provider } from "./providers/P12Provider.js";
export { PemProvider } from "./providers/PemProvider.js";
export { SoftHSMProvider } from "./providers/SoftHSMProvider.js";
export { CloudKMSProvider } from "./providers/CloudKMSProvider.js";
export { AWSKMSProvider } from "./providers/AWSKMSProvider.js";
export { AzureKeyVaultProvider } from "./providers/AzureKeyVaultProvider.js";

// Utilities
export { TimestampProvider } from "./utils/TimestampProvider.js";
export { RFC3161Protocol } from "./utils/RFC3161Protocol.js";
export { HttpTimestampClient } from "./utils/HttpTimestampClient.js";
export { 
    CertificateUtils, 
    CertificateFormatter, 
    CertificateAttributes, 
    CertificateChain 
} from "./utils/CertificateUtils.js";
export { BufferUtils } from "./utils/BufferUtils.js";
export { BufferWriter } from "./utils/BufferWriter.js";
export { OCSPBatcher } from "./utils/OCSPBatcher.js";
export { OCSPChecker } from "./utils/OCSPChecker.js";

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
