// src/index.js
export { PdfSigner } from "./core/PdfSigner.js";
export { SignatureHandler } from "./core/SignatureHandler.js";
export { AdvancedCMSBuilder } from "./core/AdvancedCMSBuilder.js";
export * from "./core/constants.js";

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
export { CertificateUtils } from "./utils/CertificateUtils.js";
export { OCSPChecker } from "./utils/OCSPChecker.js";

/**
 * Factory - lazily imports provider to avoid loading unused dependencies
 * @param {'p12'|'softhsm'|'aws-kms'|'cloud-kms'|'azure-kv'} type
 * @param {object} config
 * @returns {Promise<BaseProvider>}
 */
export async function createProvider(type, config) {
    const factories = {
        p12: async () => {
            const { P12Provider } = await import("./providers/P12Provider.js");
            return new P12Provider(config);
        },
        pem: async () => {
            const { PemProvider } = await import("./providers/PemProvider.js");
            return new PemProvider(config);
        },
        softhsm: async () => {
            const { SoftHSMProvider } =
                await import("./providers/SoftHSMProvider.js");
            return new SoftHSMProvider(config);
        },
        "aws-kms": async () => {
            const { AWSKMSProvider } =
                await import("./providers/AWSKMSProvider.js");
            return new AWSKMSProvider(config);
        },
        "cloud-kms": async () => {
            const { CloudKMSProvider } =
                await import("./providers/CloudKMSProvider.js");
            return new CloudKMSProvider(config);
        },
        "azure-kv": async () => {
            const { AzureKeyVaultProvider } =
                await import("./providers/AzureKeyVaultProvider.js");
            return new AzureKeyVaultProvider(config);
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
