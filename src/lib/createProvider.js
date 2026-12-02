import { createProviderConfig } from "../core/ProviderConfigSchema.js";
import { ValidationError } from "../utils/Errors.js";

const KMS_DRIVERS = {
  "aws-kms": () => import("../providers/drivers/AWSDriver.js").then(({ awsDriver }) => awsDriver),
  "cloud-kms": () =>
    import("../providers/drivers/CloudKMSDriver.js").then(({ cloudKMSDriver }) => cloudKMSDriver),
  "azure-kv": () =>
    import("../providers/drivers/AzureKeyVaultDriver.js").then(
      ({ azureKeyVaultDriver }) => azureKeyVaultDriver,
    ),
};

const PROVIDERS = {
  pem: () => import("../providers/PemProvider.js").then(({ PemProvider }) => PemProvider),
  p12: () => import("../providers/P12Provider.js").then(({ P12Provider }) => P12Provider),
  softhsm: () =>
    import("../providers/SoftHSMProvider.js").then(({ SoftHSMProvider }) => SoftHSMProvider),
  "aws-kms": () => import("../providers/KMSProvider.js").then(({ KMSProvider }) => KMSProvider),
  "cloud-kms": () => import("../providers/KMSProvider.js").then(({ KMSProvider }) => KMSProvider),
  "azure-kv": () => import("../providers/KMSProvider.js").then(({ KMSProvider }) => KMSProvider),
};

/**
 * Lazily create a provider instance from a provider type.
 * @param {'pem'|'p12'|'softhsm'|'aws-kms'|'cloud-kms'|'azure-kv'} type
 * @param {object} config
 */
export async function createProvider(type, config = {}) {
  if (!Object.hasOwn(PROVIDERS, type)) {
    throw new ValidationError(
      `Unknown provider: "${type}". Valid options: ${Object.keys(PROVIDERS).join(", ")}`,
    );
  }

  const Provider = await PROVIDERS[type]();
  const normalizedConfig = createProviderConfig(type, config);
  const driver = Object.hasOwn(KMS_DRIVERS, type) ? await KMS_DRIVERS[type]() : null;
  return new Provider(driver ? { ...normalizedConfig, driver } : normalizedConfig);
}
