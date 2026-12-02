// src/providers/drivers/AzureKeyVaultDriver.js
import { getAzureKeyVaultAlgorithm, getSignatureScheme } from "../../core/algorithms.js";
import { BufferUtils } from "../../utils/BufferUtils.js";
import { ProviderError, ValidationError } from "../../utils/Errors.js";

export const azureKeyVaultDriver = {
  async createClient(config) {
    if (!config?.vaultUrl || !config?.keyName) {
      throw new ValidationError("Azure Key Vault driver requires 'vaultUrl' and 'keyName'");
    }

    const [{ CryptographyClient, KeyClient }, { DefaultAzureCredential, ClientSecretCredential }] =
      await Promise.all([import("@azure/keyvault-keys"), import("@azure/identity")]);

    let credential;
    if (config.credentials && typeof config.credentials.getToken === "function") {
      credential = config.credentials;
    } else if (config.credentials) {
      if (
        !config.credentials.tenantId ||
        !config.credentials.clientId ||
        !config.credentials.clientSecret
      ) {
        throw new ValidationError(
          "Azure Key Vault credentials must be a TokenCredential or { tenantId, clientId, clientSecret }",
        );
      }
      credential = new ClientSecretCredential(
        config.credentials.tenantId,
        config.credentials.clientId,
        config.credentials.clientSecret,
      );
    } else {
      credential = new DefaultAzureCredential();
    }

    const keyClient = new KeyClient(config.vaultUrl, credential);
    const keyProperties = await keyClient.getKey(config.keyName, {
      version: config.keyVersion,
    });

    if (keyProperties.properties?.enabled === false) {
      throw new ProviderError(`Azure key '${config.keyName}' is disabled`, "AzureKeyVault");
    }

    const now = new Date();
    if (keyProperties.properties?.notBefore && now < keyProperties.properties.notBefore) {
      throw new ProviderError(`Azure key '${config.keyName}' is not yet valid`, "AzureKeyVault");
    }
    if (keyProperties.properties?.expiresOn && now > keyProperties.properties.expiresOn) {
      throw new ProviderError(`Azure key '${config.keyName}' has expired`, "AzureKeyVault");
    }

    const keyOps = keyProperties.key?.keyOperations || [];
    if (!keyOps.includes("sign")) {
      throw new ProviderError(
        `Azure key '${config.keyName}' does not support signing. ` +
          `Key operations: ${keyOps.join(", ") || "none"}`,
        "AzureKeyVault",
      );
    }

    // Pass resolved KeyVaultKey (pins exact key version ID and avoids extra network fetch)
    return new CryptographyClient(keyProperties, credential);
  },

  async signDigest(client, digest, algorithm) {
    const scheme = getSignatureScheme(algorithm);
    const result = await client.sign(getAzureKeyVaultAlgorithm(algorithm), digest);
    const rawSig = Buffer.from(result.result);
    // Azure Key Vault returns raw IEEE P1363 (r || s) for ES256/ES384/ES512; CMS requires DER
    return scheme === "ecdsa" ? BufferUtils.p1363ToDer(rawSig) : rawSig;
  },

  async destroyClient() {
    // CryptographyClient has no explicit close/destroy
    return null;
  },
};
