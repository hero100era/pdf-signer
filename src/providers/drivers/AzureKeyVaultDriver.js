// src/providers/drivers/AzureKeyVaultDriver.js
import { CryptographyClient, KeyClient } from "@azure/keyvault-keys";
import { DefaultAzureCredential, ClientSecretCredential } from "@azure/identity";
import { getAzureKeyVaultAlgorithm } from "../../core/algorithms.js";
import { ProviderError } from "../../utils/Errors.js";

export const azureKeyVaultDriver = {
  async createClient(config) {
    const credential = config.credentials
      ? new ClientSecretCredential(
          config.credentials.tenantId,
          config.credentials.clientId,
          config.credentials.clientSecret,
        )
      : new DefaultAzureCredential();

    const keyUrl = config.keyVersion
      ? `${config.vaultUrl.replace(/\/+$/, "")}/keys/${config.keyName}/${config.keyVersion}`
      : `${config.vaultUrl.replace(/\/+$/, "")}/keys/${config.keyName}`;

    const keyClient = new KeyClient(config.vaultUrl, credential);
    const keyProperties = await keyClient.getKey(config.keyName, {
      version: config.keyVersion,
    });

    const keyOps = keyProperties.key?.keyOperations || [];
    if (!keyOps.includes("sign")) {
      throw new ProviderError(
        `Azure key '${config.keyName}' does not support signing. ` +
          `Key operations: ${keyOps.join(", ") || "none"}`,
        "AzureKeyVault",
      );
    }

    const cryptoClient = new CryptographyClient(keyUrl, credential);
    return cryptoClient;
  },

  async signDigest(client, digest, algorithm) {
    const result = await client.sign(getAzureKeyVaultAlgorithm(algorithm), digest);
    return Buffer.from(result.result);
  },

  async destroyClient() {
    // CryptographyClient has no explicit close/destroy
    return null;
  },
};
