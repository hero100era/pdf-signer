// src/providers/drivers/CloudKMSDriver.js
import { ValidationError } from "../../utils/Errors.js";
import { getNodeHashName } from "../../core/algorithms.js";

export const cloudKMSDriver = {
  async createClient(config) {
    const { KeyManagementServiceClient } = await import("@google-cloud/kms");

    const kmsClient = new KeyManagementServiceClient({
      credentials: config.credentials,
      projectId: config.projectId,
    });

    const keyVersionName = kmsClient.cryptoKeyVersionPath(
      config.projectId,
      config.locationId,
      config.keyRingId,
      config.keyId,
      config.keyVersionId,
    );

    const [keyVersion] = await kmsClient.getCryptoKeyVersion({ name: keyVersionName });

    if (keyVersion.state !== "ENABLED") {
      throw new ValidationError(`KMS key version state: ${keyVersion.state}`);
    }

    return { kmsClient, keyVersionName };
  },

  async signDigest(client, digest, algorithm) {
    const digestPayload = { [getNodeHashName(algorithm)]: digest };
    const [signResponse] = await client.kmsClient.asymmetricSign({
      name: client.keyVersionName,
      digest: digestPayload,
    });
    return Buffer.from(signResponse.signature);
  },

  async destroyClient(client) {
    await client.kmsClient.close();
  },
};
