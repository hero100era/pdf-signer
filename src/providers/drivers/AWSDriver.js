// src/providers/drivers/AWSDriver.js
import { KMSClient, SignCommand, GetPublicKeyCommand } from "@aws-sdk/client-kms";
import { ProviderError } from "../../utils/Errors.js";
import { getAWSKMSAlgorithm } from "../../core/algorithms.js";

export const awsDriver = {
  async createClient(config) {
    const kmsClient = new KMSClient({
      region: config.region,
      credentials: config.credentials,
    });

    const response = await kmsClient.send(new GetPublicKeyCommand({ KeyId: config.keyId }));

    if (!response.KeyUsage?.includes("SIGN")) {
      throw new ProviderError("KMS key is not configured for signing", "awsDriver");
    }

    return { kmsClient, keyId: config.keyId };
  },

  async signDigest(client, digest, algorithm) {
    const response = await client.kmsClient.send(
      new SignCommand({
        KeyId: client.keyId,
        Message: digest,
        MessageType: "DIGEST",
        SigningAlgorithm: getAWSKMSAlgorithm(algorithm),
      }),
    );
    return Buffer.from(response.Signature);
  },

  async destroyClient(client) {
    client.kmsClient.destroy();
  },
};
