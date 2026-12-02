// src/providers/drivers/AWSDriver.js
import { ProviderError, ValidationError } from "../../utils/Errors.js";
import { getAWSKMSAlgorithm } from "../../core/algorithms.js";

export const awsDriver = {
  async createClient(config) {
    if (!config?.keyId) {
      throw new ValidationError("AWS KMS driver requires 'keyId'");
    }
    const { KMSClient, GetPublicKeyCommand, SignCommand } = await import("@aws-sdk/client-kms");

    const kmsClient = new KMSClient({
      region: config.region,
      credentials: config.credentials,
    });

    try {
      const response = await kmsClient.send(new GetPublicKeyCommand({ KeyId: config.keyId }));

      if (!response.KeyUsage?.includes("SIGN")) {
        throw new ProviderError("KMS key is not configured for signing", "awsDriver");
      }

      return {
        kmsClient,
        SignCommand,
        keyId: config.keyId,
        signingAlgorithms: response.SigningAlgorithms || [],
      };
    } catch (error) {
      kmsClient.destroy();
      throw error;
    }
  },

  async signDigest(client, digest, algorithm) {
    const awsAlg = getAWSKMSAlgorithm(algorithm);
    if (client.signingAlgorithms?.length > 0 && !client.signingAlgorithms.includes(awsAlg)) {
      throw new ValidationError(
        `AWS KMS key does not support "${awsAlg}". Supported: ${client.signingAlgorithms.join(", ")}`,
      );
    }

    const SignCommand =
      client.SignCommand || (await import("@aws-sdk/client-kms")).SignCommand;
    const response = await client.kmsClient.send(
      new SignCommand({
        KeyId: client.keyId,
        Message: digest,
        MessageType: "DIGEST",
        SigningAlgorithm: awsAlg,
      }),
    );
    return Buffer.from(response.Signature);
  },

  async destroyClient(client) {
    client.kmsClient.destroy();
  },
};
