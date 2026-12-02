// src/providers/drivers/CloudKMSDriver.js
import { ValidationError } from "../../utils/Errors.js";
import { loadOptionalDependency } from "../optionalDependency.js";
import { getNodeHashName, getSignatureScheme } from "../../core/algorithms.js";

function assertCloudKmsAlgorithmMatch(keyVersionAlgorithm, requestedAlgorithm) {
  if (!keyVersionAlgorithm || typeof keyVersionAlgorithm !== "string") return;

  const scheme = getSignatureScheme(requestedAlgorithm);
  const expectedHash = getNodeHashName(requestedAlgorithm).toUpperCase(); // SHA256, SHA384, SHA512
  const kmsAlg = keyVersionAlgorithm.toUpperCase();

  const schemeMatches =
    (scheme === "rsa" && kmsAlg.startsWith("RSA_SIGN_PKCS1_")) ||
    (scheme === "pss" && kmsAlg.startsWith("RSA_SIGN_PSS_")) ||
    (scheme === "ecdsa" && kmsAlg.startsWith("EC_SIGN_"));

  const hashMatches = kmsAlg.endsWith(`_${expectedHash}`);

  if (!schemeMatches || !hashMatches) {
    throw new ValidationError(
      `Cloud KMS key version algorithm "${keyVersionAlgorithm}" is incompatible with requested signature algorithm "${requestedAlgorithm}"`,
    );
  }
}

export const cloudKMSDriver = {
  async createClient(config) {
    const missing = ["projectId", "locationId", "keyRingId", "keyId", "keyVersionId"].filter(
      (field) => !config?.[field],
    );
    if (missing.length > 0) {
      throw new ValidationError(
        `Cloud KMS driver requires: ${missing.map((f) => `'${f}'`).join(", ")}`,
      );
    }

    const { KeyManagementServiceClient } = await loadOptionalDependency(
      () => import("@google-cloud/kms"),
      "@google-cloud/kms",
      "cloudKMSDriver",
      "Google Cloud KMS driver",
    );

    const kmsClient = new KeyManagementServiceClient({
      credentials: config.credentials,
      projectId: config.projectId,
    });

    try {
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

      return { kmsClient, keyVersionName, keyVersionAlgorithm: keyVersion.algorithm };
    } catch (error) {
      await kmsClient.close();
      throw error;
    }
  },

  async signDigest(client, digest, algorithm) {
    assertCloudKmsAlgorithmMatch(client.keyVersionAlgorithm, algorithm);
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
