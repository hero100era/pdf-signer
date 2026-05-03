import { describe, it, expect, vi } from "vitest";
import { KMSProvider } from "../src/providers/KMSProvider.js";
import {
  ProviderType,
  createProviderConfig,
  validateProviderConfig,
} from "../src/core/ProviderConfigSchema.js";

describe("refactor regressions", () => {
  it("allows KMSProvider drivers without destroyClient", async () => {
    const provider = new KMSProvider({
      certificatePem: "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----",
      skipCertValidation: true,
      driver: {
        async createClient() {
          return { id: "client" };
        },
        async signDigest() {
          return Buffer.from("00", "hex");
        },
      },
    });

    await provider.initialize();
    await expect(provider.destroy()).resolves.toBeUndefined();
  });

  it("requires certificatePem for unified KMS providers", () => {
    const awsConfig = createProviderConfig(ProviderType.AWS_KMS, { keyId: "key-1" });

    expect(() => validateProviderConfig(ProviderType.AWS_KMS, awsConfig)).toThrow(/certificatePem/);
  });
});
