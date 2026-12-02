import { describe, it, expect } from "vitest";
import { KMSProvider } from "../src/providers/KMSProvider.js";
import { SoftHSMProvider } from "../src/providers/SoftHSMProvider.js";
import { cloudKMSDriver } from "../src/providers/drivers/CloudKMSDriver.js";
import { ProviderError } from "../src/utils/Errors.js";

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

  it("throws a clear ProviderError when optional @google-cloud/kms is not installed", async () => {
    let installed = true;
    try {
      await import("@google-cloud/kms");
    } catch {
      installed = false;
    }

    if (installed) {
      return;
    }

    await expect(
      cloudKMSDriver.createClient({
        projectId: "p",
        locationId: "global",
        keyRingId: "r",
        keyId: "k",
        keyVersionId: "1",
      }),
    ).rejects.toSatisfy(
      (error) =>
        error instanceof ProviderError &&
        error.provider === "cloudKMSDriver" &&
        error.message.includes("npm install @google-cloud/kms"),
    );
  });

  it("throws a clear ProviderError when optional pkcs11js is not installed", async () => {
    let installed = true;
    try {
      await import("pkcs11js");
    } catch {
      installed = false;
    }

    if (installed) {
      return;
    }

    const provider = new SoftHSMProvider({ pin: "1234" });
    await expect(provider.initialize()).rejects.toSatisfy(
      (error) =>
        error instanceof ProviderError &&
        error.provider === "SoftHSMProvider" &&
        error.message.includes("npm install pkcs11js"),
    );
  });
});
