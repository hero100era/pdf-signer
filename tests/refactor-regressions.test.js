import { describe, it, expect } from "vitest";
import { KMSProvider } from "../src/providers/KMSProvider.js";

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
});
