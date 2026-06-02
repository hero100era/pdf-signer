import { describe, it, expect, beforeAll } from "vitest";
import crypto from "crypto";
import { readFile } from "fs/promises";
import { PemProvider } from "../src/index.js";
import { AdvancedCMSBuilder } from "../src/core/AdvancedCMSBuilder.js";

const PSS_CASES = [
  { name: "SHA256withRSAandMGF1", hash: "sha256", saltLength: 32 },
  { name: "SHA384withRSAandMGF1", hash: "sha384", saltLength: 48 },
  { name: "SHA512withRSAandMGF1", hash: "sha512", saltLength: 64 },
];

describe("RSASSA-PSS Support", () => {
  let provider;
  let publicKey;
  const certPath = "./certs/cert.pem";
  const keyPath = "./certs/key.pem";
  const chainPath = "./certs/chain.pem";

  beforeAll(async () => {
    provider = new PemProvider({
      certPath,
      keyPath,
      chainPath,
      verifyChain: false,
    });
    await provider.initialize();
    publicKey = await readFile(certPath, "utf8");
  });

  for (const { name, hash, saltLength } of PSS_CASES) {
    it(`signs and verifies with ${name}`, async () => {
      const dataToSign = Buffer.from(`test data for ${name}`);

      const signature = await provider.sign(dataToSign, name);

      const isValid = crypto.verify(
        hash,
        dataToSign,
        {
          key: publicKey,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength,
        },
        signature,
      );

      expect(isValid).toBe(true);
    });

    it(`rejects a tampered message under ${name}`, async () => {
      const dataToSign = Buffer.from("original PSS payload");
      const tampered = Buffer.from("tampered PSS payload");

      const signature = await provider.sign(dataToSign, name);

      const isValid = crypto.verify(
        hash,
        tampered,
        {
          key: publicKey,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength,
        },
        signature,
      );

      expect(isValid).toBe(false);
    });
  }

  it("rejects an unsupported PSS salt length on the AlgorithmIdentifier builder", async () => {
    const builder = new AdvancedCMSBuilder();
    expect(() => builder._buildPSSParams("SHA-224")).toThrow(/PSS salt length unknown/);
  });
});
