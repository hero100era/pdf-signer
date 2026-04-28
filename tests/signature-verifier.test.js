// tests/signature-verifier.test.js
import { describe, it, expect, beforeAll } from "vitest";
import * as pkijs from "pkijs";
import { PDFDocument } from "pdf-lib";
import crypto from "crypto";
import { PdfSigner, PemProvider } from "../src/index.js";
import { SignatureExtractor } from "../src/core/SignatureExtractor.js";
import { ByteRangeManager } from "../src/core/ByteRangeManager.js";
import { SignatureVerifier } from "../src/core/SignatureVerifier.js";

if (crypto.webcrypto) {
  pkijs.setEngine(
    "nodejs",
    new pkijs.CryptoEngine({
      crypto,
      substituteSource: crypto.webcrypto,
    }),
  );
}

async function createTestPdf() {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.addPage([612, 792]).drawText("PDF Signer Test Document", { x: 50, y: 740, size: 18 });
  return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

async function signPdf(pdfBuffer, provider, algorithm = "SHA256withRSA") {
  const signer = new PdfSigner({ algorithm, verifyChain: false });
  return signer.sign(pdfBuffer, provider, { invisible: true });
}

describe("SignatureVerifier", () => {
  let provider;
  let pdfBuffer;

  beforeAll(async () => {
    provider = new PemProvider({
      certPath: "./certs/cert.pem",
      keyPath: "./certs/key.pem",
      verifyChain: false,
    });
    await provider.initialize();
    pdfBuffer = await createTestPdf();
  });

  describe("standalone verification", () => {
    it("should verify a signed PDF independently of PdfSigner", async () => {
      const signedPdf = await signPdf(pdfBuffer, provider);

      const verifier = new SignatureVerifier({ verifyChain: false });
      const result = await verifier.verify(signedPdf);

      expect(result.valid).toBe(true);
      expect(result.fieldName).toBeDefined();
    });

    it("should verify all signatures in a signed PDF", async () => {
      const signedPdf = await signPdf(pdfBuffer, provider);

      const verifier = new SignatureVerifier({ verifyChain: false });
      const results = await verifier.verifyAll(signedPdf);

      expect(results.length).toBeGreaterThanOrEqual(1);
      expect(results[0].valid).toBe(true);
    });

    it("should return invalid for unsigned PDF", async () => {
      const verifier = new SignatureVerifier({ verifyChain: false });
      const results = await verifier.verifyAll(pdfBuffer);

      expect(results.length).toBe(1);
      expect(results[0].valid).toBe(false);
      expect(results[0].reason).toContain("No signature found");
    });

    it("should accept custom extractor and byteRange via deps", async () => {
      const customExtractor = new SignatureExtractor();
      const customByteRange = new ByteRangeManager();

      const verifier = new SignatureVerifier({
        verifyChain: false,
        deps: {
          extractor: customExtractor,
          byteRange: customByteRange,
        },
      });

      expect(verifier.extractor).toBeInstanceOf(SignatureExtractor);
      expect(verifier.byteRange).toBeInstanceOf(ByteRangeManager);
    });

    it("should accept injected deps via options.deps", async () => {
      const customExtractor = new SignatureExtractor();
      const customByteRange = new ByteRangeManager();

      const verifier = new SignatureVerifier({
        verifyChain: false,
        deps: {
          extractor: customExtractor,
          byteRange: customByteRange,
        },
      });

      expect(verifier.extractor).toBe(customExtractor);
      expect(verifier.byteRange).toBe(customByteRange);
    });
  });

  describe("eIDAS compliance in verification", () => {
    it("should include eidasCompliance in verification results", async () => {
      const signedPdf = await signPdf(pdfBuffer, provider);

      const verifier = new SignatureVerifier({ verifyChain: false });
      const result = await verifier.verify(signedPdf);

      expect(result.eidasCompliance).toBeDefined();
      expect(result.eidasCompliance.padesBaseline).toBe(true);
    });
  });
});
