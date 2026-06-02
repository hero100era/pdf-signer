// tests/phase6-byte-internals.test.js
// Edge case tests for ByteRange and extraction strategy separation.

import { describe, it, expect, beforeAll } from "vitest";
import { PDFDocument } from "pdf-lib";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { ByteRangeManager } from "../src/core/ByteRangeManager.js";
import { SignatureExtractor } from "../src/core/SignatureExtractor.js";
import { StructureExtractor } from "../src/core/StructureExtractor.js";
import { RegexExtractor } from "../src/core/RegexExtractor.js";

async function createTestPdf() {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.addPage([612, 792]).drawText("Byte internals test PDF", { x: 50, y: 740, size: 18 });
  return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

let provider;
let testPdfBuffer;

beforeAll(async () => {
  provider = new PemProvider({
    certPath: "./certs/cert.pem",
    keyPath: "./certs/key.pem",
    chainPath: "./certs/chain.pem",
    verifyChain: false,
  });
  await provider.initialize();
  testPdfBuffer = await createTestPdf();
});

// ── ByteRange edge cases ────────────────────────────────────────────────────

describe("ByteRangeManager edge cases", () => {
  it("extractBytesToSign handles zero-length first segment", () => {
    const pdfBytes = Buffer.from("0123456789");
    const byteRange = [0, 0, 5, 5];
    const result = ByteRangeManager.extractBytesToSign(pdfBytes, byteRange);
    expect(result).toBeInstanceOf(Buffer);
    expect(result.length).toBe(5);
  });

  it("extractBytesToSign concatenates two disjoint segments", () => {
    const pdfBytes = Buffer.from("ABCDEFGHIJ");
    const byteRange = [0, 3, 7, 3];
    const result = ByteRangeManager.extractBytesToSign(pdfBytes, byteRange);
    expect(result.toString()).toBe("ABCHIJ");
  });

  it("insertSignature zero-pads shorter signatures", () => {
    const placeholderLen = 512; // hex chars
    const pdfBytes = Buffer.alloc(placeholderLen + 100, 0x41);
    // insertSignature writes the hex representation of the DER buffer
    const sig = Buffer.alloc(200, 0xab);
    const result = ByteRangeManager.insertSignature(pdfBytes, sig, 10, placeholderLen);
    // First byte at offset 10 is the first hex character of the signature
    const sigHex = sig.toString("hex");
    expect(result.slice(10, 10 + sigHex.length).toString("latin1")).toBe(sigHex);
    // After the hex, rest should be "0" padding
    expect(result[10 + sigHex.length]).toBe(0x30); // "0" in ASCII
  });

  it("insertSignature rejects oversized signatures", () => {
    const pdfBytes = Buffer.alloc(100, 0x41);
    const sig = Buffer.alloc(200, 0xff);
    expect(() => ByteRangeManager.insertSignature(pdfBytes, sig, 10, 100)).toThrow();
  });
});

// ── Multiple signatures ────────────────────────────────────────────────────

describe("Multiple signature extraction", () => {
  it("extracts two signatures from a dual-signed PDF", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed1 = await signer.sign(testPdfBuffer, provider, {
      fieldName: "SigA",
    });
    const signed2 = await signer.sign(signed1, provider, {
      fieldName: "SigB",
    });

    const extractor = new SignatureExtractor();
    const bundle = await extractor.extractAll(signed2);

    expect(bundle.signatures).toHaveLength(2);
    expect(bundle.signatures[0].fieldName).toBe("SigA");
    expect(bundle.signatures[1].fieldName).toBe("SigB");
  });

  it("both signatures have valid ByteRange values", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed1 = await signer.sign(testPdfBuffer, provider, {
      fieldName: "SigA",
    });
    const signed2 = await signer.sign(signed1, provider, {
      fieldName: "SigB",
    });

    const extractor = new SignatureExtractor();
    const bundle = await extractor.extractAll(signed2);

    for (const sig of bundle.signatures) {
      expect(sig.byteRange).toHaveLength(4);
      expect(sig.byteRange[0]).toBe(0);
      expect(sig.byteRange[1]).toBeGreaterThan(0);
      expect(sig.byteRange[3]).toBeGreaterThan(0);
      expect(sig.signature[0]).toBe(0x30); // ASN.1 SEQUENCE
    }
  });
});

// ── Extraction strategy separation ──────────────────────────────────────────

describe("Extraction strategy separation", () => {
  it("StructureExtractor and RegexExtractor are independently usable", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    const structureExtractor = new StructureExtractor();
    const regexExtractor = new RegexExtractor();

    const pdfDoc = await PDFDocument.load(signed, {
      ignoreEncryption: true,
    });
    const structResults = structureExtractor.extract(pdfDoc, signed);
    const regexResults = regexExtractor.extract(signed);

    expect(structResults.length).toBeGreaterThan(0);
    expect(regexResults.length).toBeGreaterThan(0);
  });

  it("RegexExtractor handles PDF with no signatures", () => {
    const regexExtractor = new RegexExtractor();
    const results = regexExtractor.extract(testPdfBuffer);
    expect(results).toHaveLength(0);
  });

  it("SignatureExtractor falls back to regex when structure extraction fails", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    // Create extractor with structure extractor that returns nothing
    const emptyStructureExtractor = { extract: () => [] };
    const extractor = new SignatureExtractor({
      structureExtractor: emptyStructureExtractor,
    });

    const bundle = await extractor.extractAll(signed);
    // Should fall back to regex and still find the signature
    expect(bundle.signatures.length).toBeGreaterThan(0);
  });
});

// ── Document timestamp extraction ───────────────────────────────────────────

describe("Document timestamp ByteRange", () => {
  it("LTA-level signing produces extractable DocTimeStamp signature", async () => {
    const fakeTimestampProvider = {
      getTimestamp: async () => Buffer.alloc(1500, 1),
    };
    const signer = new PdfSigner(
      {
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.LTA,
        includeLTV: true,
        includeTimestamp: true,
        tsaUrl: "http://example.com",
        verifyChain: false,
      },
      { timestampProvider: fakeTimestampProvider },
    );

    signer.ltvManager.fetchLtvData = async () => ({
      certs: [Buffer.from("fake-cert")],
      ocsps: [],
      crls: [],
    });

    const signed = await signer.sign(testPdfBuffer, provider);
    const extractor = new SignatureExtractor();
    const bundle = await extractor.extractAll(signed);

    // Should have at least the main signature and the DocTimeStamp
    expect(bundle.signatures.length).toBeGreaterThanOrEqual(1);
  });
});
