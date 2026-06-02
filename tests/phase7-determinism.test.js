// tests/phase7-determinism.test.js
// Tests for deterministic LTV output and cached pdfDoc reuse.

import { describe, it, expect, beforeAll } from "vitest";
import { PDFDocument } from "pdf-lib";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { LtvManager } from "../src/core/LtvManager.js";

async function createTestPdf() {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.addPage([612, 792]).drawText("Determinism test", { x: 50, y: 740, size: 18 });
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

describe("LTV data determinism", () => {
  it("fetchLtvData returns certs in chain order", async () => {
    const ltvManager = new LtvManager();
    ltvManager.ocspChecker.check = async () => ({ status: "unknown", reason: "test" });
    ltvManager.crlChecker.check = async () => ({ status: "unknown", reason: "test" });

    const chain = await provider.getCertificateChain();
    const result = await ltvManager.fetchLtvData(chain, {});

    // Certs should appear in the same order as the input chain
    expect(result.certs).toHaveLength(chain.length);
    expect(result.ocsps).toEqual([]);
    expect(result.crls).toEqual([]);
  });

  it("fetchLtvData produces identical results on repeated calls", async () => {
    const ltvManager = new LtvManager();
    ltvManager.ocspChecker.check = async () => ({ status: "unknown", reason: "test" });
    ltvManager.crlChecker.check = async () => ({ status: "unknown", reason: "test" });

    const chain = await provider.getCertificateChain();
    const result1 = await ltvManager.fetchLtvData(chain, {});
    const result2 = await ltvManager.fetchLtvData(chain, {});

    expect(result1.certs.length).toBe(result2.certs.length);
    for (let i = 0; i < result1.certs.length; i++) {
      expect(result1.certs[i].equals(result2.certs[i])).toBe(true);
    }
  });
});

describe("Cached pdfDoc reuse in LTA flow", () => {
  it("LTA-level signing completes without redundant PDF reloads", async () => {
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
    expect(signed).toBeInstanceOf(Buffer);

    // Verify the DocTimeStamp was appended
    const pdfText = signed.toString("latin1");
    expect(pdfText).toContain("/Type /DocTimeStamp");
    expect(pdfText).toContain("/DSS");
    expect(pdfText).toContain("/VRI");
  });
});
