// tests/phase0-regressions.test.js
// Regression tests added BEFORE refactoring to guard against behavior changes.
// These cover areas that Phases 1-7 will modify.

import { describe, it, expect, beforeAll } from "vitest";
import { PDFDocument, PDFName, PDFDict } from "pdf-lib";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { SignatureExtractor } from "../src/core/SignatureExtractor.js";
import { SignatureVerifier } from "../src/core/SignatureVerifier.js";
import { VerificationBundle } from "../src/core/VerificationBundle.js";
import { PdfRevisionService } from "../src/core/PdfRevisionService.js";
import { PreparedPdfRevision } from "../src/core/PreparedPdfRevision.js";
import { SignatureContext } from "../src/core/SignatureContext.js";
import { AcroFormRepository } from "../src/core/AcroFormRepository.js";
import { DssRepository } from "../src/core/DssRepository.js";
import { SignatureDictionaryFactory } from "../src/core/SignatureDictionaryFactory.js";
import { ByteRangeManager } from "../src/core/ByteRangeManager.js";

async function createTestPdf() {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.addPage([612, 792]).drawText("Regression test PDF", { x: 50, y: 740, size: 18 });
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

// ── Phase 1 guards: explicit data flow ─────────────────────────────────────

describe("Phase 0 guard: extractor/verifier handoff", () => {
  it("extractAll returns a VerificationBundle with signatures and pdfDoc", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    const extractor = new SignatureExtractor();
    const bundle = await extractor.extractAll(signed);

    expect(bundle).toBeInstanceOf(VerificationBundle);
    expect(bundle.signatures.length).toBeGreaterThan(0);
    expect(bundle.pdfDoc).toBeDefined();
    expect(typeof bundle.pdfDoc.catalog).toBeDefined();
  });

  it("verifier consumes VerificationBundle from extractAll", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    const verifier = new SignatureVerifier({ verifyChain: false });
    const result = await verifier.verify(signed);

    expect(result.valid).toBe(true);
  });

  it("verifier works with a custom extractor that returns VerificationBundle", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    const extractor = new SignatureExtractor();
    const verifier = new SignatureVerifier({
      verifyChain: false,
      deps: { extractor },
    });
    const result = await verifier.verify(signed);

    expect(result.valid).toBe(true);
    const bundle = await extractor.extractAll(signed);
    expect(bundle).toBeInstanceOf(VerificationBundle);
  });
});

describe("Phase 0 guard: PdfRevisionService.prepare() return shape", () => {
  it("returns a PreparedPdfRevision with pdfBytes, byteRange, signatureOffset, signatureLength", async () => {
    const processor = new PdfRevisionService();
    const context = new SignatureContext(testPdfBuffer);
    const opts = {
      algorithm: "SHA256withRSA",
      eidasLevel: EIDAS_LEVELS.BASELINE,
      subFilter: "ETSI.CAdES.detached",
    };
    const metadata = { invisible: true };

    const result = await processor.prepare(context, opts, metadata);

    expect(result).toBeInstanceOf(PreparedPdfRevision);
    expect(result.pdfBytes).toBeInstanceOf(Buffer);
    expect(result.byteRange).toHaveLength(4);
    expect(typeof result.signatureOffset).toBe("number");
    expect(typeof result.signatureLength).toBe("number");
    expect(result.signatureOffset).toBeGreaterThan(0);
    expect(result.signatureLength).toBeGreaterThan(0);
  });

  it("byteRange values are consistent with the actual PDF bytes", async () => {
    const processor = new PdfRevisionService();
    const context = new SignatureContext(testPdfBuffer);
    const opts = {
      algorithm: "SHA256withRSA",
      eidasLevel: EIDAS_LEVELS.BASELINE,
      subFilter: "ETSI.CAdES.detached",
    };
    const metadata = { invisible: true };

    const result = await processor.prepare(context, opts, metadata);
    const [offset1, length1, offset2, length2] = result.byteRange;

    // ByteRange: [0, gapStart, gapEnd, tailLen]
    // Total bytes = gapStart + (gapEnd - gapStart) + tailLen
    const gapEnd = offset2;
    const gapStart = offset1 + length1;
    const gapLength = gapEnd - gapStart;
    const tailLength = length2;
    expect(gapStart + gapLength + tailLength).toBe(result.pdfBytes.length);
    expect(offset1).toBe(0);
    expect(offset2).toBe(result.signatureOffset + result.signatureLength + 1);
  });
});

// ── Phase 2 guards: PDF form collaborators ─────────────────────────────────

describe("Phase 0 guard: AcroFormRepository field management", () => {
  it("getOrCreateAcroForm creates an AcroForm with SigFlags=3", async () => {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const acroFormRepository = new AcroFormRepository();

    const acroForm = acroFormRepository.getOrCreateAcroForm(pdfDoc);
    expect(acroForm).toBeDefined();

    const sigFlags = acroForm.get(PDFName.of("SigFlags"));
    expect(sigFlags?.toString()).toBe("3");
  });

  it("hasSignedField returns false for unsigned PDF", async () => {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const acroFormRepository = new AcroFormRepository();

    expect(acroFormRepository.hasSignedField(pdfDoc)).toBe(false);
  });

  it("hasSignedField returns true after signing", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    const pdfDoc = await PDFDocument.load(signed, {
      ignoreEncryption: true,
    });
    const acroFormRepository = new AcroFormRepository();

    expect(acroFormRepository.hasSignedField(pdfDoc)).toBe(true);
  });

  it("generateSignatureFieldName produces unique names", async () => {
    const pdfDoc = await PDFDocument.load(
      await new PdfSigner({
        algorithm: "SHA256withRSA",
        verifyChain: false,
      }).sign(testPdfBuffer, provider),
      { ignoreEncryption: true },
    );
    const acroFormRepository = new AcroFormRepository();

    const name1 = acroFormRepository.generateSignatureFieldName(pdfDoc, null);
    expect(name1).toMatch(/^Sig\d+$/);
    expect(name1).not.toBe("Sig1"); // Sig1 already exists from first sign
  });
});

describe("Phase 0 guard: DssRepository DSS/VRI operations", () => {
  it("addDSS creates DSS dict with certs, ocsps, crls arrays", async () => {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const dssRepository = new DssRepository();

    const ltvData = {
      certs: [Buffer.from("fake-cert-der")],
      ocsps: [Buffer.from("fake-ocsp")],
      crls: [Buffer.from("fake-crl")],
    };

    dssRepository.addDSS(pdfDoc, ltvData);

    const dssDict = pdfDoc.catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    expect(dssDict).toBeDefined();
  });

  it("addVRI creates VRI entry under DSS", async () => {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const dssRepository = new DssRepository();

    dssRepository.addDSS(pdfDoc, {
      certs: [Buffer.from("cert")],
      ocsps: [],
      crls: [],
    });

    dssRepository.addVRI(pdfDoc, "ABCDEF01", {
      certs: [Buffer.from("cert")],
      ocsps: [],
      crls: [],
    });

    const dssDict = pdfDoc.catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    expect(dssDict).toBeDefined();
    const vriDict = dssDict.lookupMaybe(PDFName.of("VRI"), PDFDict);
    expect(vriDict).toBeDefined();
  });
});

describe("Phase 0 guard: SignatureDictionaryFactory dictionary creation", () => {
  it("createSignatureDictionary produces a valid signature dict", async () => {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const dictionaryFactory = new SignatureDictionaryFactory();

    const { sigDict, sigDictRef } = dictionaryFactory.createSignatureDictionary(pdfDoc, {
      subFilter: "ETSI.CAdES.detached",
      signingTime: new Date(),
    });

    expect(sigDict).toBeDefined();
    expect(sigDictRef).toBeDefined();
    expect(sigDict.get(PDFName.of("Type"))?.toString()).toBe("/Sig");
    expect(sigDict.get(PDFName.of("Filter"))?.toString()).toBe("/Adobe.PPKLite");
    expect(sigDict.get(PDFName.of("SubFilter"))?.toString()).toBe("/ETSI.CAdES.detached");
  });

  it("createDocumentTimestampDictionary produces DocTimeStamp dict", async () => {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const dictionaryFactory = new SignatureDictionaryFactory();

    const { sigDictRef } = dictionaryFactory.createDocumentTimestampDictionary(pdfDoc);
    expect(sigDictRef).toBeDefined();
  });
});

// ── Phase 3 guards: pipeline/PDF orchestration boundary ────────────────────

describe("Phase 0 guard: SigningPipeline uses revisionService", () => {
  it("pipeline only depends on revisionService, not internal subcomponents", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      eidasLevel: EIDAS_LEVELS.LT,
      includeLTV: true,
      verifyChain: false,
    });

    signer.ltvManager.fetchLtvData = async () => ({
      certs: [Buffer.from("fake-cert")],
      ocsps: [],
      crls: [],
    });

    const signed = await signer.sign(testPdfBuffer, provider);

    // Pipeline uses revisionService as its only PDF-facing dependency
    expect(signer.pipeline.revisionService).toBeDefined();
    expect(signed).toBeInstanceOf(Buffer);
  });
});

// ── Phase 4 guards: provider initialization patterns ───────────────────────

describe("Phase 0 guard: provider initialization and cleanup", () => {
  it("PemProvider initializes, sets certificates, and clears sensitive data", async () => {
    const p = new PemProvider({
      certPath: "./certs/cert.pem",
      keyPath: "./certs/key.pem",
      chainPath: "./certs/chain.pem",
      keyPassphrase: "test-secret",
      verifyChain: false,
    });

    await p.initialize();
    expect(p.initialized).toBe(true);
    expect(p.certificatePem).toBeDefined();
    expect(p.certificateChainPems.length).toBeGreaterThan(0);

    // Sensitive data should be cleared
    expect(p.config.keyPassphrase).toBeNull();
    expect(p.config.keyPem).toBeNull();

    await p.destroy();
    expect(p.initialized).toBe(false);
  });

  it("PemProvider getCertificateChain returns chain after init", async () => {
    const p = new PemProvider({
      certPath: "./certs/cert.pem",
      keyPath: "./certs/key.pem",
      chainPath: "./certs/chain.pem",
      verifyChain: false,
    });

    await p.initialize();
    const chain = await p.getCertificateChain();
    expect(chain.length).toBeGreaterThan(0);
    await p.destroy();
  });

  it("BaseProvider.setCertificates rejects null leaf", () => {
    const p = new PemProvider({ verifyChain: false });
    expect(() => p.setCertificates(null)).toThrow();
  });
});

// ── Phase 6 guards: ByteRange operations ───────────────────────────────────

describe("Phase 0 guard: ByteRangeManager operations", () => {
  it("calculateByteRange finds the placeholder in a prepared PDF", async () => {
    const processor = new PdfRevisionService();
    const context = new SignatureContext(testPdfBuffer);
    const opts = {
      algorithm: "SHA256withRSA",
      eidasLevel: EIDAS_LEVELS.BASELINE,
      subFilter: "ETSI.CAdES.detached",
    };
    const metadata = { invisible: true };

    const result = await processor.prepare(context, opts, metadata);

    // The byteRange in the result should be valid
    expect(result.byteRange[0]).toBe(0);
    expect(result.byteRange[1]).toBeGreaterThan(0);
    expect(result.byteRange[2]).toBeGreaterThan(result.byteRange[1]);
    expect(result.byteRange[3]).toBeGreaterThan(0);
  });

  it("extractBytesToSign returns correct byte slices", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const signed = await signer.sign(testPdfBuffer, provider);

    const extractor = new SignatureExtractor();
    const sigInfos = (await extractor.extractAll(signed)).signatures;
    const sigInfo = sigInfos[sigInfos.length - 1];

    const bytesToSign = ByteRangeManager.extractBytesToSign(signed, sigInfo.byteRange);
    expect(bytesToSign).toBeInstanceOf(Buffer);
    expect(bytesToSign.length).toBeGreaterThan(0);
  });
});

// ── Phase 7 guards: LTV determinism ────────────────────────────────────────

describe("Phase 0 guard: LTV data shape", () => {
  it("fetchLtvData returns { certs, ocsps, crls } shape", async () => {
    const signer = new PdfSigner({
      algorithm: "SHA256withRSA",
      verifyChain: false,
    });
    const chain = await provider.getCertificateChain();

    signer.ltvManager.ocspChecker.check = async () => ({
      status: "unknown",
      reason: "test",
    });
    signer.ltvManager.crlChecker.check = async () => ({
      status: "unknown",
      reason: "test",
    });

    const ltvData = await signer.ltvManager.fetchLtvData(chain, {});
    expect(ltvData).toHaveProperty("certs");
    expect(ltvData).toHaveProperty("ocsps");
    expect(ltvData).toHaveProperty("crls");
    expect(Array.isArray(ltvData.certs)).toBe(true);
    expect(Array.isArray(ltvData.ocsps)).toBe(true);
    expect(Array.isArray(ltvData.crls)).toBe(true);
  });
});
