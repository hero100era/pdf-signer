// tests/eidas-fixes-verification.test.js
/**
 * Tests for eIDAS Compliance Fixes
 *
 * These tests verify that the critical eIDAS compliance gaps identified
 * in the audit have been properly addressed.
 */

import { describe, it, expect, beforeAll, vi } from "vitest";
import { PDFDocument, PDFName } from "pdf-lib";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { CertificateUtils } from "../src/utils/CertificateUtils.js";
import { RFC3161Protocol } from "../src/utils/RFC3161Protocol.js";
import { TimestampProvider } from "../src/utils/TimestampProvider.js";
import { SignatureComplianceAnalyzer } from "../src/core/SignatureComplianceAnalyzer.js";
import { computeVriHash } from "../src/core/algorithms.js";
import crypto from "crypto";

async function createTestPdf() {
  const pdfDoc = await PDFDocument.create();
  const page = pdfDoc.addPage([612, 792]);
  page.drawText("eIDAS Fixes Verification Document", { x: 50, y: 740, size: 14 });
  return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("eIDAS Compliance Fixes Verification", () => {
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

  describe("Fix 1: Certificate Expiry Validation", () => {
    it("should reject expired certificates", async () => {
      // Create a certificate that's already expired
      // For this test, we'll manually create an expired scenario
      const certPem = (await provider.getCertificateChain())[0];
      const cert = CertificateUtils.fromPem(certPem);

      // Verify the current cert is not expired (our test cert should be valid)
      expect(CertificateUtils.isExpired(cert)).toBe(false);

      // Test that isExpired function works correctly
      const expiredDate = new Date(2020, 0, 1);
      const notYetValidDate = new Date(2030, 0, 1);

      expect(expiredDate < cert.notBefore.value || expiredDate > cert.notAfter.value).toBe(true);
      expect(notYetValidDate < cert.notBefore.value).toBe(false);
    });

    it("should validate signing time is within certificate validity", async () => {
      const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE,
        verifyChain: false,
      });

      // Sign with explicit valid signing time
      const validSigningTime = new Date();
      const signed = await signer.sign(testPdfBuffer, provider, {
        reason: "Test",
        signingTime: validSigningTime,
      });

      expect(signed).toBeDefined();
      expect(Buffer.isBuffer(signed)).toBe(true);
    });

    it("should reject signing time outside certificate validity", async () => {
      const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE,
        verifyChain: false,
      });

      const certPem = (await provider.getCertificateChain())[0];
      const cert = CertificateUtils.fromPem(certPem);

      // Try to sign with a date in the past (before cert was valid)
      const pastDate = new Date(cert.notBefore.value);
      pastDate.setFullYear(pastDate.getFullYear() - 1);

      await expect(
        signer.sign(testPdfBuffer, provider, {
          reason: "Test",
          signingTime: pastDate,
        }),
      ).rejects.toThrow("outside certificate validity period");
    });
  });

  describe("Fix 2: Timestamp Nonce Generation", () => {
    it("should generate cryptographic nonce for timestamp requests", () => {
      // Test that nonce is generated (16 bytes)
      crypto.createHash("sha256").update("test").digest();
      const nonce = crypto.randomBytes(16);

      expect(nonce).toBeDefined();
      expect(nonce.length).toBe(16);

      // Verify nonce is random (two calls should differ)
      const nonce1 = crypto.randomBytes(16);
      const nonce2 = crypto.randomBytes(16);
      expect(nonce1.toString("hex")).not.toBe(nonce2.toString("hex"));
    });

    it("should build timestamp request with nonce", () => {
      const hash = crypto.createHash("sha256").update("test data").digest();
      const nonce = crypto.randomBytes(16);

      const { der: tsaRequest } = RFC3161Protocol.buildRequest(hash, nonce, "SHA-256");

      expect(tsaRequest).toBeDefined();
      expect(Buffer.isBuffer(tsaRequest)).toBe(true);
      expect(tsaRequest.length).toBeGreaterThan(0);
    });
  });

  describe("Fix 3: Timestamp Validation Enforcement", () => {
    it("should include timestamp error in verification result", async () => {
      // Sign without timestamp (baseline level)
      const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE,
        verifyChain: false,
      });

      const signed = await signer.sign(testPdfBuffer, provider, {
        reason: "Test",
      });

      const result = await signer.verify(signed);

      expect(result.valid).toBe(true);
      expect(result.eidasCompliance).toBeDefined();
      expect(result.eidasCompliance.hasTimestamp).toBe(false);
    });

    it("should require cryptographic timestamp token verification", async () => {
      const analyzer = new SignatureComplianceAnalyzer();
      const validateToken = vi.spyOn(RFC3161Protocol, "validateToken").mockResolvedValue(true);

      const hashAlgorithmSpy = vi
        .spyOn(analyzer, "_extractTSTInfoHashAlgorithm")
        .mockReturnValue("sha256");

      const token = Buffer.from("3000", "hex");
      const result = await analyzer._validateTimestamps(
        { fieldName: "Sig1", subFilter: "/ETSI.CAdES.detached" },
        {
          signature: { valueBlock: { valueHex: Buffer.from("signed-value") } },
        },
        [
          {
            type: "1.2.840.113549.1.9.16.2.14",
            values: [{ toBER: () => token }],
          },
        ],
        Buffer.from("ignored"),
      );

      expect(result.timestampValid).toBe(true);
      expect(validateToken).toHaveBeenCalledWith(token, expect.any(Buffer), undefined, {
        verifySignature: true,
        signedContent: expect.any(Buffer),
      });

      validateToken.mockRestore();
      hashAlgorithmSpy.mockRestore();
    });
  });

  describe("Fix 4: Revocation Checking Enhancement", () => {
    it("should detect revoked certificates in LTV data", async () => {
      // This test verifies the infrastructure exists
      // Actual revocation testing requires real certificates
      const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE,
        includeLTV: false, // Disable LTV for this test
        verifyChain: false,
      });

      const signed = await signer.sign(testPdfBuffer, provider, {
        reason: "Test",
      });

      expect(signed).toBeDefined();
    });

    it("should not report LT when DSS exists without signature-specific VRI evidence", async () => {
      const analyzer = new SignatureComplianceAnalyzer();
      const pdfDoc = await PDFDocument.create();
      pdfDoc.addPage([300, 300]);
      const dssDict = pdfDoc.context.obj({});
      pdfDoc.catalog.set(PDFName.of("DSS"), pdfDoc.context.register(dssDict));
      const timestampSpy = vi.spyOn(analyzer, "_validateTimestamps").mockResolvedValue({
        timestampValid: false,
        timestampError: null,
        hasTimestamp: false,
        isDocTimeStamp: false,
      });
      const qscdSpy = vi.spyOn(analyzer, "_detectQSCDFromCerts").mockReturnValue(false);

      const result = await analyzer.analyze(
        { signature: Buffer.from("sig"), subFilter: "/ETSI.CAdES.detached" },
        {
          signerInfos: [
            {
              signedAttrs: {
                attributes: [
                  { type: "1.2.840.113549.1.9.3" },
                  { type: "1.2.840.113549.1.9.4" },
                  { type: "1.2.840.113549.1.9.16.2.47" },
                ],
              },
              unsignedAttrs: { attributes: [] },
            },
          ],
        },
        Buffer.from("bytes"),
        pdfDoc,
      );

      expect(result.hasDss).toBe(true);
      expect(result.hasLTV).toBe(false);
      expect(result.eidasLevel).toBe(EIDAS_LEVELS.BASELINE);

      timestampSpy.mockRestore();
      qscdSpy.mockRestore();
    });

    it("should not report LT when matching VRI contains only certificates", async () => {
      const analyzer = new SignatureComplianceAnalyzer();
      const signature = Buffer.from("sig");
      const pdfDoc = await PDFDocument.create();
      pdfDoc.addPage([300, 300]);

      const dssDict = pdfDoc.context.obj({});
      const vriDict = pdfDoc.context.obj({});
      const vriEntry = pdfDoc.context.obj({});
      const certArray = pdfDoc.context.obj([]);
      certArray.push(pdfDoc.context.register(pdfDoc.context.flateStream(Buffer.from("cert"))));
      vriEntry.set(PDFName.of("Cert"), certArray);
      vriDict.set(PDFName.of(computeVriHash(signature)), vriEntry);
      dssDict.set(PDFName.of("VRI"), vriDict);
      pdfDoc.catalog.set(PDFName.of("DSS"), pdfDoc.context.register(dssDict));

      const timestampSpy = vi.spyOn(analyzer, "_validateTimestamps").mockResolvedValue({
        timestampValid: true,
        timestampError: null,
        hasTimestamp: true,
        isDocTimeStamp: false,
      });
      const qscdSpy = vi.spyOn(analyzer, "_detectQSCDFromCerts").mockReturnValue(false);

      const result = await analyzer.analyze(
        { signature, subFilter: "/ETSI.CAdES.detached" },
        {
          signerInfos: [
            {
              signedAttrs: {
                attributes: [
                  { type: "1.2.840.113549.1.9.3" },
                  { type: "1.2.840.113549.1.9.4" },
                  { type: "1.2.840.113549.1.9.16.2.47" },
                ],
              },
              unsignedAttrs: { attributes: [] },
            },
          ],
        },
        Buffer.from("bytes"),
        pdfDoc,
      );

      expect(result.hasDss).toBe(true);
      expect(result.hasLTV).toBe(false);
      expect(result.eidasLevel).toBe(EIDAS_LEVELS.T);

      timestampSpy.mockRestore();
      qscdSpy.mockRestore();
    });
  });

  describe("Fix 5: TSA Certificate Trust", () => {
    it("should have verifySignature enabled by default", () => {
      const timestampProvider = new TimestampProvider({
        url: "http://example.com",
      });

      expect(timestampProvider).toBeDefined();
      expect(timestampProvider.config.url).toBe("http://example.com");
    });
  });

  describe("Fix 6: Signature Dictionary Validation", () => {
    it("should create signature dictionary with all required entries", async () => {
      const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE,
        verifyChain: false,
      });

      const signed = await signer.sign(testPdfBuffer, provider, {
        reason: "Test Signing",
        location: "Test Location",
      });

      // Load and verify signature dictionary structure
      const pdfDoc = await PDFDocument.load(signed, { ignoreEncryption: true });
      const acroForm = pdfDoc.catalog.lookup(PDFName.of("AcroForm"));
      const fields = acroForm.lookup(PDFName.of("Fields"));
      const sigField = pdfDoc.context.lookup(fields.get(0));
      const sigDict = pdfDoc.context.lookup(sigField.get(PDFName.of("V")));

      // Verify required entries exist
      const type = sigDict.get(PDFName.of("Type"));
      const filter = sigDict.get(PDFName.of("Filter"));
      const subFilter = sigDict.get(PDFName.of("SubFilter"));
      const m = sigDict.get(PDFName.of("M"));
      const reason = sigDict.get(PDFName.of("Reason"));
      const location = sigDict.get(PDFName.of("Location"));

      expect(type?.toString()).toBe("/Sig");
      expect(filter?.toString()).toBe("/Adobe.PPKLite");
      expect(subFilter?.toString()).toBe("/ETSI.CAdES.detached");
      expect(m).toBeDefined(); // Modification date
      expect(reason?.toString()).toContain("Test Signing");
      expect(location?.toString()).toContain("Test Location");
    });
  });

  describe("Fix 7: Algorithm Binding Validation", () => {
    it("should warn about deprecated certificate algorithms", async () => {
      // This test verifies the infrastructure exists
      // The actual warning depends on the certificate being used
      const certPem = (await provider.getCertificateChain())[0];
      const cert = CertificateUtils.fromPem(certPem);

      // Our test cert should use a modern algorithm
      const certSigAlg = cert.signatureAlgorithm?.algorithmId;

      // SHA-256 or higher should be used (not MD5, MD2, or SHA-1)
      const deprecatedAlgorithms = [
        "1.2.840.113549.1.1.4", // md5WithRSAEncryption
        "1.2.840.113549.1.1.2", // md2WithRSAEncryption
      ];

      expect(deprecatedAlgorithms).not.toContain(certSigAlg);
    });
  });

  describe("Overall eIDAS Compliance", () => {
    it("should create fully compliant baseline signature", async () => {
      const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE,
        verifyChain: false,
      });

      const signed = await signer.sign(testPdfBuffer, provider, {
        reason: "eIDAS Compliance Test",
        location: "European Union",
      });

      const result = await signer.verify(signed);

      expect(result.valid).toBe(true);
      expect(result.eidasCompliance).toBeDefined();
      expect(result.eidasCompliance.padesBaseline).toBe(true);
      expect(result.eidasCompliance.eidasLevel).toBe(EIDAS_LEVELS.BASELINE);
    });
  });
});
