// tests/eidas-compliance.test.js
/**
 * EU Regulation 910/2014 (eIDAS) Compliance Tests
 *
 * These tests verify that the PDF signer produces signatures compliant with:
 * - EU Regulation 910/2014 (eIDAS)
 * - ETSI EN 319 142-1 (PAdES)
 * - ETSI EN 319 122-1 (CAdES)
 */

import { describe, it, expect, beforeAll } from "vitest";
import { PDFDocument, PDFName } from "pdf-lib";
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { buildSigningCertificateV2Attribute, isPAdESBaselineCompliant, getPAdESSubFilter } from "../src/core/eidas.js";
import { CertificateUtils } from "../src/utils/CertificateUtils.js";
import { BufferUtils } from "../src/utils/BufferUtils.js";

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([612, 792]);
    page.drawText("eIDAS Compliance Test Document", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("EU Regulation 910/2014 (eIDAS) Compliance", () => {
    let provider;
    let testPdfBuffer;

    beforeAll(async () => {
        provider = new PemProvider({
            certPath: "./certs/cert.pem",
            keyPath: "./certs/key.pem",
            verifyChain: false,
        });
        await provider.initialize();
        testPdfBuffer = await createTestPdf();
    });

    describe("PAdES-B-Baseline Compliance", () => {
        it("should create signature with ETSI.CAdES.detached SubFilter", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.BASELINE,
                verifyChain: false,
            });

            const signed = await signer.sign(testPdfBuffer, provider, {
                reason: "eIDAS Test",
                location: "EU",
            });

            // Load and verify SubFilter
            const pdfDoc = await PDFDocument.load(signed, { ignoreEncryption: true });
            const acroForm = pdfDoc.catalog.lookup(PDFName.of("AcroForm"));
            const fields = acroForm.lookup(PDFName.of("Fields"));
            const sigField = pdfDoc.context.lookup(fields.get(0));
            const sigDict = pdfDoc.context.lookup(sigField.get(PDFName.of("V")));
            const subFilter = sigDict.get(PDFName.of("SubFilter"))?.toString();

            expect(subFilter).toBe("/ETSI.CAdES.detached");
        });

        it("should include signing-certificate-v2 attribute", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.BASELINE,
                verifyChain: false,
            });

            const signed = await signer.sign(testPdfBuffer, provider, {
                reason: "eIDAS Test",
            });

            // Extract and verify CMS structure
            const pdfDoc = await PDFDocument.load(signed, { ignoreEncryption: true });
            const acroForm = pdfDoc.catalog.lookup(PDFName.of("AcroForm"));
            const fields = acroForm.lookup(PDFName.of("Fields"));
            const sigField = pdfDoc.context.lookup(fields.get(0));
            const sigDict = pdfDoc.context.lookup(sigField.get(PDFName.of("V")));
            const contents = sigDict.get(PDFName.of("Contents"));
            const cmsBuffer = Buffer.from(contents.toString().slice(1, -1), "hex");

            // Parse CMS
            const cms = pkijs.ContentInfo.fromBER(BufferUtils.toArrayBuffer(cmsBuffer));
            const signedData = new pkijs.SignedData({ schema: cms.content });

            // Check for signing-certificate-v2 attribute
            const signerInfo = signedData.signerInfos[0];
            const signedAttrs = signerInfo.signedAttrs;

            expect(signedAttrs).toBeDefined();

            const hasSigningCertV2 = signedAttrs.attributes.some(
                attr => attr.type === "1.2.840.113549.1.9.16.2.47"
            );

            expect(hasSigningCertV2).toBe(true);
        });

        it("should include required signed attributes", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.BASELINE,
                verifyChain: false,
            });

            const signed = await signer.sign(testPdfBuffer, provider);

            // Extract CMS
            const pdfDoc = await PDFDocument.load(signed, { ignoreEncryption: true });
            const acroForm = pdfDoc.catalog.lookup(PDFName.of("AcroForm"));
            const fields = acroForm.lookup(PDFName.of("Fields"));
            const sigField = pdfDoc.context.lookup(fields.get(0));
            const sigDict = pdfDoc.context.lookup(sigField.get(PDFName.of("V")));
            const contents = sigDict.get(PDFName.of("Contents"));
            const cmsBuffer = Buffer.from(contents.toString().slice(1, -1), "hex");

            const cms = pkijs.ContentInfo.fromBER(BufferUtils.toArrayBuffer(cmsBuffer));
            const signedData = new pkijs.SignedData({ schema: cms.content });
            const signerInfo = signedData.signerInfos[0];
            const signedAttrs = signerInfo.signedAttrs;

            // Required attributes per ETSI EN 319 122-1
            const contentTypeAttr = signedAttrs.attributes.find(
                attr => attr.type === "1.2.840.113549.1.9.3"
            );
            const messageDigestAttr = signedAttrs.attributes.find(
                attr => attr.type === "1.2.840.113549.1.9.4"
            );

            expect(contentTypeAttr).toBeDefined();
            expect(messageDigestAttr).toBeDefined();
        });
    });

    describe("eIDAS Levels", () => {
        it("should support legacy level (non-eIDAS)", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.LEGACY,
                verifyChain: false,
            });

            const signed = await signer.sign(testPdfBuffer, provider);
            const result = await signer.verify(signed);

            expect(result.valid).toBe(true);
        });

        it("should support baseline level (PAdES-B)", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.BASELINE,
                verifyChain: false,
            });

            const signed = await signer.sign(testPdfBuffer, provider);
            const result = await signer.verify(signed);

            expect(result.valid).toBe(true);
        });

        it("should support T-level with timestamp", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.T,
                tsaUrl: process.env.TSA_URL || "http://timestamp.digicert.com",
                verifyChain: false,
            });

            // Skip if no TSA URL available
            if (!signer.timestampProvider) {
                return;
            }

            try {
                const signed = await signer.sign(testPdfBuffer, provider);
                const result = await signer.verify(signed);

                expect(result.valid).toBe(true);
            } catch (error) {
                // Skip test if TSA server is unreachable (network/external dependency)
                if (error.message?.includes("Timestamp request failed") ||
                    error.message?.includes("No response received") ||
                    error.message?.includes("ECONNREFUSED") ||
                    error.message?.includes("fetch failed")) {
                    console.log("  Skipping: TSA server unavailable");
                    return;
                }
                throw error;
            }
        });
    });

    describe("ESSCertIDv2 Structure", () => {
        it("should build correct ESSCertIDv2 with issuer serial", async () => {
            const certPem = await provider.getCertificate();
            const cert = CertificateUtils.fromPem(certPem);

            const essCertId = buildSigningCertificateV2Attribute(cert, "SHA-256");

            expect(essCertId).toBeDefined();
            expect(essCertId.type).toBe("1.2.840.113549.1.9.16.2.47");
            expect(essCertId.values.length).toBe(1);
        });
    });

    describe("Compliance Validation", () => {
        it("should validate PAdES-Baseline compliance", () => {
            const compliant = isPAdESBaselineCompliant({
                subFilter: "ETSI.CAdES.detached",
                hasSigningCertificateV2: true,
                hasContentType: true,
                hasMessageDigest: true,
            });

            expect(compliant).toBe(true);
        });

        it("should reject non-compliant legacy SubFilter", () => {
            const compliant = isPAdESBaselineCompliant({
                subFilter: "adbe.pkcs7.detached",
                hasSigningCertificateV2: true,
                hasContentType: true,
                hasMessageDigest: true,
            });

            expect(compliant).toBe(false);
        });

        it("should get correct SubFilter for each level", () => {
            expect(getPAdESSubFilter(EIDAS_LEVELS.LEGACY)).toBe("adbe.pkcs7.detached");
            expect(getPAdESSubFilter(EIDAS_LEVELS.BASELINE)).toBe("ETSI.CAdES.detached");
            expect(getPAdESSubFilter(EIDAS_LEVELS.T)).toBe("ETSI.CAdES.detached");
            expect(getPAdESSubFilter(EIDAS_LEVELS.LT)).toBe("ETSI.CAdES.detached");
            expect(getPAdESSubFilter(EIDAS_LEVELS.LTA)).toBe("ETSI.CAdES.detached");
        });
    });

    describe("Signature Verification", () => {
        it("should verify eIDAS-compliant signatures", async () => {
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
            expect(result.signerInfo).toBeDefined();
            expect(result.eidasCompliance).toBeDefined();
            expect(result.eidasCompliance.padesBaseline).toBe(true);
        });
    });
});
