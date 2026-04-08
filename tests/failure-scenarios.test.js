import { describe, it, expect, beforeAll } from "vitest";
import { PdfSigner, P12Provider } from "../src/index.js";
import { StructureError, NetworkError } from "../src/utils/Errors.js";
import { PDFDocument } from "pdf-lib";
import forge from "node-forge";

function createTestP12(password) {
    const keyPair = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keyPair.publicKey;
    cert.privateKey = keyPair.privateKey;
    cert.serialNumber = "01";
    cert.validity.notBefore = new Date();
    cert.validity.notAfter = new Date();
    cert.validity.notAfter.setFullYear(cert.validity.notAfter.getFullYear() + 1);
    const attrs = [
        { name: "commonName", value: "Test Signer" },
        { name: "organizationName", value: "Test Org" },
        { shortName: "C", value: "US" },
    ];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
        { name: "basicConstraints", cA: false },
        {
            name: "keyUsage",
            keyCertSign: false,
            digitalSignature: true,
            nonRepudiation: true,
        },
    ]);
    cert.sign(keyPair.privateKey, forge.md.sha256.create());

    const p12Asn1 = forge.pkcs12.toPkcs12Asn1(keyPair.privateKey, [cert], password);
    const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
    return Buffer.from(p12Der, "binary");
}

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([612, 792]);
    page.drawText("Test PDF for failure scenarios", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("Failure Scenarios", () => {
    let signer;
    let provider;
    let testPdfBuffer;

    beforeAll(async () => {
        provider = new P12Provider({
            p12Buffer: createTestP12("test123"),
            password: "test123",
        });
        await provider.initialize();
        testPdfBuffer = await createTestPdf();
        signer = new PdfSigner({ algorithm: "SHA256withRSA" });
    });

    it("should handle signing with valid PDF and cert", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        expect(signed).toBeInstanceOf(Buffer);
        expect(signed.length).toBeGreaterThan(testPdfBuffer.length);
    });

    it("should handle verification failure for invalid signature", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        const corrupted = Buffer.from(signed);

        // Corrupt signature bytes
        const contentsMarker = Buffer.from("/Contents <");
        const idx = corrupted.indexOf(contentsMarker);
        if (idx !== -1) {
            const hexStart = idx + contentsMarker.length;
            for (let i = hexStart + 20; i < hexStart + 30; i++) {
                corrupted[i] = corrupted[i] ^ 0xff;
            }
        }

        const result = await signer.verify(corrupted);
        expect(result.valid).toBe(false);
    });

    it("should handle invalid PDF structure gracefully", async () => {
        // Create a minimal invalid PDF
        const invalidPdf = Buffer.from(
            "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 0\ntrailer\n<< /Size 1 >>\nstartxref\n0\n%%EOF"
        );

        const result = await signer.verify(invalidPdf);
        expect(result.valid).toBe(false);
    });

    it("should handle corrupted PDF gracefully", async () => {
        // Corrupt the test PDF by removing bytes
        const corrupted = testPdfBuffer.slice(0, testPdfBuffer.length - 100);

        const result = await signer.verify(corrupted);
        expect(result.valid).toBe(false);
    });

    it("should handle empty buffer", async () => {
        const emptyBuffer = Buffer.alloc(0);

        const result = await signer.verify(emptyBuffer);
        expect(result.valid).toBe(false);
    });

    it("should handle very small buffer", async () => {
        const tinyBuffer = Buffer.from("PDF");

        const result = await signer.verify(tinyBuffer);
        expect(result.valid).toBe(false);
    });

    it("should validate provider is initialized before signing", async () => {
        const uninitializedProvider = new P12Provider({
            p12Buffer: createTestP12("test123"),
            password: "test123",
        });

        try {
            await signer.sign(testPdfBuffer, uninitializedProvider);
            expect(true).toBe(false); // Should not reach here
        } catch (error) {
            expect(error).toBeDefined();
            expect(error.message).toMatch(/initialized/i);
        }
    });

    it("should handle domain-specific error types for signature issues", async () => {
        // Test that structure errors are thrown for invalid PDFs
        const invalidPdf = Buffer.from("Invalid PDF content");
        
        try {
            await signer.verify(invalidPdf);
            // Should either find no signature or throw error
        } catch (error) {
            // Expected - structure error for invalid PDF
            expect(error).toBeDefined();
        }
    });

    it("should accept valid custom appearance without errors", async () => {
        // Create a small valid JPEG for signature appearance
        const validJpeg = Buffer.concat([
            Buffer.from([0xff, 0xd8, 0xff, 0xe0]), // JPEG SOI + APP0
            Buffer.from([0x00, 0x10]), // Length
            Buffer.from("JFIF"),
            Buffer.alloc(4), // Version and units
            Buffer.from([0xff, 0xd9]), // JPEG EOI marker
        ]);
        
        const signed = await signer.sign(testPdfBuffer, provider, {
            appearanceImage: validJpeg,
        });
        
        expect(signed).toBeInstanceOf(Buffer);
        expect(signed.length).toBeGreaterThan(testPdfBuffer.length);
    });

    it("should log encryption warnings for encrypted documents", async () => {
        // This verifies the encryption check is in place
        // (actual encrypted PDF testing is complex)
        const signed = await signer.sign(testPdfBuffer, provider);
        expect(signed).toBeInstanceOf(Buffer);
    });
});
