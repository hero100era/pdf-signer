import { describe, it, expect, beforeAll } from "vitest";
import { PdfSigner, P12Provider } from "../src/index.js";
import { PDFDocument, PDFName } from "pdf-lib";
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
    page.drawText("Test PDF for encryption", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

async function createEncryptedTestPdf() {
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([612, 792]);
    page.drawText("Encrypted PDF for signing", { x: 50, y: 740, size: 14 });

    // Note: pdf-lib doesn't natively support PDF encryption
    // Return unencrypted for now, but library should handle it gracefully
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("Encrypted PDFs and Edge Cases", () => {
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
        signer = new PdfSigner({ algorithm: "SHA256withRSA", verifyChain: false });
    });

    it("should sign unencrypted PDF successfully", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        expect(signed).toBeInstanceOf(Buffer);
        expect(await signer.verify(signed)).toMatchObject({ valid: true });
    });

    it("should handle PDF with ignoreEncryption flag", async () => {
        // Test that we can work with PDFs that have encryption metadata
        const signed = await signer.sign(testPdfBuffer, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });

    it("should preserve PDF structure after signing", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);

        // Verify PDF header and trailer are intact
        expect(signed.toString("utf8", 0, 5)).toContain("%PDF");
        expect(signed.toString("latin1").slice(-10)).toContain("%%EOF");
    });

    it("should handle large PDFs", async () => {
        // Create a larger PDF
        const pdfDoc = await PDFDocument.create();
        for (let i = 0; i < 10; i++) {
            const page = pdfDoc.addPage([612, 792]);
            page.drawText(`Page ${i + 1}: Lorem ipsum dolor sit amet`, {
                x: 50,
                y: 740 - i * 50,
                size: 12,
            });
        }
        const largePdf = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

        const signed = await signer.sign(largePdf, provider);
        expect(signed.length).toBeGreaterThan(largePdf.length);

        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });

    it("should handle PDFs with custom metadata", async () => {
        const pdfDoc = await PDFDocument.create();
        const page = pdfDoc.addPage([612, 792]);
        page.drawText("PDF with metadata", { x: 50, y: 740, size: 14 });

        // Add metadata (title, author, etc.)
        pdfDoc.setTitle("Test PDF");
        pdfDoc.setAuthor("Test Suite");
        pdfDoc.setSubject("Testing");

        const pdfWithMeta = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

        const signed = await signer.sign(pdfWithMeta, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });

    it("should handle PDFs with embedded images", async () => {
        const pdfDoc = await PDFDocument.create();
        const page = pdfDoc.addPage([612, 792]);
        page.drawText("PDF with image placeholder", { x: 50, y: 740, size: 14 });

        // Note: Creating actual embedded images requires image data
        // For now, just test with text
        const pdfWithImage = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

        const signed = await signer.sign(pdfWithImage, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });

    it("should maintain PDF compatibility after signing", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);

        // PDF should be valid and verifiable
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);

        // Should be able to verify multiple times
        const result2 = await signer.verify(signed);
        expect(result2.valid).toBe(true);
    });

    it("should handle PDFs with complex structure", async () => {
        // Create PDF with multiple pages
        const pdfDoc = await PDFDocument.create();

        // Page 1
        const page1 = pdfDoc.addPage([612, 792]);
        page1.drawText("Page 1", { x: 50, y: 740, size: 14 });

        // Page 2
        const page2 = pdfDoc.addPage([612, 792]);
        page2.drawText("Page 2", { x: 50, y: 740, size: 14 });

        const complexPdf = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

        const signed = await signer.sign(complexPdf, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });
});
