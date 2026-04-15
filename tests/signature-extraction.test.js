import { describe, it, expect, beforeAll } from "vitest";
import { PdfSigner, PemProvider } from "../src/index.js";
import { PDFDocument } from "pdf-lib";

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([612, 792]);
    page.drawText("Test PDF for signature extraction", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("Signature Extraction Robustness", () => {
    let signer;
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
        signer = new PdfSigner({ algorithm: "SHA256withRSA", verifyChain: false });
    });

    it("should extract signature from properly formatted PDF", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
        expect(result.signerInfo).toBeDefined();
        expect(result.signerInfo.byteRange).toBeDefined();
        expect(result.signerInfo.signature).toBeDefined();
    });

    it("should handle ByteRange collision - text describing signature format", async () => {
        const pdfDoc = await PDFDocument.create();
        const page = pdfDoc.addPage([612, 792]);
        page.drawText("Document with /ByteRange [ 0 1000000000 1000000000 1000000000 ] in text", { x: 50, y: 700, size: 12 });
        const testPdf = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

        const signed = await signer.sign(testPdf, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
        expect(result.signerInfo).toBeDefined();
    });

    it("should extract signature with proper ByteRange format", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
        expect(result.signerInfo.byteRange).toHaveLength(4);
        expect(result.signerInfo.byteRange[0]).toBe(0);
        expect(result.signerInfo.byteRange[1]).toBeGreaterThan(0);
        expect(result.signerInfo.byteRange[2]).toBeGreaterThan(result.signerInfo.byteRange[1]);
        expect(result.signerInfo.byteRange[3]).toBeGreaterThan(0);
    });

    it("should extract ASN.1 SEQUENCE signature with proper padding removal", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        const result = await signer.verify(signed);

        expect(result.signerInfo.signature).toBeDefined();
        expect(result.signerInfo.signature.length).toBeGreaterThan(100);
        expect(result.signerInfo.signature[0]).toBe(0x30); // ASN.1 SEQUENCE marker
    });

    it("should use last ByteRange match when multiple exist", async () => {
        const pdfDoc = await PDFDocument.create();
        const page = pdfDoc.addPage([612, 792]);
        page.drawText("Before: /ByteRange [ 0 1000000000 1000000000 1000000000 ]", { x: 50, y: 700, size: 12 });
        page.drawText("After", { x: 50, y: 700, size: 12 });
        const testPdf = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));

        const signed = await signer.sign(testPdf, provider);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });

    it("should return no signature for unsigned PDF", async () => {
        const result = await signer.verify(testPdfBuffer);
        expect(result.valid).toBe(false);
        expect(result.reason).toMatch(/No signature found|not found/i);
    });

    it("should fail verification for corrupted signature", async () => {
        const signed = await signer.sign(testPdfBuffer, provider);
        const corrupted = Buffer.from(signed);

        // Find and corrupt signature bytes
        const marker = Buffer.from("/Contents <");
        const idx = corrupted.indexOf(marker);
        if (idx !== -1) {
            const hexStart = idx + marker.length;
            for (let i = hexStart + 50; i < hexStart + 60; i++) {
                corrupted[i] = corrupted[i] ^ 0xff;
            }
        }

        const result = await signer.verify(corrupted);
        expect(result.valid).toBe(false);
    });
});
