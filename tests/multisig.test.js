import { describe, it, expect, beforeAll } from "vitest";
import { PdfSigner, PemProvider } from "../src/index.js";
import { PDFDocument, PDFName, PDFDict, PDFArray } from "pdf-lib";

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([612, 792]);
    page.drawText("Multi-signature test document", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

async function getSignatureFieldNames(pdfBuffer) {
    const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });
    const acroFormRef = pdfDoc.catalog.get(PDFName.of("AcroForm"));
    const acroForm = pdfDoc.context.lookup(acroFormRef, PDFDict);
    const fields = acroForm.lookup(PDFName.of("Fields"), PDFArray);

    const names = [];
    for (let index = 0; index < fields.size(); index++) {
        const field = pdfDoc.context.lookup(fields.get(index), PDFDict);
        if (field.get(PDFName.of("FT"))?.toString() === "/Sig") {
            names.push(field.get(PDFName.of("T"))?.value);
        }
    }

    return names;
}

describe("Multi-Signature Documents", () => {
    let signer;
    let provider1;
    let provider2;
    let testPdfBuffer;

    beforeAll(async () => {
        provider1 = new PemProvider({
            certPath: "./certs/cert.pem",
            keyPath: "./certs/key.pem",
            verifyChain: false,
        });
        await provider1.initialize();

        provider2 = new PemProvider({
            certPath: "./certs/test-signer-2.cert.pem",
            keyPath: "./certs/test-signer-2.key.pem",
            verifyChain: false,
        });
        await provider2.initialize();

        testPdfBuffer = await createTestPdf();
        signer = new PdfSigner({ algorithm: "SHA256withRSA", verifyChain: false, debug: true });
    });

    it("should support adding first signature to unsigned PDF", async () => {
        const signed = await signer.sign(testPdfBuffer, provider1);
        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });

    it("should detect no signatures in unsigned PDF", async () => {
        const unsigned = testPdfBuffer;
        const count = await signer.extractor.countSignatures(unsigned);
        expect(count).toBe(0);
    });

    it("should count signatures in unsigned PDF as zero", async () => {
        const unsigned = testPdfBuffer;
        const count1 = await signer.extractor.countSignatures(unsigned);
        expect(count1).toBe(0);
    });

    it("should support multi-signature detection infrastructure", async () => {
        // Use the new SignatureExtractor for signature detection
        const signed = await signer.sign(testPdfBuffer, provider1);
        const count = await signer.extractor.countSignatures(signed);

        expect(typeof count).toBe("number");
        expect(count).toBe(1);
    });

    it("should support adding signature to already-signed PDF and keep both valid", async () => {
        // First signature
        const signed1 = await signer.sign(testPdfBuffer, provider1);
        const results1 = await signer.verifyAll(signed1);
        expect(results1).toHaveLength(1);
        expect(results1[0].valid).toBe(true);

        // Second signature (now using incremental updates)
        const signed2 = await signer.sign(signed1, provider2);
        
        // Both signatures should coexist and be valid
        const results2 = await signer.verifyAll(signed2);
        expect(results2).toHaveLength(2);
        expect(results2[0].valid).toBe(true);
        expect(results2[1].valid).toBe(true);
        
        expect(results2[0].fieldName).not.toBe(results2[1].fieldName);
    });

    it("should handle multiple signatures from same provider and keep all valid", async () => {
        const signed1 = await signer.sign(testPdfBuffer, provider1);
        const signed2 = await signer.sign(signed1, provider1);
        
        const results = await signer.verifyAll(signed2);
        expect(results).toHaveLength(2);
        expect(results[0].valid).toBe(true);
        expect(results[1].valid).toBe(true);
    });

    it("should preserve document integrity through signature addition", async () => {
        const originalContent = testPdfBuffer.toString("base64");
        const signed = await signer.sign(testPdfBuffer, provider1);

        // First signature should be valid
        expect(await signer.verify(signed)).toMatchObject({ valid: true });

        // The signed document contains the original content plus signature
        expect(signed.length).toBeGreaterThan(testPdfBuffer.length);
    });

    it("should handle signature field naming for multiple signatures", async () => {
        const signed1 = await signer.sign(testPdfBuffer, provider1);
        const signed2 = await signer.sign(signed1, provider2);
        const fieldNames = await getSignatureFieldNames(signed2);

        // Verify second signature is valid
        const result = await signer.verify(signed2);
        expect(result.valid).toBe(true);
        expect(fieldNames).toEqual(["Sig1", "Sig2"]);
    });
});
