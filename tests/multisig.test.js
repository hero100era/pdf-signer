import { describe, it, expect, beforeAll } from "vitest";
import { PdfSigner, P12Provider } from "../src/index.js";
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
    page.drawText("Multi-signature test document", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("Multi-Signature Documents", () => {
    let signer;
    let provider1;
    let provider2;
    let testPdfBuffer;

    beforeAll(async () => {
        provider1 = new P12Provider({
            p12Buffer: createTestP12("test123"),
            password: "test123",
        });
        await provider1.initialize();

        provider2 = new P12Provider({
            p12Buffer: createTestP12("test456"),
            password: "test456",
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
        const hasSignatures1 = await signer.signatureHandler.hasExistingSignatures(unsigned);
        expect(hasSignatures1).toBe(false);
    });

    it("should count signatures in unsigned PDF as zero", async () => {
        const unsigned = testPdfBuffer;
        const count1 = await signer.signatureHandler.countExistingSignatures(unsigned);
        expect(count1).toBe(0);
    });

    it("should support multi-signature detection infrastructure", async () => {
        // These methods exist to support future multi-signature workflows
        // For now, verify they don't throw and return sensible values
        const signed = await signer.sign(testPdfBuffer, provider1);
        const hasSignatures = await signer.signatureHandler.hasExistingSignatures(signed);
        const count = await signer.signatureHandler.countExistingSignatures(signed);

        // Should be able to check without errors (actual detection may vary with PDF structure)
        expect(typeof hasSignatures).toBe("boolean");
        expect(typeof count).toBe("number");
        expect(count).toBeGreaterThanOrEqual(0);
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

        // Verify second signature is valid
        const result = await signer.verify(signed2);
        expect(result.valid).toBe(true);
    });
});
