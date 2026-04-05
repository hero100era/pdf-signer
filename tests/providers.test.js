// tests/providers.test.js
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { P12Provider, PdfSigner } from "../src/index.js";
import { readFile } from "fs/promises";
import { PDFDocument } from "pdf-lib";

function getStartXrefTarget(pdfBuffer) {
    const pdfText = pdfBuffer.toString("latin1");
    const match = pdfText.match(/startxref\s+(\d+)\s+%%EOF/);

    if (!match) {
        throw new Error("startxref marker not found");
    }

    const startXref = Number.parseInt(match[1], 10);
    return pdfText.slice(startXref, startXref + 4);
}

describe("P12Provider", () => {
    let provider;

    beforeAll(async () => {
        provider = new P12Provider({
            p12Path: "./tests/fixtures/test.p12",
            password: "test123",
        });
        await provider.initialize();
    });

    afterAll(async () => {
        await provider.destroy();
    });

    it("should initialize successfully", () => {
        expect(provider.isReady()).toBe(true);
    });

    it("should return a certificate", async () => {
        const cert = await provider.getCertificate();
        expect(cert).toContain("-----BEGIN CERTIFICATE-----");
    });

    it("should sign data", async () => {
        const data = Buffer.from("test data to sign");
        const signature = await provider.sign(data, "SHA256withRSA");
        expect(signature).toBeInstanceOf(Buffer);
        expect(signature.length).toBeGreaterThan(0);
    });
});

describe("PdfSigner", () => {
    let provider;
    let signer;

    beforeAll(async () => {
        provider = new P12Provider({
            p12Path: "./tests/fixtures/test.p12",
            password: "test123",
        });
        await provider.initialize();
        signer = new PdfSigner({ algorithm: "SHA256withRSA" });
    });

    it("should sign a PDF document", async () => {
        const pdf = await readFile("./tests/fixtures/test.pdf");
        const signed = await signer.sign(pdf, provider);

        expect(signed).toBeInstanceOf(Buffer);
        expect(signed.length).toBeGreaterThan(pdf.length);

        // Check PDF signature marker
        expect(signed.toString("latin1")).toContain("/ByteRange");
        expect(signed.toString("latin1")).toContain("adbe.pkcs7.detached");
    });

    it("should preserve a valid xref table after inserting ByteRange", async () => {
        const pdf = await readFile("./tests/fixtures/test.pdf");
        const signed = await signer.sign(pdf, provider);

        expect(getStartXrefTarget(signed)).toBe("xref");
        await expect(
            PDFDocument.load(signed, { ignoreEncryption: true }),
        ).resolves.toBeDefined();
    });

    it("should verify a signed PDF", async () => {
        const pdf = await readFile("./tests/fixtures/test.pdf");
        const signed = await signer.sign(pdf, provider);

        const result = await signer.verify(signed);
        expect(result.valid).toBe(true);
    });
});
