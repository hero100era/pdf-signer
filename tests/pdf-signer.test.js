// tests/pdf-signer.test.js
import { describe, it, expect, beforeAll, afterAll, vi, beforeEach } from "vitest";
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { PDFDocument } from "pdf-lib";
import { readFile } from "fs/promises";
import { PdfSigner, PemProvider, CertificateUtils } from "../src/index.js";
import { OCSPChecker } from "../src/utils/OCSPChecker.js";
import crypto from "crypto";

if (crypto.webcrypto) {
    pkijs.setEngine("nodejs", new pkijs.CryptoEngine({ 
        crypto, 
        substituteSource: crypto.webcrypto 
    }));
}

beforeEach(() => {
    global.fetch = vi.fn();
});

function getStartXrefTarget(pdfBuffer) {
    const pdfText = pdfBuffer.toString("latin1");
    const match = pdfText.match(/startxref\s+(\d+)\s+%%EOF/);
    if (!match) throw new Error("startxref marker not found");
    const startXref = Number.parseInt(match[1], 10);
    return pdfText.slice(startXref, startXref + 4);
}

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]).drawText("PDF Signer Test Document", { x: 50, y: 740, size: 18 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

async function buildPkijsOcspResponse(cert, issuerCert, statusTag) {
    const ocspResp = new pkijs.OCSPResponse();
    ocspResp.responseStatus = new asn1js.Enumerated({ value: 0 });

    ocspResp.responseBytes = new pkijs.ResponseBytes({
        responseType: "1.3.6.1.5.5.7.48.1.1",
        response: new asn1js.OctetString({ valueHex: Buffer.from([0x30, 0x00]).buffer }),
    });

    return Buffer.from(ocspResp.toSchema().toBER(false));
}

describe("PdfSigner", () => {
    let provider;
    let signer;
    let pdfBuffer;

    beforeAll(async () => {
        provider = new PemProvider({
            certPath: "./certs/cert.pem",
            keyPath: "./certs/key.pem",
            verifyChain: false,
        });
        await provider.initialize();
        signer = new PdfSigner({ algorithm: "SHA256withRSA", verifyChain: false });
        pdfBuffer = await createTestPdf();
    });

    it("signs and verifies a PDF", async () => {
        const signed = await signer.sign(pdfBuffer, provider);
        const result = await signer.verify(signed);
        expect(signed).toBeInstanceOf(Buffer);
        expect(result.valid).toBe(true);
    });

    it("preserves a readable xref table", async () => {
        const signed = await signer.sign(pdfBuffer, provider);
        expect(getStartXrefTarget(signed)).toBe("xref");
    });
});

describe("OCSPChecker", () => {
    let checker;

    beforeEach(() => {
        checker = new OCSPChecker();
    });

    it("should be instantiated with default options", () => {
        expect(checker).toBeDefined();
        expect(typeof checker.check).toBe("function");
        expect(checker.options.timeout).toBe(10000);
    });

    it("should handle certificate without OCSP URL", async () => {
        const cert = CertificateUtils.fromPem(await readFile("./certs/cert.pem", "utf-8"));
        const issuerCert = cert; // Self-signed for test

        const result = await checker.check(cert, issuerCert);

        // Should return unknown status when no OCSP URL is present
        expect(result.status).toBe("unknown");
        expect(result.reason).toBeDefined();
    });

    it("should select SHA-256 for modern RSA certificates", async () => {
        const cert = CertificateUtils.fromPem(await readFile("./certs/cert.pem", "utf-8"));
        
        // Mock issuer cert with SHA-256 signature algorithm
        const mockIssuerCert = {
            signatureAlgorithm: {
                algorithmId: "1.2.840.113549.1.1.11", // sha256WithRSAEncryption
            },
        };

        const hashAlgo = checker._selectOCSPHashAlgorithm(mockIssuerCert);
        expect(hashAlgo).toBe("SHA-256");
    });

    it("should select SHA-256 for ECDSA certificates", async () => {
        const mockIssuerCert = {
            signatureAlgorithm: {
                algorithmId: "1.2.840.10045.4.3.2", // ecdsa-with-SHA256
            },
        };

        const hashAlgo = checker._selectOCSPHashAlgorithm(mockIssuerCert);
        expect(hashAlgo).toBe("SHA-256");
    });

    it("should fall back to SHA-1 for legacy certificates", async () => {
        const mockIssuerCert = {
            signatureAlgorithm: {
                algorithmId: "1.2.840.113549.1.1.4", // md5WithRSAEncryption (legacy)
            },
        };

        const hashAlgo = checker._selectOCSPHashAlgorithm(mockIssuerCert);
        expect(hashAlgo).toBe("SHA-1");
    });

    it("should default to SHA-256 when issuer cert is missing", async () => {
        const hashAlgo = checker._selectOCSPHashAlgorithm(null);
        expect(hashAlgo).toBe("SHA-256");
    });

    it("should handle network timeout gracefully", async () => {
        const cert = CertificateUtils.fromPem(await readFile("./certs/cert.pem", "utf-8"));
        const issuerCert = cert;

        // Create checker with very short timeout
        const shortTimeoutChecker = new OCSPChecker({ timeout: 1 });
        
        const result = await shortTimeoutChecker.check(cert, issuerCert);
        
        // Should return unknown status on timeout/error
        expect(result.status).toBe("unknown");
    });
});
