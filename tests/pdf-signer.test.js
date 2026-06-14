// tests/pdf-signer.test.js
import { describe, it, expect, beforeAll, vi, beforeEach } from "vitest";
import * as pkijs from "pkijs";
import { PDFDocument } from "pdf-lib";
import { readFile } from "fs/promises";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { CertificateUtils } from "../src/utils/CertificateUtils.js";
import { OCSPChecker } from "../src/utils/OCSPChecker.js";
import { SignatureExtractor } from "../src/core/SignatureExtractor.js";
import crypto from "crypto";

if (crypto.webcrypto) {
    pkijs.setEngine(
        "nodejs",
        new pkijs.CryptoEngine({
            crypto,
            substituteSource: crypto.webcrypto,
        }),
    );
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

function getStartXrefOffsets(pdfBuffer) {
    return [
        ...pdfBuffer.toString("latin1").matchAll(/startxref\s+(\d+)\s+%%EOF/g),
    ].map((match) => Number.parseInt(match[1], 10));
}

function countInUseXrefEntriesAt(pdfBuffer, xrefOffset) {
    const pdfText = pdfBuffer.toString("latin1");
    const trailerIndex = pdfText.indexOf("trailer", xrefOffset);
    if (trailerIndex === -1) throw new Error("trailer marker not found");

    const xrefSection = pdfText.slice(xrefOffset, trailerIndex);
    return [...xrefSection.matchAll(/\d{10} \d{5} n\r?\n/g)].length;
}

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    pdfDoc
        .addPage([612, 792])
        .drawText("PDF Signer Test Document", { x: 50, y: 740, size: 18 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("PdfSigner", () => {
    let provider;
    let signer;
    let pdfBuffer;

    beforeAll(async () => {
        provider = new PemProvider({
            certPath: "./certs/cert.pem",
            keyPath: "./certs/key.pem",
            chainPath: "./certs/chain.pem",
            verifyChain: false,
        });
        await provider.initialize();
        signer = new PdfSigner({
            algorithm: "SHA256withRSA",
            verifyChain: false,
        });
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

    it("writes complete xref entries for the LT incremental append", async () => {
        const ltSigner = new PdfSigner({
            algorithm: "SHA256withRSA",
            eidasLevel: "lt-level",
            includeLTV: true,
            verifyChain: false,
        });

        const signed = await ltSigner.sign(pdfBuffer, provider);
        const xrefOffsets = getStartXrefOffsets(signed);
        expect(xrefOffsets.length).toBe(2);

        const lastRevisionEntryCount = countInUseXrefEntriesAt(
            signed,
            xrefOffsets[xrefOffsets.length - 1],
        );

        // The LT append writes the DSS dict, VRI dict, plus one flate-compressed
        // cert stream per cert in the chain (leaf + intermediate + root).
        const chainLength = (await provider.getCertificateChain()).length;
        expect(lastRevisionEntryCount).toBe(chainLength + 2);
    });

    it("preserves legacy subfilter selection during signing", async () => {
        const legacySigner = new PdfSigner({
            algorithm: "SHA256withRSA",
            eidasLevel: EIDAS_LEVELS.LEGACY,
            verifyChain: false,
        });

        const signed = await legacySigner.sign(pdfBuffer, provider);
        expect(signed.toString("latin1")).toContain(
            "/SubFilter /adbe.pkcs7.detached",
        );
    });

    it("passes shared extractor into the verifier", async () => {
        const extractor = new SignatureExtractor();
        const customSigner = new PdfSigner(
            { algorithm: "SHA256withRSA", verifyChain: false },
            { extractor },
        );

        expect(customSigner.verifier.extractor).toBe(extractor);
    });

    it("preserves LT DSS/VRI data when appending the LTA document timestamp", async () => {
        const fakeTimestampProvider = {
            getTimestamp: async () => Buffer.alloc(1500, 1),
        };
        const signer = new PdfSigner(
            {
                algorithm: "SHA256withRSA",
                eidasLevel: EIDAS_LEVELS.LTA,
                includeLTV: true,
                includeTimestamp: true,
                tsaUrl: "http://example.com",
                verifyChain: false,
            },
            { timestampProvider: fakeTimestampProvider },
        );

        signer.ltvManager.fetchLtvData = async () => ({
            certs: [Buffer.from("fake-cert")],
            ocsps: [],
            crls: [],
        });

        const signed = await signer.sign(pdfBuffer, provider);
        const pdfText = signed.toString("latin1");

        expect(pdfText).toContain("/Type /DocTimeStamp");
        expect(pdfText).toContain("/DSS");
        expect(pdfText).toContain("/VRI");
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
        expect(checker.timeout).toBe(10000);
    });

    it("should honor OCSP_TIMEOUT environment override", () => {
        const previous = process.env.OCSP_TIMEOUT;
        process.env.OCSP_TIMEOUT = "2500";
        try {
            expect(new OCSPChecker().timeout).toBe(2500);
        } finally {
            if (previous === undefined) delete process.env.OCSP_TIMEOUT;
            else process.env.OCSP_TIMEOUT = previous;
        }
    });

    it("should handle certificate without OCSP URL", async () => {
        const cert = CertificateUtils.fromPem(
            await readFile("./certs/cert.pem", "utf-8"),
        );
        const issuerCert = cert; // Self-signed for test

        const result = await checker.check(cert, issuerCert);

        // Should return unknown status when no OCSP URL is present
        expect(result.status).toBe("unknown");
        expect(result.reason).toBeDefined();
    });

    it("should select SHA-256 for modern RSA certificates", async () => {
        CertificateUtils.fromPem(await readFile("./certs/cert.pem", "utf-8"));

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
        const cert = CertificateUtils.fromPem(
            await readFile("./certs/cert.pem", "utf-8"),
        );
        const issuerCert = cert;

        // Create checker with very short timeout
        const shortTimeoutChecker = new OCSPChecker({ timeout: 1 });

        const result = await shortTimeoutChecker.check(cert, issuerCert);

        // Should return unknown status on timeout/error
        expect(result.status).toBe("unknown");
    });
});
