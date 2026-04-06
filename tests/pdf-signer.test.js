// tests/pdf-signer.test.js
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import forge from "node-forge";
import { PDFDocument } from "pdf-lib";
import { PdfSigner, P12Provider } from "../src/index.js";
import { AdvancedCMSBuilder } from "../src/core/AdvancedCMSBuilder.js";
import { OCSPChecker } from "../src/utils/OCSPChecker.js";

function getStartXrefTarget(pdfBuffer) {
    const pdfText = pdfBuffer.toString("latin1");
    const match = pdfText.match(/startxref\s+(\d+)\s+%%EOF/);

    if (!match) {
        throw new Error("startxref marker not found");
    }

    const startXref = Number.parseInt(match[1], 10);
    return pdfText.slice(startXref, startXref + 4);
}

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]).drawText("PDF Signer Test Document", {
        x: 50,
        y: 740,
        size: 18,
    });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

function createTestP12(password) {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = "01";
    cert.validity.notBefore = new Date("2026-01-01T00:00:00Z");
    cert.validity.notAfter = new Date("2030-01-01T00:00:00Z");
    cert.setSubject([
        { name: "commonName", value: "PDF Signer Test" },
        { name: "organizationName", value: "Test Org" },
        { name: "countryName", value: "US" },
    ]);
    cert.setIssuer(cert.subject.attributes);
    cert.setExtensions([
        { name: "basicConstraints", cA: false, critical: true },
        {
            name: "keyUsage",
            digitalSignature: true,
            nonRepudiation: true,
            critical: true,
        },
        { name: "subjectKeyIdentifier" },
    ]);
    cert.sign(keys.privateKey, forge.md.sha256.create());

    const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
        keys.privateKey,
        [cert],
        password,
    );
    const der = forge.asn1.toDer(p12Asn1).getBytes();
    return Buffer.from(der, "binary");
}

function buildOcspResponse(certStatusTag) {
    const ocsp = forge.asn1;
    const certStatus = ocsp.create(
        ocsp.Class.CONTEXT_SPECIFIC,
        certStatusTag,
        true,
        [],
    );

    const singleResponse = ocsp.create(
        ocsp.Class.UNIVERSAL,
        ocsp.Type.SEQUENCE,
        true,
        [
            ocsp.create(ocsp.Class.UNIVERSAL, ocsp.Type.SEQUENCE, true, []),
            certStatus,
        ],
    );

    const responseData = ocsp.create(
        ocsp.Class.UNIVERSAL,
        ocsp.Type.SEQUENCE,
        true,
        [
            ocsp.create(
                ocsp.Class.CONTEXT_SPECIFIC,
                1,
                true,
                [ocsp.create(ocsp.Class.UNIVERSAL, ocsp.Type.OCTETSTRING, false, "id")],
            ),
            ocsp.create(
                ocsp.Class.UNIVERSAL,
                ocsp.Type.GENERALIZEDTIME,
                false,
                "20260406000000Z",
            ),
            ocsp.create(
                ocsp.Class.UNIVERSAL,
                ocsp.Type.SEQUENCE,
                true,
                [singleResponse],
            ),
        ],
    );

    const basicOcspResponse = ocsp.create(
        ocsp.Class.UNIVERSAL,
        ocsp.Type.SEQUENCE,
        true,
        [
            responseData,
            ocsp.create(
                ocsp.Class.UNIVERSAL,
                ocsp.Type.SEQUENCE,
                true,
                [
                    ocsp.create(
                        ocsp.Class.UNIVERSAL,
                        ocsp.Type.OID,
                        false,
                        ocsp.oidToDer("1.2.840.113549.1.1.11").getBytes(),
                    ),
                    ocsp.create(ocsp.Class.UNIVERSAL, ocsp.Type.NULL, false, ""),
                ],
            ),
            ocsp.create(ocsp.Class.UNIVERSAL, ocsp.Type.BITSTRING, false, String.fromCharCode(0)),
        ],
    );

    const responseBytes = ocsp.create(
        ocsp.Class.UNIVERSAL,
        ocsp.Type.SEQUENCE,
        true,
        [
            ocsp.create(
                ocsp.Class.UNIVERSAL,
                ocsp.Type.OID,
                false,
                ocsp.oidToDer("1.3.6.1.5.5.7.48.1.1").getBytes(),
            ),
            ocsp.create(
                ocsp.Class.UNIVERSAL,
                ocsp.Type.OCTETSTRING,
                false,
                ocsp.toDer(basicOcspResponse).getBytes(),
            ),
        ],
    );

    const ocspResponse = ocsp.create(
        ocsp.Class.UNIVERSAL,
        ocsp.Type.SEQUENCE,
        true,
        [
            ocsp.create(ocsp.Class.UNIVERSAL, ocsp.Type.ENUMERATED, false, "\x00"),
            ocsp.create(ocsp.Class.CONTEXT_SPECIFIC, 0, true, [responseBytes]),
        ],
    );

    return Buffer.from(ocsp.toDer(ocspResponse).getBytes(), "binary");
}

describe("PdfSigner", () => {
    let provider;
    let signer;
    let pdfBuffer;

    beforeAll(async () => {
        provider = new P12Provider({
            p12Buffer: createTestP12("test123"),
            password: "test123",
        });
        await provider.initialize();
        signer = new PdfSigner({ algorithm: "SHA256withRSA" });
        pdfBuffer = await createTestPdf();
    });

    afterAll(async () => {
        await provider.destroy();
    });

    it("signs and verifies a PDF", async () => {
        const signed = await signer.sign(pdfBuffer, provider);
        const result = await signer.verify(signed);

        expect(signed).toBeInstanceOf(Buffer);
        expect(signed.length).toBeGreaterThan(pdfBuffer.length);
        expect(result.valid).toBe(true);
    });

    it("preserves a readable xref table", async () => {
        const signed = await signer.sign(pdfBuffer, provider);

        expect(getStartXrefTarget(signed)).toBe("xref");
        await expect(
            PDFDocument.load(signed, { ignoreEncryption: true }),
        ).resolves.toBeDefined();
    });

    it("rejects unsupported signature algorithms up front", () => {
        expect(() => new PdfSigner({ algorithm: "SHA256withRSAPSS" })).toThrow(
            /Unsupported signature algorithm/,
        );
    });
});

describe("AdvancedCMSBuilder", () => {
    it("emits ECDSA signature algorithm identifiers without RSA NULL params", () => {
        const builder = new AdvancedCMSBuilder();
        const algorithmIdentifier =
            builder._buildSignatureAlgorithmIdentifier("SHA384withECDSA");

        expect(forge.asn1.derToOid(algorithmIdentifier.value[0].value)).toBe(
            "1.2.840.10045.4.3.3",
        );
        expect(algorithmIdentifier.value).toHaveLength(1);
    });
});

describe("OCSPChecker", () => {
    it("does not treat a successful wrapper without response bytes as good", () => {
        const checker = new OCSPChecker();
        const response = Buffer.from("30030a0100", "hex");

        expect(checker._parseOCSPResponse(response)).toEqual({
            status: "unknown",
            reason: "OCSP response did not include responseBytes",
        });
    });

    it("distinguishes revoked and good statuses", () => {
        const checker = new OCSPChecker();

        expect(checker._parseOCSPResponse(buildOcspResponse(1))).toEqual({
            status: "revoked",
        });
        expect(checker._parseOCSPResponse(buildOcspResponse(0))).toEqual({
            status: "good",
        });
    });
});
