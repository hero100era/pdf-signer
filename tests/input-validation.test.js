// tests/input-validation.test.js
import { describe, it, expect } from "vitest";
import * as pkijs from "pkijs";
import crypto from "crypto";
import { PdfSigner } from "../src/index.js";
import { AdvancedCMSBuilder } from "../src/core/AdvancedCMSBuilder.js";
import { PdfFormHandler } from "../src/core/PdfFormHandler.js";
import { SignatureExtractor } from "../src/core/SignatureExtractor.js";
import { ValidationError } from "../src/utils/Errors.js";

if (crypto.webcrypto) {
    pkijs.setEngine(
        "nodejs",
        new pkijs.CryptoEngine({
            crypto,
            substituteSource: crypto.webcrypto,
        }),
    );
}

describe("Input Validation", () => {
    describe("SignatureExtractor.extractAll", () => {
        it("should throw ValidationError for non-Buffer input", async () => {
            const extractor = new SignatureExtractor();
            await expect(extractor.extractAll("not a buffer")).rejects.toThrow(
                ValidationError,
            );
            await expect(extractor.extractAll("not a buffer")).rejects.toThrow(
                /must be a Buffer/,
            );
        });

        it("should throw ValidationError for null input", async () => {
            const extractor = new SignatureExtractor();
            await expect(extractor.extractAll(null)).rejects.toThrow(
                ValidationError,
            );
        });
    });

    describe("AdvancedCMSBuilder.buildSignedData", () => {
        it("should throw ValidationError for non-Buffer contentBuffer", async () => {
            const builder = new AdvancedCMSBuilder();
            await expect(
                builder.buildSignedData({
                    contentBuffer: "not a buffer",
                    signature: Buffer.alloc(32),
                    certChainPems: ["pem1"],
                }),
            ).rejects.toThrow(ValidationError);
        });

        it("should throw ValidationError for non-Buffer signature", async () => {
            const builder = new AdvancedCMSBuilder();
            await expect(
                builder.buildSignedData({
                    contentBuffer: Buffer.alloc(32),
                    signature: "not a buffer",
                    certChainPems: ["pem1"],
                }),
            ).rejects.toThrow(ValidationError);
        });

        it("should throw ValidationError for empty certChainPems", async () => {
            const builder = new AdvancedCMSBuilder();
            await expect(
                builder.buildSignedData({
                    contentBuffer: Buffer.alloc(32),
                    signature: Buffer.alloc(32),
                    certChainPems: [],
                }),
            ).rejects.toThrow(ValidationError);
        });

        it("should throw ValidationError for non-array certChainPems", async () => {
            const builder = new AdvancedCMSBuilder();
            await expect(
                builder.buildSignedData({
                    contentBuffer: Buffer.alloc(32),
                    signature: Buffer.alloc(32),
                    certChainPems: "not-an-array",
                }),
            ).rejects.toThrow(ValidationError);
        });
    });

    describe("PdfFormHandler.addDSS", () => {
        it("should throw ValidationError for null ltvData", () => {
            const handler = new PdfFormHandler();
            expect(() => handler.addDSS({}, null)).toThrow(ValidationError);
        });

        it("should throw ValidationError for undefined ltvData", () => {
            const handler = new PdfFormHandler();
            expect(() => handler.addDSS({}, undefined)).toThrow(
                ValidationError,
            );
        });

        it("should throw ValidationError for string ltvData", () => {
            const handler = new PdfFormHandler();
            expect(() => handler.addDSS({}, "bad")).toThrow(ValidationError);
        });
    });

    describe("PdfSigner.sign", () => {
        it("should throw ValidationError for non-Buffer pdfBuffer", async () => {
            const signer = new PdfSigner({
                algorithm: "SHA256withRSA",
                verifyChain: false,
            });
            await expect(signer.sign("not a buffer", {})).rejects.toThrow(
                ValidationError,
            );
        });
    });
});
