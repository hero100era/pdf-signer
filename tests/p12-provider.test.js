// tests/p12-provider.test.js
import { describe, it, expect } from "vitest";
import * as pkijs from "pkijs";
import crypto from "crypto";
import { P12Provider } from "../src/index.js";

if (crypto.webcrypto) {
    pkijs.setEngine(
        "nodejs",
        new pkijs.CryptoEngine({
            crypto,
            substituteSource: crypto.webcrypto,
        }),
    );
}

describe("P12Provider", () => {
    describe("constructor", () => {
        it("should accept p12Path in config", () => {
            const provider = new P12Provider({
                p12Path: "./certs/test.p12",
                password: "test",
            });
            expect(provider.config.p12Path).toBe("./certs/test.p12");
        });

        it("should accept p12Buffer in config", () => {
            const buf = Buffer.from("not-a-real-p12");
            const provider = new P12Provider({ p12Buffer: buf });
            expect(provider.config.p12Buffer).toBe(buf);
        });
    });

    describe("initialize", () => {
        it("should throw ValidationError when neither p12Path nor p12Buffer is provided", async () => {
            const provider = new P12Provider({});
            await expect(provider.initialize()).rejects.toThrow(
                /p12Path or p12Buffer/,
            );
        });

        it("should throw on invalid p12Buffer data", async () => {
            const provider = new P12Provider({
                p12Buffer: Buffer.from("not-a-p12"),
            });
            await expect(provider.initialize()).rejects.toThrow();
        });
    });

    describe("sign", () => {
        it("should throw if not initialized", async () => {
            const provider = new P12Provider({
                p12Buffer: Buffer.from("irrelevant"),
            });
            await expect(provider.sign(Buffer.from("test"))).rejects.toThrow(
                /not initialized/,
            );
        });
    });
});
