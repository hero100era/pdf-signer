import { describe, it, expect, beforeAll } from "vitest";
import crypto from "crypto";
import { PemProvider } from "../src/index.js";

describe("RSASSA-PSS Support", () => {
    let provider;
    const certPath = "./certs/cert.pem";
    const keyPath = "./certs/key.pem";

    beforeAll(async () => {
        provider = new PemProvider({
            certPath,
            keyPath,
            verifyChain: false,
        });
        await provider.initialize();
    });

    it("should correctly sign with SHA256withRSAandMGF1 (PSS)", async () => {
        const dataToSign = Buffer.from("test data for PSS");
        const algorithm = "SHA256withRSAandMGF1";
        
        const signature = await provider.sign(dataToSign, algorithm);
        
        // Verify using Node.js crypto
        const publicKey = await (await import("fs/promises")).readFile(certPath, "utf8");
        
        const isValid = crypto.verify(
            "sha256",
            dataToSign,
            {
                key: publicKey,
                padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
                saltLength: 32, // SHA-256 salt length
            },
            signature
        );
        
        expect(isValid).toBe(true);
    });
});
