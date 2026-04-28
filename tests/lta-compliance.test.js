import { describe, it, expect, beforeAll } from "vitest";
import { PDFDocument } from "pdf-lib";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "../src/index.js";
import { setupPkijs } from "../src/utils/pkijs-setup.js";

setupPkijs();

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([612, 792]);
    page.drawText("PAdES-LTA Test Document", { x: 50, y: 740, size: 14 });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("PAdES-LTA Level Compliance", () => {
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
    });

    it("should sign and verify at LTA level", async () => {
        const signer = new PdfSigner({
            algorithm: "SHA256withRSA",
            eidasLevel: EIDAS_LEVELS.LTA,
            tsaUrl: process.env.TSA_URL || "http://timestamp.digicert.com",
            includeLTV: true,
            verifyChain: false,
        });

        // Skip if no TSA URL available and not provided in env
        if (!signer.timestampProvider) {
            console.log("  Skipping LTA test: TSA server not configured");
            return;
        }

        try {
            const signed = await signer.sign(testPdfBuffer, provider);
            const results = await signer.verifyAll(signed);

            expect(results.length).toBeGreaterThanOrEqual(1);

            const latest = results[results.length - 1];
            expect(latest.eidasCompliance.eidasLevel).toBe(EIDAS_LEVELS.LTA);
            expect(latest.eidasCompliance.hasLTV).toBe(true);
            expect(latest.eidasCompliance.hasTimestamp).toBe(true);
            expect(latest.eidasCompliance.timestampValid).toBe(true);
        } catch (error) {
            if (error.message?.includes("Timestamp request failed") || 
                error.message?.includes("No response received") ||
                error.message?.includes("fetch failed") || 
                error.message?.includes("ECONNREFUSED")) {
                console.log("  Skipping LTA test: TSA server unreachable");
                return;
            }
            throw error;
        }
    });
});
