// examples/sign-with-p12.js
import { readFile, writeFile } from "fs/promises";
import { PdfSigner, P12Provider } from "@pdf-signer/core";

async function signWithP12() {
    const provider = new P12Provider({
        p12Path: "./certs/test.p12",
        password: process.env.P12_PASSWORD,
    });

    await provider.initialize();

    const useTimestamp = !!process.env.TSA_URL;

    const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        includeTimestamp: useTimestamp,
        tsaUrl: process.env.TSA_URL || null,
        signaturePlaceholderSize: useTimestamp ? 65536 : 32768, // larger for timestamp
    });

    const pdfBuffer = await readFile("./output/test.pdf");

    const signedPdf = await signer.sign(pdfBuffer, provider, {
        reason: "Test signing",
        location: "Test Location",
        pageIndex: 0,
        rect: [360, 36, 560, 100],
    });

    await writeFile("./output/test-signed.pdf", signedPdf);
    console.log(`✅ Signed PDF saved: ${signedPdf.length} bytes`);

    // Verify
    const result = await signer.verify(signedPdf);
    console.log("Verification:", JSON.stringify(result, null, 2));

    await provider.destroy();
}

signWithP12().catch(console.error);
