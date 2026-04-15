// examples/sign-with-pem.js
import { readFile, writeFile } from "fs/promises";
import { PdfSigner, PemProvider } from "pdf-signer";

async function signWithPem() {
    const provider = new PemProvider({
        certPath: "./certs/cert.pem",
        keyPath: "./certs/key.pem",
        verifyChain: false,
    });

    await provider.initialize();

    const useTimestamp = !!process.env.TSA_URL;

    const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        includeTimestamp: useTimestamp,
        tsaUrl: process.env.TSA_URL || null,
        signaturePlaceholderSize: useTimestamp ? 65536 : 32768,
    });

    const pdfBuffer = await readFile("./output/test.pdf");

    const signedPdf = await signer.sign(pdfBuffer, provider, {
        reason: "Test signing with PEM",
        location: "Test Location",
        pageIndex: 0,
        rect: [360, 36, 560, 100],
    });

    await writeFile("./output/test-signed-pem.pdf", signedPdf);
    console.log(`✅ Signed PDF saved: ${signedPdf.length} bytes`);

    await provider.destroy();
}

signWithPem().catch(console.error);
