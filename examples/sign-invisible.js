// examples/sign-invisible.js
import fs from "fs";
import path from "path";
import { PDFDocument } from "pdf-lib";
import { PdfSigner, P12Provider } from "../src/index.js";

async function createTestPdf() {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]).drawText("PDF Signer Invisible Signature Test", {
        x: 50,
        y: 740,
        size: 18,
    });
    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

async function main() {
    try {
        const p12Path = path.resolve("certs/test.p12");
        if (!fs.existsSync(p12Path)) {
            console.error(`Certificate not found: ${p12Path}. Run tests first to generate it.`);
            return;
        }
        
        const p12Buffer = fs.readFileSync(p12Path);
        const password = "test123";

        const provider = new P12Provider({
            p12Buffer,
            password,
        });
        await provider.initialize();

        const signer = new PdfSigner();

        let pdfBuffer;
        const inputPdfPath = path.resolve("output/test.pdf");
        if (fs.existsSync(inputPdfPath)) {
            pdfBuffer = fs.readFileSync(inputPdfPath);
        } else {
            console.log("Creating test PDF...");
            pdfBuffer = await createTestPdf();
        }

        console.log("Signing PDF with invisible signature...");
        const signedPdf = await signer.sign(pdfBuffer, provider, {
            reason: "Testing invisible signature",
            location: "Virtual",
            invisible: true, // This is the key option
        });

        const outputPath = path.resolve("output/signed-invisible.pdf");
        if (!fs.existsSync("output")) {
            fs.mkdirSync("output");
        }
        fs.writeFileSync(outputPath, signedPdf);

        console.log(`Signed PDF saved to: ${outputPath}`);
        
        console.log("Verifying signature...");
        const verification = await signer.verify(signedPdf);
        console.log("Verification result:", JSON.stringify(verification, null, 2));
        
    } catch (error) {
        console.error("Error signing PDF:", error);
    }
}

main();
