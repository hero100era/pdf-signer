// examples/sign-multi.js
import { readFile, writeFile, mkdir } from "fs/promises";
import { PdfSigner, P12Provider } from "../src/index.js";
import path from "path";

/**
 * Example demonstrating a multi-signature workflow:
 * 1. Sign an unsigned PDF with the first signer.
 * 2. Sign the already-signed PDF with a second signer using incremental updates.
 * 3. Verify all signatures in the final document.
 */
async function runMultiSignatureExample() {
    const OUTPUT_DIR = "./output";
    await mkdir(OUTPUT_DIR, { recursive: true });

    // 1. Setup providers for two different signers
    // In a real scenario, these would be different certificates/keys
    const provider1 = new P12Provider({
        p12Path: "./certs/test.p12", // Ensure this exists or use a mock for testing
        password: process.env.P12_PASSWORD || "test123",
    });

    const provider2 = new P12Provider({
        p12Path: "./certs/test.p12", // Assumes a second test cert exists
        password: process.env.P12_PASSWORD_SECOND || "test123",
    });

    try {
        await provider1.initialize();
        console.log("✅ Provider 1 initialized");

        await provider2.initialize();
        console.log("✅ Provider 2 initialized");

        const signer = new PdfSigner({
            algorithm: "SHA256withRSA",
            verifyChain: false, // Set to true in production with real certificates
        });

        // 2. Read the initial PDF
        const initialPdf = await readFile("./examples/contract.pdf");
        console.log(`📄 Initial PDF size: ${initialPdf.length} bytes`);

        // 3. First signature
        console.log("✍️ Applying first signature...");
        const signedOnce = await signer.sign(initialPdf, provider1, {
            reason: "Initial approval",
            location: "Office A",
            signerName: "First Signer",
            fieldName: "Signature1",
            rect: [50, 50, 250, 150], // Bottom left
        });
        await writeFile(
            path.join(OUTPUT_DIR, "multi-signed-step1.pdf"),
            signedOnce,
        );
        console.log("✅ First signature applied via full rewrite");

        // 4. Second signature (automatically uses incremental update)
        console.log("✍️ Applying second signature (incremental)...");
        const signedTwice = await signer.sign(signedOnce, provider2, {
            reason: "Final countersign",
            location: "Office B",
            signerName: "Second Signer",
            fieldName: "Signature2",
            rect: [350, 50, 550, 150], // Bottom right
        });
        await writeFile(
            path.join(OUTPUT_DIR, "multi-signed-final.pdf"),
            signedTwice,
        );
        console.log("✅ Second signature applied via incremental update");

        // 5. Verify all signatures
        console.log("🔍 Verifying all signatures...");
        const results = await signer.verifyAll(signedTwice);

        console.log(`📊 Found ${results.length} signatures:`);
        results.forEach((res, i) => {
            console.log(`  Signature #${i + 1}:`);
            console.log(`    Field: ${res.fieldName}`);
            console.log(`    Valid: ${res.valid ? "✅ YES" : "❌ NO"}`);
            if (!res.valid) console.log(`    Reason: ${res.reason}`);
        });

        if (results.every((r) => r.valid)) {
            console.log(
                "\n🎉 All signatures are valid and document integrity is preserved!",
            );
        } else {
            console.log("\n⚠️ Some signatures are invalid.");
        }
    } catch (error) {
        console.error("❌ Multi-signature example failed:", error.message);
        if (error.message.includes("ENOENT")) {
            console.log(
                "\n💡 Note: This example requires test certificates in the ./certs directory.",
            );
            console.log(
                "   You can create them using the test suite or forge.",
            );
        }
    } finally {
        await provider1.destroy();
        await provider2.destroy();
    }
}

runMultiSignatureExample().catch(console.error);
