// examples/sign-with-softhsm.js
import { PdfSigner, SoftHSMProvider } from "@pdf-signer/core";
import { readFile, writeFile } from "fs/promises";

async function signWithSoftHSM() {
    // Config values from env if not provided
    const provider = new SoftHSMProvider({
        libraryPath: process.env.HSM_LIB || "/usr/lib/softhsm/libsofthsm2.so",
        slot: parseInt(process.env.HSM_SLOT || "0"),
        pin: process.env.HSM_PIN,
        keyLabel: process.env.HSM_KEY_LABEL || "my-signing-key",
        certLabel: process.env.HSM_CERT_LABEL || "my-signing-cert",
    });

    await provider.initialize();

    // PdfSigner automatically uses TSA_URL and enables timestamping if present
    const signer = new PdfSigner({ 
        algorithm: "SHA256withRSA" 
    });

    const pdf = await readFile("./output/test.pdf");
    const signed = await signer.sign(pdf, provider, {
        reason: "HSM Signing with Timestamp",
        location: "Secure Server",
    });

    await writeFile("./output/test-signed.pdf", signed);
    console.log(`✅ Signed PDF saved: ${signed.length} bytes`);

    // Verify the signature
    const result = await signer.verify(signed);
    console.log("Verification:", JSON.stringify(result, null, 2));

    await provider.destroy();
}

signWithSoftHSM().catch((err) => {
    console.error("Signing failed:", err.message);
    process.exit(1);
});
