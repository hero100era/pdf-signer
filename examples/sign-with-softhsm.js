// examples/sign-with-softhsm.js
import { PdfSigner, SoftHSMProvider } from "@pdf-signer/core";
import { readFile, writeFile } from "fs/promises";

async function signWithSoftHSM() {
    const provider = new SoftHSMProvider({
        libraryPath: "/usr/lib/softhsm/libsofthsm2.so",
        slot: 0,
        pin: process.env.HSM_PIN,
        keyLabel: "my-signing-key",
        certLabel: "my-signing-cert",
    });

    await provider.initialize();

    const signer = new PdfSigner({ algorithm: "SHA256withRSA" });
    const pdf = await readFile("./output/test.pdf");
    const signed = await signer.sign(pdf, provider);

    await writeFile("./output/test-signed.pdf", signed);
    await provider.destroy();
}

signWithSoftHSM().catch(console.error);