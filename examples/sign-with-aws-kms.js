// examples/sign-with-aws-kms.js
import { PdfSigner, KMSProvider, awsDriver } from "pdf-signer";
import { readFile, writeFile } from "fs/promises";

async function signWithAWSKMS() {
    const certPem = await readFile("./certs/signing-cert.pem", "utf8");
    const provider = new KMSProvider({
        driver: awsDriver,
        region: "us-east-1",
        keyId: "arn:aws:kms:us-east-1:123456789:key/your-key-id",
        certificatePem: certPem,
    });

    await provider.initialize();

    const signer = new PdfSigner({ algorithm: "SHA256withRSA" });
    const pdf = await readFile("./output/test.pdf");
    const signed = await signer.sign(pdf, provider);

    await writeFile("./output/test-signed.pdf", signed);
    console.log(`✅ Signed PDF saved: ${signed.length} bytes`);

    await provider.destroy();
}

signWithAWSKMS().catch(console.error);
