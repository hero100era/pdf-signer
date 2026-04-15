// examples/sign-eidas-compliant.js
/**
 * Example: Create EU Regulation 910/2014 (eIDAS) compliant signatures
 *
 * This example demonstrates how to create PAdES signatures compliant with
 * EU Regulation 910/2014 (eIDAS) for use in European cross-border transactions.
 *
 * eIDAS Levels:
 * - baseline: PAdES-B-Baseline (basic CAdES-BES)
 * - t-level: PAdES-T (with trusted timestamp)
 * - lt-level: PAdES-LT (with validation data)
 * - lta-level: PAdES-LTA (with archival timestamp)
 */

import { readFile, writeFile } from "fs/promises";
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "pdf-signer";

async function signEIDASBaseline() {
    console.log("=== PAdES-B-Baseline Signature (eIDAS Compliant) ===");

    const provider = new PemProvider({
        certPath: "./certs/cert.pem",
        keyPath: "./certs/key.pem",
        verifyChain: false, // Set to true in production with real certificates
    });
    await provider.initialize();

    // Create PAdES-B-Baseline signature
    // This is the minimum eIDAS compliant level
    const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.BASELINE, // or "baseline"
        verifyChain: false,
    });

    const pdfBuffer = await readFile("./output/test.pdf");

    const signedPdf = await signer.sign(pdfBuffer, provider, {
        reason: "Contract Approval",
        location: "Berlin, Germany",
        contactInfo: "signer@example.com",
        pageIndex: 0,
        rect: [50, 50, 250, 150],
    });

    await writeFile("./output/test-signed-eidas-baseline.pdf", signedPdf);
    console.log(`✅ PAdES-B-Baseline signed PDF saved: ${signedPdf.length} bytes`);
    console.log("   SubFilter: ETSI.CAdES.detached");
    console.log("   Includes: signing-certificate-v2 attribute (CAdES-BES)");

    await provider.destroy();
}

async function signEIDASWithTimestamp() {
    console.log("\n=== PAdES-T Signature (eIDAS with Timestamp) ===");

    const tsaUrl = process.env.TSA_URL || "http://timestamp.digicert.com";

    if (!tsaUrl) {
        console.log("⚠️  No TSA_URL configured, skipping timestamp example");
        return;
    }

    const provider = new PemProvider({
        certPath: "./certs/cert.pem",
        keyPath: "./certs/key.pem",
        verifyChain: false, // Set to true in production
    });
    await provider.initialize();

    // Create PAdES-T signature with trusted timestamp
    const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.T, // or "t-level"
        tsaUrl: tsaUrl,
        verifyChain: false,
    });

    const pdfBuffer = await readFile("./output/test.pdf");

    const signedPdf = await signer.sign(pdfBuffer, provider, {
        reason: "Legal Document Signing",
        location: "Paris, France",
        pageIndex: 0,
        rect: [50, 50, 250, 150],
    });

    await writeFile("./output/test-signed-eidas-t.pdf", signedPdf);
    console.log(`✅ PAdES-T signed PDF saved: ${signedPdf.length} bytes`);
    console.log("   Includes: RFC 3161 trusted timestamp");
    console.log("   Benefit: Trusted signing time from TSA");

    await provider.destroy();
}

async function signEIDASWithLTV() {
    console.log("\n=== PAdES-LT Signature (eIDAS with Long-Term Validation) ===");

    const provider = new PemProvider({
        certPath: "./certs/cert.pem",
        keyPath: "./certs/key.pem",
        verifyChain: false, // Set to true in production
    });
    await provider.initialize();

    // Create PAdES-LT signature with validation data
    const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.LT, // or "lt-level"
        includeLTV: true, // Include validation data (DSS)
        verifyChain: false,
    });

    const pdfBuffer = await readFile("./output/test.pdf");

    const signedPdf = await signer.sign(pdfBuffer, provider, {
        reason: "Long-term Archive Signature",
        location: "Brussels, Belgium",
        pageIndex: 0,
        rect: [50, 50, 250, 150],
    });

    await writeFile("./output/test-signed-eidas-lt.pdf", signedPdf);
    console.log(`✅ PAdES-LT signed PDF saved: ${signedPdf.length} bytes`);
    console.log("   Includes: Document Security Store (DSS)");
    console.log("   Includes: OCSP responses and certificate chain");
    console.log("   Benefit: Signature remains verifiable even after certificate expiry");

    await provider.destroy();
}

async function signEIDASWithArchive() {
    console.log("\n=== PAdES-LTA Signature (eIDAS Archival Level) ===");

    const tsaUrl = process.env.TSA_URL || "http://timestamp.digicert.com";

    const provider = new PemProvider({
        certPath: "./certs/cert.pem",
        keyPath: "./certs/key.pem",
        verifyChain: false,
    });
    await provider.initialize();

    // Create PAdES-LTA signature (Long Term Archival)
    // This adds baseline signature + LTV (DSS) + Archive Timestamp
    const signer = new PdfSigner({
        algorithm: "SHA256withRSA",
        eidasLevel: EIDAS_LEVELS.LTA, // or "lta-level"
        tsaUrl: tsaUrl,
        includeLTV: true,
        verifyChain: false,
    });

    const pdfBuffer = await readFile("./output/test.pdf");

    const signedPdf = await signer.sign(pdfBuffer, provider, {
        reason: "Archival Quality Signature",
        location: "Luxembourg City, Luxembourg",
        pageIndex: 0,
        rect: [50, 50, 250, 150],
    });

    await writeFile("./output/test-signed-eidas-lta.pdf", signedPdf);
    console.log(`✅ PAdES-LTA signed PDF saved: ${signedPdf.length} bytes`);
    console.log("   Includes: Baseline + DSS + Archive Timestamp");
    console.log("   Benefit: Maximum longevity and proof of existence");

    await provider.destroy();
}

async function compareEIDASLevels() {
    console.log("\n=== eIDAS Compliance Levels Comparison ===");
    console.log("");
    console.log("Level      | SubFilter            | Timestamp | Validation Data | Use Case");
    console.log("-----------|----------------------|-----------|-----------------|----------------------------------");
    console.log("legacy     | adbe.pkcs7.detached  | Optional  | No              | Legacy Adobe compatibility");
    console.log("baseline   | ETSI.CAdES.detached  | No        | No              | Basic eIDAS compliance");
    console.log("t-level    | ETSI.CAdES.detached  | Yes       | No              | Trusted signing time");
    console.log("lt-level   | ETSI.CAdES.detached  | Yes       | Yes (DSS)       | Long-term validation");
    console.log("lta-level  | ETSI.CAdES.detached  | Yes       | Yes + Archive   | Archival preservation");
    console.log("");
    console.log("ETSI Standards:");
    console.log("  - ETSI EN 319 142-1: PAdES digital signatures");
    console.log("  - ETSI EN 319 122-1: CAdES digital signatures");
    console.log("  - EU Regulation 910/2014: eIDAS regulation");
}

async function main() {
    try {
        await signEIDASBaseline();
        await signEIDASWithTimestamp();
        await signEIDASWithLTV();
        await signEIDASWithArchive();
        await compareEIDASLevels();

        console.log("\n✅ All eIDAS examples completed successfully!");
    } catch (error) {
        console.error("❌ Error:", error.message);
        process.exit(1);
    }
}

main();
