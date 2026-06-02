#!/usr/bin/env node
/**
 * Generate a small test PKI under ./certs/ that produces PDFs whose
 * signatures include a real chain the reader can walk.
 *
 * Hierarchy:
 *   Test Root CA (self-signed)
 *     └─ Test Intermediate CA (signed by root)
 *          ├─ Default signer  (signed by intermediate)
 *          └─ Test signer 2   (signed by intermediate)
 *
 * Outputs (relative to repo root):
 *   certs/cert.pem, certs/key.pem              - default signer
 *   certs/test-signer-2.cert.pem,
 *   certs/test-signer-2.key.pem                - secondary signer for multi-sig
 *   certs/chain.pem                            - intermediate + root (embed in chainPath)
 *   certs/ca-root.crt                          - root cert; install in your trust store
 *   certs/test.p12                             - PKCS#12 of the default signer
 *
 * Idempotent: skips files that already exist.
 * Usage: node tests/scripts/generate-test-certs.js
 */
import { existsSync, mkdirSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import forge from "node-forge";

const CERTS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "certs");
const P12_PASSWORD = "test123";

function generateRsaKeyPair() {
  return new Promise((resolvePair, reject) => {
    forge.pki.rsa.generateKeyPair({ bits: 2048, workers: -1 }, (err, keys) => {
      if (err) reject(err);
      else resolvePair(keys);
    });
  });
}

function buildCert({ keys, subject, issuerCert, issuerKey, isCa, eku }) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = "01" + Date.now().toString(16) + Math.floor(Math.random() * 1e6).toString(16);
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 1);
  cert.setSubject(subject);
  cert.setIssuer(issuerCert ? issuerCert.subject.attributes : subject);
  const extensions = [
    { name: "basicConstraints", cA: !!isCa, critical: true },
    isCa
      ? { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true }
      : { name: "keyUsage", digitalSignature: true, nonRepudiation: true, critical: true },
  ];
  if (eku) extensions.push({ name: "extKeyUsage", ...eku });
  cert.setExtensions(extensions);
  cert.sign(issuerKey || keys.privateKey, forge.md.sha256.create());
  return cert;
}

function newSubject(commonName) {
  return [
    { name: "commonName", value: commonName },
    { name: "organizationName", value: "pdf-signer tests" },
    { name: "countryName", value: "US" },
  ];
}

async function writeIfMissing(path, content) {
  if (existsSync(path)) return false;
  await writeFile(path, content);
  return true;
}

function assertPairState(certPath, keyPath) {
  const hasCert = existsSync(certPath);
  const hasKey = existsSync(keyPath);
  if (hasCert !== hasKey) {
    throw new Error(
      `Partial certificate pair found. Remove both files or restore the missing one: ${certPath}, ${keyPath}`,
    );
  }
  return hasCert;
}

async function readCertKeyPair(certPath, keyPath) {
  return {
    cert: forge.pki.certificateFromPem(await readFile(certPath, "utf-8")),
    key: forge.pki.privateKeyFromPem(await readFile(keyPath, "utf-8")),
  };
}

async function writePairIfMissing(certPath, keyPath, subject, issuer) {
  if (assertPairState(certPath, keyPath)) return null;
  const keys = await generateRsaKeyPair();
  const cert = buildCert({ keys, subject, issuerCert: issuer.cert, issuerKey: issuer.key });
  await writeIfMissing(certPath, forge.pki.certificateToPem(cert));
  await writeIfMissing(keyPath, forge.pki.privateKeyToPem(keys.privateKey));
  return { keys, cert };
}

async function main() {
  await mkdirSync(CERTS_DIR, { recursive: true });
  const created = [];

  // 1. Root CA (self-signed)
  const rootCertPath = join(CERTS_DIR, "ca-root.crt");
  const rootKeyPath = join(CERTS_DIR, "ca-root.key.pem");
  let root;
  if (assertPairState(rootCertPath, rootKeyPath)) {
    root = await readCertKeyPair(rootCertPath, rootKeyPath);
  } else {
    const keys = await generateRsaKeyPair();
    const cert = buildCert({
      keys,
      subject: newSubject("Test Root CA"),
      issuerCert: null,
      issuerKey: null,
      isCa: true,
    });
    await writeIfMissing(rootCertPath, forge.pki.certificateToPem(cert));
    await writeIfMissing(rootKeyPath, forge.pki.privateKeyToPem(keys.privateKey));
    created.push(rootCertPath, rootKeyPath);
    root = { keys, cert };
  }

  // 2. Intermediate CA (signed by root)
  const intCertPath = join(CERTS_DIR, "ca-intermediate.cert.pem");
  const intKeyPath = join(CERTS_DIR, "ca-intermediate.key.pem");
  let intermediate;
  if (assertPairState(intCertPath, intKeyPath)) {
    intermediate = await readCertKeyPair(intCertPath, intKeyPath);
  } else {
    const keys = await generateRsaKeyPair();
    const cert = buildCert({
      keys,
      subject: newSubject("Test Intermediate CA"),
      issuerCert: root.cert,
      issuerKey: root.key,
      isCa: true,
    });
    await writeIfMissing(intCertPath, forge.pki.certificateToPem(cert));
    await writeIfMissing(intKeyPath, forge.pki.privateKeyToPem(keys.privateKey));
    created.push(intCertPath, intKeyPath);
    intermediate = { keys, cert };
  }

  // 3. Leaf signers (signed by intermediate)
  const leaves = [
    { cert: "cert.pem", key: "key.pem", cn: "Test Signer" },
    { cert: "test-signer-2.cert.pem", key: "test-signer-2.key.pem", cn: "Test Signer 2" },
  ];
  for (const leaf of leaves) {
    const certPath = join(CERTS_DIR, leaf.cert);
    const keyPath = join(CERTS_DIR, leaf.key);
    if (await writePairIfMissing(certPath, keyPath, newSubject(leaf.cn), intermediate)) {
      created.push(certPath, keyPath);
    }
  }

  // 4. Chain file (intermediate + root) for PemProvider's chainPath
  const chainPath = join(CERTS_DIR, "chain.pem");
  if (
    await writeIfMissing(
      chainPath,
      forge.pki.certificateToPem(intermediate.cert) + forge.pki.certificateToPem(root.cert),
    )
  ) {
    created.push(chainPath);
  }

  // 5. PKCS#12 of the default signer
  const p12Path = join(CERTS_DIR, "test.p12");
  if (!existsSync(p12Path)) {
    const leafCertPem = await readFile(join(CERTS_DIR, "cert.pem"), "utf-8");
    const leafKeyPem = await readFile(join(CERTS_DIR, "key.pem"), "utf-8");
    const leafCert = forge.pki.certificateFromPem(leafCertPem);
    const leafKey = forge.pki.privateKeyFromPem(leafKeyPem);
    const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
      leafKey,
      [leafCert, intermediate.cert, root.cert],
      P12_PASSWORD,
      {
        algorithm: "3des",
      },
    );
    const der = Buffer.from(forge.asn1.toDer(p12Asn1).getBytes(), "binary");
    await writeFile(p12Path, der);
    created.push(p12Path);
  }

  if (created.length === 0) {
    process.stdout.write("[generate-test-certs] certs/ already populated — nothing to do\n");
  } else {
    for (const f of created) process.stdout.write(`[generate-test-certs] created: ${f}\n`);
  }
}

main().catch((err) => {
  console.error("[generate-test-certs] failed:", err);
  process.exit(1);
});
