# PDF Signer Core

A powerful and flexible Node.js library for digitally signing and verifying PDF documents. It supports standard P7/CMS detached signatures and integrates with multiple hardware and cloud key management services (KMS).

## Features

- **EU Regulation 910/2014 (eIDAS) Compliance**: Create PAdES signatures compliant with European eIDAS regulation for cross-border digital signatures.
- **Standard Compliance**: Implements CMS detached signatures for PDF signing.
- **Multiple Signature Providers**:
  - **PEM**: Sign using PEM-formatted certificates and private keys (recommended).
  - **P12**: Sign using local `.p12` or `.pfx` certificates (legacy).
  - **SoftHSM/PKCS#11**: Sign using hardware or software HSMs.
  - **AWS KMS**: Use AWS Key Management Service for secure signing.
  - **Google Cloud KMS**: Use GCP Cloud KMS for signing.
  - **Azure Key Vault**: Use Azure Key Vault Keys for signing.
- **RFC 3161 Timestamping**: Supports including trusted timestamps in signatures for long-term validation.
- **PDF Signature Verification**: Easily verify signed PDFs and extract signer information.
- **Customizable Appearance**: Configure signing reason, location, and visual position in the PDF.
- **Long-Term Validation (LTV)**: Include validation data (OCSP/CRL) for signatures that remain verifiable over time.

## Installation

```bash
npm install pdf-signer
```

If you use optional backends, install their peer dependencies:

```bash
# Google Cloud KMS (cloudKMSDriver)
npm install @google-cloud/kms

# SoftHSM / PKCS#11 (SoftHSMProvider)
npm install pkcs11js
```

## Public API

The package intentionally exposes a small top-level API:

- `PdfSigner`
- `createProvider()`
- `PemProvider`
- `P12Provider`
- `SoftHSMProvider`
- `KMSProvider`
- `awsDriver`, `cloudKMSDriver`, `azureKeyVaultDriver`
- `TimestampProvider`
- `EIDAS_LEVELS`, `PADES_SUBFILTERS`, `getPAdESSubFilter`

## Internal Architecture

The public `PdfSigner` facade composes focused internal services:

- `SigningConfig` resolves user options, eIDAS defaults, TSA settings, and placeholder sizing.
- `SigningPipeline` coordinates the signing sequence without owning low-level PDF or CMS details.
- `PdfRevisionService` prepares PDF revisions, AcroForm state, signature dictionaries, DSS data, visual appearances, ByteRange placeholders, and incremental updates.
- `CmsSigningService` creates authenticated attributes, delegates raw signing to the provider, optionally timestamps the signature, and builds CMS SignedData.
- `PdfFinalizationService` appends VRI data for PAdES-LT and coordinates PAdES-LTA document timestamps.
- `DocumentTimestampService` creates document timestamp revisions.
- `SignatureExtractor`, `SignatureVerifier`, and `SignatureComplianceAnalyzer` split verification into extraction, CMS validation, and PAdES/eIDAS evidence analysis.

## Quick Start

### Sign with a PEM Certificate (Recommended)

```javascript
import { readFile, writeFile } from "fs/promises";
import { PdfSigner, PemProvider } from "pdf-signer";

async function main() {
  // 1. Initialize the provider
  const provider = new PemProvider({
    certPath: "./path/to/certificate.pem",
    keyPath: "./path/to/private-key.pem",
  });
  await provider.initialize();

  // 2. Configure the signer
  const signer = new PdfSigner({
    algorithm: "SHA256withRSA",
    includeTimestamp: false,
  });

  // 3. Read PDF
  const pdfBuffer = await readFile("./document.pdf");

  // 4. Sign PDF
  const signedPdf = await signer.sign(pdfBuffer, provider, {
    reason: "Contract Approval",
    location: "Singapore",
    pageIndex: 0,
    rect: [50, 50, 250, 150], // [x1, y1, x2, y2]
  });

  // 5. Save results
  await writeFile("./document-signed.pdf", signedPdf);
  console.log("PDF signed successfully!");

  // Cleanup
  await provider.destroy();
}

main().catch(console.error);
```

### Sign with a P12 Certificate

```javascript
import { readFile, writeFile } from "fs/promises";
import { PdfSigner, P12Provider } from "pdf-signer";

async function main() {
  // 1. Initialize the provider
  const provider = new P12Provider({
    p12Path: "./path/to/certificate.p12",
    password: "your-password",
  });
  await provider.initialize();

  // 2. Configure the signer
  const signer = new PdfSigner({
    algorithm: "SHA256withRSA",
    includeTimestamp: false,
  });

  // 3. Read PDF
  const pdfBuffer = await readFile("./document.pdf");

  // 4. Sign PDF
  const signedPdf = await signer.sign(pdfBuffer, provider, {
    reason: "Contract Approval",
    location: "Singapore",
    pageIndex: 0,
    rect: [50, 50, 250, 150], // [x1, y1, x2, y2]
  });

  // 5. Save results
  await writeFile("./document-signed.pdf", signedPdf);
  console.log("PDF signed successfully!");

  // Cleanup
  await provider.destroy();
}

main().catch(console.error);
```

### Sign with AWS KMS

```javascript
import { PdfSigner, createProvider } from "pdf-signer";

const provider = await createProvider("aws-kms", {
  keyId: "your-kms-key-id",
  region: "us-east-1",
  certificatePem: process.env.SIGNING_CERT_PEM,
  credentials: {
    accessKeyId: "...",
    secretAccessKey: "...",
  },
});

await provider.initialize();
// ... rest of the signing logic remains the same ...
```

### Sign with a Unified KMS Provider

```javascript
import { KMSProvider, awsDriver } from "pdf-signer";

const provider = new KMSProvider({
  driver: awsDriver,
  keyId: "your-kms-key-id",
  region: "us-east-1",
  certificatePem: process.env.SIGNING_CERT_PEM,
  credentials: {
    accessKeyId: "...",
    secretAccessKey: "...",
  },
});

await provider.initialize();
```

### Sign with SoftHSM (PKCS#11)

```javascript
import { PdfSigner, SoftHSMProvider } from "pdf-signer";

const provider = new SoftHSMProvider({
  libraryPath: "/usr/lib/softhsm/libsofthsm2.so",
  slot: 0,
  pin: "1234",
  keyLabel: "my-signing-key",
});

await provider.initialize();
// ... rest of the signing logic remains the same ...
```

## API Reference

### `createProvider(type, config)`

Creates a provider instance from a provider type string.

- Supported types: `"pem"`, `"p12"`, `"softhsm"`, `"aws-kms"`, `"cloud-kms"`, `"azure-kv"`
- Returns: an uninitialized provider instance

```javascript
const provider = await createProvider("pem", {
  certPath: "./certs/certificate.pem",
  keyPath: "./certs/private-key.pem",
});

await provider.initialize();
```

### Signature Providers

#### `PemProvider(config)` (Recommended)

Creates a provider for PEM-formatted certificates and private keys.

- **`config`**:
  - `certPath` (string): Path to the certificate PEM file. Alternatively, use `certPem` for a PEM string.
  - `keyPath` (string): Path to the private key PEM file. Alternatively, use `keyPem` for a PEM string.
  - `chainPath` (string): Optional path to a PEM file containing the certificate chain.
  - `keyPassphrase` (string): Optional passphrase for encrypted private keys.

```javascript
const provider = new PemProvider({
  certPath: "./certs/certificate.pem",
  keyPath: "./certs/private-key.pem",
});
await provider.initialize();
```

#### `P12Provider(config)` (Legacy)

Creates a provider for PKCS#12 (.p12/.pfx) certificates.

- **`config`**:
  - `p12Path` (string): Path to the P12 file. Alternatively, use `p12Buffer` for a Buffer.
  - `password` (string): Password to decrypt the P12 file.

```javascript
const provider = new P12Provider({
  p12Path: "./certs/certificate.p12",
  password: "your-password",
});
await provider.initialize();
```

#### `SoftHSMProvider(config)`

Creates a provider for PKCS#11-compatible HSMs, including SoftHSM.

- **`config`**:
  - `libraryPath` (string): Path to the PKCS#11 module.
  - `slot` (number): Token slot index.
  - `pin` (string): User PIN for the token.
  - `keyLabel` (string): Label of the private key object.
  - `certLabel` (string): Optional label of the certificate object.
  - `certPath` (string): Optional PEM path used when the token does not expose the full chain.

#### `KMSProvider(config)`

Creates a provider for cloud KMS backends through a driver.

- **`config`**:
  - `driver` (object): One of `awsDriver`, `cloudKMSDriver`, or `azureKeyVaultDriver`.
  - `certificatePem` (string): PEM-encoded leaf signing certificate. Required.
  - `certificateChainPems` (string[]): Optional PEM-encoded certificate chain.
  - `credentials` (object): Optional cloud-provider credentials.

Provider-specific fields:

- `awsDriver`:
  - `keyId` (string): AWS KMS key ID or ARN.
  - `region` (string): AWS region.
- `cloudKMSDriver`:
  - `projectId` (string): GCP project ID.
  - `locationId` (string): KMS location.
  - `keyRingId` (string): KMS key ring name.
  - `keyId` (string): KMS key name.
  - `keyVersionId` (string): Optional key version.
- `azureKeyVaultDriver`:
  - `vaultUrl` (string): Azure Key Vault URL.
  - `keyName` (string): Key name.
  - `keyVersion` (string): Optional key version.

### `PdfSigner(options)`

Creates a new signer instance.

- **`options`**:
  - `algorithm` (string): Supported values are `"SHA256withRSA"`, `"SHA384withRSA"`, `"SHA512withRSA"`, `"SHA256withECDSA"`, `"SHA384withECDSA"`, and `"SHA512withECDSA"`. Default: `"SHA256withRSA"`.
  - `eidasLevel` (string): EU Regulation 910/2014 compliance level. Values: `"legacy"`, `"baseline"` (default), `"t-level"`, `"lt-level"`, `"lta-level"`.
  - `includeTimestamp` (boolean): Whether to include an RFC 3161 timestamp. Default: `false`.
  - `tsaUrl` (string): The URL of the Time Stamping Authority.
  - `tsaUsername` / `tsaPassword` (string): Optional credentials for the TSA.
  - `signaturePlaceholderSize` (number): The size in bytes reserved for the signature. Default: `32768`.
  - `includeLTV` (boolean): Include Long-Term Validation data (DSS). Default: `false`.

### `signer.sign(pdfBuffer, provider, metadata)`

Digitally signs the provided PDF buffer.

- **`pdfBuffer`**: The original PDF as a Buffer.
- **`provider`**: An initialized instance of a signature provider.
- **`metadata`**:
  - `reason` (string): Reason for signing.
  - `location` (string): Location of signing.
  - `contactInfo` (string): Contact information of the signer.
  - `pageIndex` (number): The page where the signature field will be placed (0-indexed).
  - `rect` (number[]): Visual coordinates `[x1, y1, x2, y2]` for the signature field.
  - `signingTime` (Date): Optional custom signing time.

### `signer.verify(pdfBuffer)`

Verifies the digital signatures in the PDF.

- **Returns**: An object containing `valid` (boolean), `signerInfo`, and more.

### `signer.verifyAll(pdfBuffer)`

Verifies all signatures found in the PDF.

### `signer.addDocumentTimestamp(pdfBuffer)`

Adds a document timestamp revision. This is mainly useful for PAdES-LTA flows.

### `TimestampProvider(config)`

Creates an RFC 3161 timestamp client.

- **`config`**:
  - `url` (string): TSA endpoint URL.
  - `username` (string): Optional TSA username.
  - `password` (string): Optional TSA password.

### eIDAS Helpers

- `EIDAS_LEVELS`: named constants for eIDAS modes
- `PADES_SUBFILTERS`: known PDF subfilter values
- `getPAdESSubFilter(level)`: resolves the expected subfilter for an eIDAS level

## EU Regulation 910/2014 (eIDAS) Compliance

This library supports creating PAdES signatures compliant with EU Regulation 910/2014 (eIDAS) for use in European cross-border digital transactions.

### eIDAS Compliance Levels

| Level       | Standard  | SubFilter             | Timestamp | Validation Data | Description                      |
| ----------- | --------- | --------------------- | --------- | --------------- | -------------------------------- |
| `legacy`    | Adobe     | `adbe.pkcs7.detached` | Optional  | No              | Legacy Adobe compatibility       |
| `baseline`  | PAdES-B   | `ETSI.CAdES.detached` | No        | No              | Basic eIDAS compliance (default) |
| `t-level`   | PAdES-T   | `ETSI.CAdES.detached` | Yes       | No              | Trusted signing time             |
| `lt-level`  | PAdES-LT  | `ETSI.CAdES.detached` | Yes       | Yes             | Long-term validation             |
| `lta-level` | PAdES-LTA | `ETSI.CAdES.detached` | Yes       | Yes + Archive   | Archival preservation            |

### eIDAS Example

```javascript
import { PdfSigner, PemProvider, EIDAS_LEVELS } from "pdf-signer";

const provider = new PemProvider({
  certPath: "./certificate.pem",
  keyPath: "./private-key.pem",
});
await provider.initialize();

// Create PAdES-B-Baseline signature (eIDAS compliant)
const signer = new PdfSigner({
  algorithm: "SHA256withRSA",
  eidasLevel: EIDAS_LEVELS.BASELINE, // or "baseline"
});

const signedPdf = await signer.sign(pdfBuffer, provider, {
  reason: "Contract Approval",
  location: "Berlin, Germany",
});
```

### PAdES-T with Trusted Timestamp

```javascript
const signer = new PdfSigner({
  algorithm: "SHA256withRSA",
  eidasLevel: "t-level",
  tsaUrl: "http://timestamp.digicert.com",
});
```

## Examples

### Test certificates

The test suite uses a small in-tree PKI built by `tests/scripts/generate-test-certs.js`
(auto-run via the `pretest` npm hook). It produces a proper two-level chain so
that signed PDFs include a complete certificate chain for the reader to walk:

```
Test Root CA (self-signed)
  └─ Test Intermediate CA
       ├─ Default signer  (cert.pem / key.pem / test.p12)
       └─ Test signer 2   (test-signer-2.cert.pem)
```

To fully trust signatures in a PDF reader, install the root into the reader's
trust store:

```bash
# macOS (Adobe Reader, Preview, etc.)
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain certs/ca-root.crt

# Linux (NSS-based readers like Adobe Reader)
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Test Root CA" -i certs/ca-root.crt

# Windows: double-click certs/ca-root.crt → Install Certificate → Trusted Root Certification Authorities
```

Without installing the root, the reader will still display the full chain but
mark the signature as "identity unknown" because the root isn't trusted.

### 1. Generate P12 Certificate (manual / outside the test suite)

If you want a self-signed cert without the test PKI:

```bash
# 1. Generate private key and certificate
openssl req -x509 -newkey rsa:2048 -keyout certs/key.pem -out certs/cert.pem -days 365 -nodes -subj "/CN=Test Signer/O=My Company/C=US" -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=digitalSignature,nonRepudiation"

# 2. Bundle into PKCS#12
openssl pkcs12 -export -out certs/test.p12 -inkey certs/key.pem -in certs/cert.pem -passout pass:test123
```

#### Test run with P12

You can use various Time Stamping Authorities (TSA):

- **DigiCert**: `http://timestamp.digicert.com`
- **GlobalSign**: `http://timestamp.globalsign.com/tsa/r6advanced1`
- **FreeTSA**: `https://freetsa.org/tsr`

```bash
# Without timestamp
P12_PASSWORD=test123 bun examples/sign-with-p12.js

# With timestamp
P12_PASSWORD=test123 TSA_URL=http://timestamp.digicert.com bun examples/sign-with-p12.js
```

### 2. Sign with SoftHSM (PKCS#11)

To test with SoftHSM, you need to have `softhsm2` installed and initialized.

#### Setup SoftHSM (Ubuntu/Debian)

```bash
# 1. Install dependencies
sudo apt-get install softhsm2 opensc

# 2. Create local SoftHSM configuration
mkdir -p $HOME/.softhsm/tokens
echo "directories.tokendir = $HOME/.softhsm/tokens" > $HOME/.softhsm/softhsm2.conf
export SOFTHSM2_CONF=$HOME/.softhsm/softhsm2.conf

# 3. Initialize a new token
# Use --free to find an available slot
softhsm2-util --init-token --free --label "MyToken" --pin 1234 --so-pin 1234

# 4. Import the private key (Must be PKCS#8)
# Convert the key to a PKCS#8 PEM file (SoftHSM2 expects PEM format)
openssl pkcs8 -topk8 -inform PEM -outform PEM -in certs/key.pem -out certs/key.pk8 -nocrypt

# Import using the token label (avoids "Slot does not exist" errors)
softhsm2-util --import certs/key.pk8 --token "MyToken" --label "my-signing-key" --id "01" --pin 1234

# 5. Import the certificate (using pkcs11-tool)
# Convert cert to DER first
openssl x509 -in certs/cert.pem -outform DER -out certs/cert.der
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 --write-object certs/cert.der --type cert --label "my-signing-cert" --id "01"
```

#### Troubleshooting: "The given slot does not exist"

If you get this error when using `softhsm2-util --slot 0`, it often means the slot ID has been reassigned after initialization. Always use `--token "YourLabel"` instead of `--slot` for utility commands.

#### Run the SoftHSM example

`pkcs11js` is an optional peer dependency (`npm install pkcs11js`); npm compiles its native addon against your local Node runtime during installation (if you switch Node versions later, run `npm rebuild pkcs11js`).

```bash
export SOFTHSM2_CONF=$HOME/.softhsm/softhsm2.conf
HSM_PIN=1234 TSA_URL=http://timestamp.digicert.com bun examples/sign-with-softhsm.js
```

## Supported Providers

| Provider                              | Type      | Description                                         |
| :------------------------------------ | :-------- | :-------------------------------------------------- |
| `PemProvider`                         | File      | Signs using PEM certificate and key material.       |
| `P12Provider`                         | File      | Signs using a `.p12`/`.pfx` certificate file.       |
| `SoftHSMProvider`                     | PKCS#11   | Integrates with Hardware/Software HSMs via PKCS#11. |
| `KMSProvider` + `awsDriver`           | Cloud KMS | Signs using AWS KMS asymmetric keys.                |
| `KMSProvider` + `cloudKMSDriver`      | Cloud KMS | Signs using Google Cloud KMS HSM or software keys.  |
| `KMSProvider` + `azureKeyVaultDriver` | Cloud KMS | Signs using Azure Key Vault Keys.                   |

## Dependencies

- **pdf-lib**: For PDF document manipulation.
- **node-forge**: For PKCS#12 parsing and RSA signing in the P12 provider.
- **pkijs/asn1js**: ASN.1/CMS building and verification dependencies used by the library.
- **pkcs11js**: For HSM integration.

## License

ISC
