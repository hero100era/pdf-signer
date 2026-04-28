# Project Overview: PDF Signer Core

`pdf-signer` is a high-performance Node.js library designed for digitally signing and verifying PDF documents. It supports standard CMS detached signatures (P7/CMS) and integrates with various signing providers, including local certificates and cloud-based Key Management Services (KMS).

## Key Technologies
- **PDF Manipulation**: `pdf-lib` for reading and modifying PDF structures, including incremental updates for multi-signature support.
- **Cryptography & CMS**: `node-forge`, `pkijs`, and `asn1js` for building and verifying PKCS#7/CMS structures.
- **Signature Providers**:
    - **P12**: `node-forge` for local `.p12`/`.pfx` files.
    - **AWS KMS**: `@aws-sdk/client-kms`.
    - **Azure Key Vault**: `@azure/keyvault-keys` and `@azure/identity`.
    - **Google Cloud KMS**: `@google-cloud/kms`.
    - **SoftHSM/PKCS#11**: `pkcs11js` for hardware/software HSM integration.
- **Runtime & Tooling**: Optimized for **Bun**, using **Vitest** for testing and **ESLint** for linting.

## Architecture
- **`src/core/`**: Core signing logic.
    - `PdfSigner.js`: Main facade for signing and verification orchestration.
    - `SigningPipeline.js`: Full signing flow orchestrator (init → sign → finalize).
    - `SigningConfig.js`: Resolves and normalizes all signing options.
    - `SignatureContext.js`: Mutable state holder for a single signing operation.
    - `PdfProcessor.js`: High-level coordinator for PDF structural changes during signing.
    - `PdfFormHandler.js`: AcroForm, signature fields, and DSS management.
    - `PdfIncrementalUpdater.js`: PDF incremental update (xref, trailer) for multi-signature.
    - `ByteRangeManager.js`: ByteRange placeholder discovery and signature insertion.
    - `SignatureAppearanceBuilder.js`: Visual signature appearance generation.
    - `AdvancedCMSBuilder.js`: Constructs the PKCS#7/CMS signature structures.
    - `LtvManager.js`: Long-Term Validation data (OCSP/CRL) and DSS management.
    - `SignatureExtractor.js`: Extracts signatures from PDFs for verification.
    - `SignatureVerifier.js`: Verifies digital signatures in PDF documents.
    - `eidas.js`: PAdES/eIDAS compliance helpers (levels, subfilters, signing-certificate-v2).
    - `algorithms.js`: Unified algorithm registry (RSA/ECDSA, hash OIDs, provider mappings).
    - `oids.js`: Centralized OID constants (CMS, X.509, QC, OCSP, eIDAS).
    - `constants.js`: Magic numbers (placeholder sizes, limits).
    - `ProviderConfigSchema.js`: Config normalization and validation for providers.
- **`src/providers/`**: Pluggable signature providers implementing `BaseProvider`.
- **`src/utils/`**: Shared utilities for certificates, OCSP checking, timestamping, and PKI.js setup.

---

## Building and Running

### Prerequisites
- [Bun](https://bun.sh/) (preferred) or Node.js.
- For HSM support: OpenSC and SoftHSM2 (see `README.md` for setup).

### Install Dependencies
```bash
bun install
```

### Run Examples
Examples are located in the `examples/` directory and demonstrate various signing workflows.
```bash
# Sign with P12 (requires certs/test.p12)
P12_PASSWORD=test123 bun examples/sign-with-p12.js

# Multi-signature workflow
P12_PASSWORD=test123 bun examples/sign-multi.js
```

### Running Tests
The project uses Vitest for unit and integration testing.
```bash
# Run all tests
bun test

# Run a specific test file
bun test tests/multisig.test.js
```

---

## Development Conventions

### Incremental Updates for Multi-Signing
The library supports multi-signature workflows by using **PDF incremental updates**. When adding a second or subsequent signature, `PdfProcessor` delegates to `PdfIncrementalUpdater` to preserve the original PDF bytes and append new objects, an incremental XRef table, and a new trailer.
- **Mandatory**: When performing incremental updates, the last trailer must include `Size`, `Root`, and `Prev` entries to ensure validation in tools like Adobe Acrobat or PDF-XChange Editor.
- **XRef Format**: Each entry in the incremental XRef table must be exactly 20 bytes long (including EOL `\r\n`).

### Error Handling
- Use specific error classes from `src/utils/Errors.js` (e.g., `ValidationError`, `CryptoError`, `StructureError`).
- Always include a descriptive message and an error code where applicable.

### Testing Practices
- **Reproduction Scripts**: Before fixing a bug, create a reproduction script (like `reproduce_multisig_failure.js`) to confirm the issue and verify the fix.
- **Verify All Signatures**: When testing multi-signature workflows, always use `signer.verifyAll(pdfBuffer)` to ensure all signatures in the chain remain valid.

### Coding Style
- **ES Modules**: The project uses native ES Modules (`"type": "module"` in `package.json`).
- **Formatting**: Adhere to existing patterns for indentation and naming (camelCase for variables/functions, PascalCase for classes).
- **Logging**: Use the internal `Logger` utility from `src/utils/Logger.js` for consistent output across the library.
