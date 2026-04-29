# Code Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Audit all ~71 files across src/, tests/, examples/, and config for vulnerabilities, bugs, inconsistencies, and code simplifications, producing a single categorized findings report.

**Architecture:** The audit is broken into 13 review batches grouped by logical area. Each batch produces a findings section. A final compilation task merges all sections into the deliverable report at `docs/superpowers/audits/2026-04-29-code-audit.md`.

**Tech Stack:** Manual code review, grep for pattern scanning, `bun` for any scripted checks, markdown for report output.

---

### Task 1: Setup and dependency scan

**Files:**
- Create: `docs/superpowers/audits/2026-04-29-code-audit.md` (initial skeleton)

- [ ] **Step 1: Create report output directory**

```bash
mkdir -p docs/superpowers/audits
```

- [ ] **Step 2: Scan dependencies for known CVEs**

```bash
bun pm ls --all 2>/dev/null || npm ls --all 2>/dev/null
```

Also check for outdated packages:
```bash
npm outdated 2>/dev/null || true
```

Note: `bun` doesn't have a direct `audit` command, but we can use `npm audit` on the lock file if needed.

- [ ] **Step 3: Scan for hardcoded secrets and sensitive patterns across all source files**

```bash
grep -rn "password\|secret\|apiKey\|api_key\|token\|credential\|privateKey\|private_key" src/ --include="*.js" | grep -v "node_modules" | grep -v "\.test\." || true
```

- [ ] **Step 4: Scan for potentially unsafe patterns**

```bash
# eval, Function constructor usage
grep -rn "eval(\|new Function(" src/ --include="*.js" || true
# exec, spawn with string (not array) args — command injection risk
grep -rn "exec(\|execSync(\|spawn(" src/ --include="*.js" || true
# path traversal risk — unvalidated path joins
grep -rn "path.join\|path.resolve" src/ --include="*.js" || true
```

- [ ] **Step 5: Write report skeleton**

Write the initial report file at `docs/superpowers/audits/2026-04-29-code-audit.md`:

```markdown
# PDF Signer Code Audit Report
**Date:** 2026-04-29
**Scope:** src/, tests/, examples/, config, dependencies

## Executive Summary
*To be filled after all findings collected*

## Findings by Category
*To be filled after all findings collected*

## Detailed Findings
*To be filled after all findings collected*

## Dependency Scan
*To be filled after dependency scan*

## Methodology
Manual code review of all files in scope. Each file examined for vulnerabilities,
bugs, inconsistencies, and code simplifications. Supplemented with grep-based
pattern scanning for common anti-patterns.
```

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: add report skeleton and dependency scan"
```

---

### Task 2: Audit core — signing pipeline (PdfSigner, SigningPipeline, SigningConfig, SignatureContext)

**Files:**
- Review: `src/core/PdfSigner.js`
- Review: `src/core/SigningPipeline.js`
- Review: `src/core/SigningConfig.js`
- Review: `src/core/SignatureContext.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review PdfSigner.js**

Read `src/core/PdfSigner.js` in full. Check for:
- **Vulnerability:** Input validation on PDF buffers, signature verification bypass, unsafe crypto parameter handling
- **Bug:** Error propagation correctness, null/undefined checks on user input, edge cases (empty buffer, non-PDF data)
- **Inconsistency:** Method naming vs other core files, async pattern consistency, logger usage
- **Simplification:** Functions doing too much, repeated validation logic, unnecessary intermediate variables

Record findings with: file path, category, severity, description, impact, recommendation, relevant code snippet.

- [ ] **Step 2: Review SigningPipeline.js**

Read `src/core/SigningPipeline.js` in full. Same four-category check. Pay special attention to:
- Pipeline stage ordering — can stages be skipped or replayed?
- State leakage between pipeline invocations
- Error recovery — what happens if one stage fails mid-pipeline?

- [ ] **Step 3: Review SigningConfig.js**

Read `src/core/SigningConfig.js` in full. Same four-category check. Pay attention to:
- Default value security implications
- Config merging logic — can malicious config override safety settings?

- [ ] **Step 4: Review SignatureContext.js**

Read `src/core/SignatureContext.js` in full. Same four-category check. Pay attention to:
- Mutable state — any risk of stale state between operations?
- Field visibility — are internal fields properly scoped?

- [ ] **Step 5: Append findings to report**

Write all findings from this batch to the "Detailed Findings" section of the report. Format each finding as:

```markdown
### F-NN: [Title]
- **File:** path/to/file.js:line
- **Category:** Vulnerability | Bug | Inconsistency | Simplification
- **Severity:** Critical | High | Medium | Low
- **Description:** ...
- **Impact:** ...
- **Recommendation:** ...
- **Code:** `relevant snippet`
```

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: signing pipeline review (PdfSigner, SigningPipeline, SigningConfig, SignatureContext)"
```

---

### Task 3: Audit core — PDF manipulation (PdfProcessor, PdfFormHandler, PdfIncrementalUpdater, ByteRangeManager, SignatureAppearanceBuilder)

**Files:**
- Review: `src/core/PdfProcessor.js`
- Review: `src/core/PdfFormHandler.js`
- Review: `src/core/PdfIncrementalUpdater.js`
- Review: `src/core/ByteRangeManager.js`
- Review: `src/core/SignatureAppearanceBuilder.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review PdfProcessor.js**

Read `src/core/PdfProcessor.js` in full. Check for:
- **Vulnerability:** PDF structure injection via malformed input, unsafe byte range manipulation
- **Bug:** Multi-signature incremental update correctness, xref table format compliance (must be exactly 20 bytes per entry per GEMINI.md conventions)
- **Inconsistency:** Coordination patterns with PdfFormHandler and PdfIncrementalUpdater
- **Simplification:** Overly complex byte manipulation, duplicate PDF parsing logic

- [ ] **Step 2: Review PdfFormHandler.js**

Read `src/core/PdfFormHandler.js` in full. Pay attention to:
- AcroForm manipulation safety — can malformed AcroForm cause corruption?
- Signature field creation — duplicate field name handling
- DSS (Document Security Store) management correctness

- [ ] **Step 3: Review PdfIncrementalUpdater.js**

Read `src/core/PdfIncrementalUpdater.js` in full. Pay attention to:
- Incremental update correctness — are Size, Root, Prev entries always present?
- XRef table format — 20-byte entries with `\r\n` EOL as per GEMINI.md
- Cross-reference stream vs table format

- [ ] **Step 4: Review ByteRangeManager.js**

Read `src/core/ByteRangeManager.js` in full. Pay attention to:
- ByteRange placeholder sizing — are placeholder sizes sufficient (constants.js values)?
- Signature value insertion — off-by-one errors in byte offsets
- Hex string encoding — is the signature hex encoding correct?

- [ ] **Step 5: Review SignatureAppearanceBuilder.js**

Read `src/core/SignatureAppearanceBuilder.js` in full. Pay attention to:
- Appearance stream generation — any injection risk in user-supplied text?
- Font handling — fallback behavior
- Image/logo handling — path traversal in image paths?

- [ ] **Step 6: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 7: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: PDF manipulation review (PdfProcessor, PdfFormHandler, PdfIncrementalUpdater, ByteRangeManager, SignatureAppearanceBuilder)"
```

---

### Task 4: Audit core — crypto/CMS (AdvancedCMSBuilder, SignatureExtractor, SignatureVerifier, LtvManager)

**Files:**
- Review: `src/core/AdvancedCMSBuilder.js`
- Review: `src/core/SignatureExtractor.js`
- Review: `src/core/SignatureVerifier.js`
- Review: `src/core/LtvManager.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review AdvancedCMSBuilder.js**

Read `src/core/AdvancedCMSBuilder.js` in full. Check for:
- **Vulnerability:** CMS structure injection, signature attribute manipulation, digest algorithm downgrade attacks, improper authenticated vs signed attribute handling
- **Bug:** CMS message-digest computation correctness, SigningCertificateV2 attribute encoding, PAdES compliance
- **Inconsistency:** OID references — are they from `oids.js` or hardcoded?
- **Simplification:** Duplicate ASN.1 construction patterns

- [ ] **Step 2: Review SignatureExtractor.js**

Read `src/core/SignatureExtractor.js` in full. Pay attention to:
- Signature byte range parsing — handling of malformed byte ranges
- Multiple signature extraction — does it handle edge cases (corrupt signatures in chain)?
- Hex vs binary encoding confusion (node-forge uses "binary" encoding — per memory)

- [ ] **Step 3: Review SignatureVerifier.js**

Read `src/core/SignatureVerifier.js` in full. Pay attention to:
- **CRITICAL:** Signature verification bypass — can a crafted PDF bypass verification?
- Certificate chain validation — is every certificate in the chain verified?
- Timestamp signature verification — are document timestamps properly validated?
- Expired certificate handling — what happens with expired certs?

- [ ] **Step 4: Review LtvManager.js**

Read `src/core/LtvManager.js` in full. Pay attention to:
- DSS (Document Security Store) update correctness
- OCSP/CRL embedding — timestamp freshness, validity period checks
- LTV enabling — does it properly add all required validation material?

- [ ] **Step 5: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: crypto/CMS review (AdvancedCMSBuilder, SignatureExtractor, SignatureVerifier, LtvManager)"
```

---

### Task 5: Audit core — support modules (algorithms, oids, constants, eidas, ProviderConfigSchema)

**Files:**
- Review: `src/core/algorithms.js`
- Review: `src/core/oids.js`
- Review: `src/core/constants.js`
- Review: `src/core/eidas.js`
- Review: `src/core/ProviderConfigSchema.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review algorithms.js**

Read `src/core/algorithms.js` in full. Check for:
- **Vulnerability:** Weak algorithm inclusion (SHA-1?, MD5?), RSA key size minimums, EC curve safety
- **Bug:** Algorithm OID mapping correctness, provider algorithm compatibility matrix
- **Inconsistency:** Algorithm registry pattern vs other registries in the codebase

- [ ] **Step 2: Review oids.js**

Read `src/core/oids.js` in full. Check for:
- OID correctness per RFC/PAdES specs
- Missing OIDs for newer algorithms (Ed25519?, RSA-PSS variants?)
- Duplicate OID definitions across files

- [ ] **Step 3: Review constants.js**

Read `src/core/constants.js` in full. Check for:
- Placeholder sizes — are they adequate for worst-case signature sizes?
- Magic number documentation — why these values?
- Unused constants

- [ ] **Step 4: Review eidas.js**

Read `src/core/eidas.js` in full. Check for:
- eIDAS level enforcement — are B, T, LT, LTA levels correctly distinguished?
- Subfilter values per ETSI standards
- Compliance flag correctness

- [ ] **Step 5: Review ProviderConfigSchema.js**

Read `src/core/ProviderConfigSchema.js` in full. Check for:
- Config validation completeness — are all required fields validated?
- Default value safety
- Schema vs actual provider config consumption consistency

- [ ] **Step 6: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 7: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: core support modules review (algorithms, oids, constants, eidas, ProviderConfigSchema)"
```

---

### Task 6: Audit providers — local (P12Provider, PemProvider, BaseProvider, SoftHSMProvider)

**Files:**
- Review: `src/providers/BaseProvider.js`
- Review: `src/providers/P12Provider.js`
- Review: `src/providers/PemProvider.js`
- Review: `src/providers/SoftHSMProvider.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review BaseProvider.js**

Read `src/providers/BaseProvider.js` in full. Check for:
- Interface contract — are all methods that subclasses must implement clearly defined?
- Default implementations — safe defaults or dangerous no-ops?
- Error handling patterns inherited by all providers

- [ ] **Step 2: Review P12Provider.js**

Read `src/providers/P12Provider.js` in full. Pay attention to:
- **Vulnerability:** Private key extraction from P12 — is the key material properly handled (zeroed after use)?
- Password handling — password in memory, logging of password-adjacent data
- P12 parsing — node-forge API usage correctness
- Certificate chain extraction from P12

- [ ] **Step 3: Review PemProvider.js**

Read `src/providers/PemProvider.js` in full. Pay attention to:
- PEM parsing robustness — encrypted PEM, malformed headers
- Private key handling — same concerns as P12
- Multiple certificate handling in PEM bundles

- [ ] **Step 4: Review SoftHSMProvider.js**

Read `src/providers/SoftHSMProvider.js` in full. Pay attention to:
- PKCS#11 session management — session leaks, concurrent access
- Token PIN handling — memory exposure
- pkcs11js native module error handling — crashes on missing module?

- [ ] **Step 5: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: local providers review (BaseProvider, P12Provider, PemProvider, SoftHSMProvider)"
```

---

### Task 7: Audit providers — KMS (KMSProvider, BaseKMSProvider, drivers)

**Files:**
- Review: `src/providers/KMSProvider.js`
- Review: `src/providers/BaseKMSProvider.js`
- Review: `src/providers/drivers/AWSDriver.js`
- Review: `src/providers/drivers/AzureKeyVaultDriver.js`
- Review: `src/providers/drivers/CloudKMSDriver.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review KMSProvider.js**

Read `src/providers/KMSProvider.js` in full. Check for:
- Provider dispatch logic — is the correct driver always selected?
- Error handling across different KMS backends
- Configuration passthrough to drivers

- [ ] **Step 2: Review BaseKMSProvider.js**

Read `src/providers/BaseKMSProvider.js` in full. Check for:
- Base KMS operations contract
- Shared KMS logic correctness
- Authentication/credential handling patterns

- [ ] **Step 3: Review AWSDriver.js**

Read `src/providers/drivers/AWSDriver.js` in full. Pay attention to:
- **Vulnerability:** AWS credential handling — is the AWS SDK default credential chain safe?
- KMS SignRequest parameters — algorithm, message type correctness
- Region/hardcoded endpoint issues
- IAM permission requirements documentation

- [ ] **Step 4: Review AzureKeyVaultDriver.js**

Read `src/providers/drivers/AzureKeyVaultDriver.js` in full. Pay attention to:
- Azure credential handling — DefaultAzureCredential chain safety
- Key Vault URL construction — injection risk?
- Signing algorithm mapping for Azure

- [ ] **Step 5: Review CloudKMSDriver.js**

Read `src/providers/drivers/CloudKMSDriver.js` in full. Pay attention to:
- GCP credential handling — default credential chain
- Digest construction before signing — correct format?
- Key name/path format validation

- [ ] **Step 6: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 7: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: KMS providers review (KMSProvider, BaseKMSProvider, AWS/Azure/GCP drivers)"
```

---

### Task 8: Audit utils — crypto and certificate utilities

**Files:**
- Review: `src/utils/BufferUtils.js`
- Review: `src/utils/CertificateUtils.js`
- Review: `src/utils/CertificateValidator.js`
- Review: `src/utils/pkijs-setup.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review BufferUtils.js**

Read `src/utils/BufferUtils.js` in full. Check for:
- Buffer/view type confusion (Node Buffer vs ArrayBuffer vs Uint8Array)
- Encoding correctness (hex, base64, binary, utf8)
- Off-by-one in buffer slicing
- Use of deprecated Node Buffer APIs (e.g., `new Buffer()` vs `Buffer.from()`)

- [ ] **Step 2: Review CertificateUtils.js**

Read `src/utils/CertificateUtils.js` in full. Pay attention to:
- X.509 parsing correctness
- Certificate chain building logic — correct ordering?
- SAN (Subject Alternative Name) extension parsing
- Key usage / extended key usage checks

- [ ] **Step 3: Review CertificateValidator.js**

Read `src/utils/CertificateValidator.js` in full. Pay attention to:
- Certificate trust chain validation — root CA trust anchor handling
- Expiration checking — time source (local clock?), clock skew tolerance
- Revocation checking integration
- Self-signed certificate handling

- [ ] **Step 4: Review pkijs-setup.js**

Read `src/utils/pkijs-setup.js` in full. Pay attention to:
- PKI.js engine initialization — thread safety
- Crypto engine configuration — which engine (NodeCrypto, WebCrypto)?
- Algorithm registration completeness

- [ ] **Step 5: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: crypto utils review (BufferUtils, CertificateUtils, CertificateValidator, pkijs-setup)"
```

---

### Task 9: Audit utils — revocation and timestamping

**Files:**
- Review: `src/utils/OCSPChecker.js`
- Review: `src/utils/CRLChecker.js`
- Review: `src/utils/RevocationChecker.js`
- Review: `src/utils/HttpTimestampClient.js`
- Review: `src/utils/RFC3161Protocol.js`
- Review: `src/utils/TimestampProvider.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review OCSPChecker.js**

Read `src/utils/OCSPChecker.js` in full. Check for:
- **Vulnerability:** OCSP response validation — nonce verification, signature verification on OCSP response, responder certificate validation
- OCSP request construction correctness
- OCSP response status interpretation (good/revoked/unknown)
- HTTP client safety — TLS verification, redirect safety

- [ ] **Step 2: Review CRLChecker.js**

Read `src/utils/CRLChecker.js` in full. Pay attention to:
- CRL signature verification — is the CRL issuer signature always verified?
- CRL freshness — thisUpdate / nextUpdate checking
- CRL distribution point extraction from certificates
- HTTP fetching safety

- [ ] **Step 3: Review RevocationChecker.js**

Read `src/utils/RevocationChecker.js` in full. Pay attention to:
- OCSP vs CRL fallback logic
- Soft-fail vs hard-fail behavior on revocation check failure
- Caching of revocation results

- [ ] **Step 4: Review HttpTimestampClient.js**

Read `src/utils/HttpTimestampClient.js` in full. Pay attention to:
- TSA (Timestamp Authority) request construction per RFC 3161
- HTTP client safety — TLS verification
- TSA response validation — is the timestamp token verified?

- [ ] **Step 5: Review RFC3161Protocol.js**

Read `src/utils/RFC3161Protocol.js` in full. Pay attention to:
- RFC 3161 compliance — TimeStampReq/TimeStampResp ASN.1 structures
- nonce handling (unique per request)
- TSA certificate chain in response

- [ ] **Step 6: Review TimestampProvider.js**

Read `src/utils/TimestampProvider.js` in full. Pay attention to:
- TSA URL configuration — URL validation
- Retry/fallback logic
- Timestamp token embedding in CMS signed attributes

- [ ] **Step 7: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 8: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: revocation and timestamping review (OCSP, CRL, RFC3161, Timestamp)"
```

---

### Task 10: Audit utils — remaining utilities and index files

**Files:**
- Review: `src/utils/CacheManager.js`
- Review: `src/utils/Errors.js`
- Review: `src/utils/HttpUtils.js`
- Review: `src/utils/Logger.js`
- Review: `src/utils/index.js`
- Review: `src/providers/index.js`
- Review: `src/providers/drivers/index.js`
- Review: `src/index.js`
- Review: `src/lib/createProvider.js`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review CacheManager.js**

Read `src/utils/CacheManager.js` in full. Check for:
- Cache key collision risks
- Memory growth unbounded — TTL/eviction?
- Thread safety of cache operations

- [ ] **Step 2: Review Errors.js**

Read `src/utils/Errors.js` in full. Check for:
- Error class hierarchy completeness
- Error code consistency
- Missing error types for known failure modes

- [ ] **Step 3: Review HttpUtils.js**

Read `src/utils/HttpUtils.js` in full. Pay attention to:
- **Vulnerability:** SSRF — URL validation before fetch, internal IP blocking?
- TLS certificate validation — is it ever disabled?
- Redirect following — open redirect risk
- Timeout configuration

- [ ] **Step 4: Review Logger.js**

Read `src/utils/Logger.js` in full. Check for:
- Log level configuration
- Sensitive data logging — any risk of logging keys/certs/passwords?
- Output format consistency

- [ ] **Step 5: Review index.js and barrel files**

Read `src/index.js`, `src/utils/index.js`, `src/providers/index.js`, `src/providers/drivers/index.js` in full. Check for:
- Export completeness — are all public APIs exported?
- Re-export naming conflicts
- Circular import risks

- [ ] **Step 6: Review createProvider.js**

Read `src/lib/createProvider.js` in full. Check for:
- Provider factory pattern — type string to class mapping correctness
- Unknown provider type handling
- Provider instance caching/reuse

- [ ] **Step 7: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 8: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: remaining utils and entry points review"
```

---

### Task 11: Audit tests and examples

**Files:**
- Review: All 16 test files in `tests/`
- Review: All 7 example files in `examples/`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review test files for coverage gaps**

Read each test file in `tests/`. Check for:
- Missing edge case tests (empty input, null, undefined, malformed PDF)
- Test isolation — do tests share state?
- Hardcoded test data — any real keys/certs accidentally committed?
- Assertion completeness — do tests check enough properties, or just success/failure?

Scan the test directory:
```bash
ls tests/
```

Key test files to review:
- `tests/pdf-signer.test.js` — main signing tests
- `tests/multisig.test.js` — multi-signature tests
- `tests/signature-verifier.test.js` — verification tests
- `tests/failure-scenarios.test.js` — error handling
- `tests/input-validation.test.js` — input validation
- `tests/p12-provider.test.js` — P12 provider
- `tests/buffer-utils.test.js` — buffer utilities
- `tests/eidas-compliance.test.js`, `tests/eidas-fixes-verification.test.js` — eIDAS
- `tests/lta-compliance.test.js` — LTV
- `tests/signature-extraction.test.js` — extraction
- `tests/rfc3161-protocol.test.js` — timestamping
- `tests/pss-support.test.js` — RSA-PSS
- `tests/encrypted-pdf.test.js` — encrypted PDF
- `tests/nested-fields.test.js` — form fields
- `tests/refactor-regressions.test.js` — regression

- [ ] **Step 2: Review example files**

Read each example file in `examples/`. Check for:
- **Vulnerability:** Hardcoded credentials, passwords, keys, tokens
- Security best practices demonstrated (or lack thereof)
- Outdated API usage that doesn't match current public API
- Error handling patterns shown to users

- [ ] **Step 3: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 4: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: tests and examples review"
```

---

### Task 12: Audit config and docs

**Files:**
- Review: `package.json`
- Review: `jsconfig.json`
- Review: `.oxlintrc.json`
- Review: `.oxfmtrc.json`
- Review: `GEMINI.md`
- Review: `README.md`
- Review: `.gitignore`
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Review package.json**

Read `package.json`. Check for:
- Dependency version pinning — are versions exact or ranged?
- Scripts — any unsafe scripts (postinstall running arbitrary code)?
- Package metadata completeness (license, engine requirements)
- Overrides — why the protobufjs and uuid overrides? Security implications?

- [ ] **Step 2: Review lint and format config**

Read `.oxlintrc.json` and `.oxfmtrc.json`. Check for:
- Security-related lint rules — are they enabled?
- Formatting rules vs actual codebase consistency

- [ ] **Step 3: Review jsconfig.json**

Read `jsconfig.json`. Check for:
- Module resolution settings
- Target environment
- Path aliases

- [ ] **Step 4: Review documentation files**

Read `GEMINI.md`, `README.md`. Check for:
- Outdated information vs current codebase state
- Security guidance completeness
- Build/run instructions accuracy

- [ ] **Step 5: Append findings to report**

Use the same format as Task 2, Step 5.

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: config and docs review"
```

---

### Task 13: Compile executive summary and finalize report

**Files:**
- Modify: `docs/superpowers/audits/2026-04-29-code-audit.md`

- [ ] **Step 1: Count and categorize all findings**

Read the full report file and tally:
- Total findings per category (Vulnerability, Bug, Inconsistency, Simplification)
- Total findings per severity (Critical, High, Medium, Low)
- Identify the top 3-5 most important findings

- [ ] **Step 2: Write executive summary**

Add to the top of the report:

```markdown
## Executive Summary

**Total Findings:** N
- Vulnerabilities: N (Critical: N, High: N, Medium: N, Low: N)
- Bugs: N (Critical: N, High: N, Medium: N, Low: N)
- Inconsistencies: N (Medium: N, Low: N)
- Simplifications: N (Medium: N, Low: N)

### Top Priority Issues

1. **[ID] Severity — File — Summary**
2. ...
3. ...
4. ...
5. ...
```

- [ ] **Step 3: Write category summary tables**

Add to the report before "Detailed Findings":

```markdown
## Findings by Category

### Vulnerabilities

| ID | Severity | File | Summary |
|----|----------|------|---------|
| V-01 | Critical | file.js | ... |

### Bugs

| ID | Severity | File | Summary |
|----|----------|------|---------|
| ... | ... | ... | ... |

### Inconsistencies

| ID | Severity | File | Summary |
|----|----------|------|---------|
| ... | ... | ... | ... |

### Simplifications

| ID | Severity | File | Summary |
|----|----------|------|---------|
| ... | ... | ... | ... |
```

- [ ] **Step 4: Verify report completeness**

Check that:
- Every task's findings are included
- No duplicate finding IDs
- All file paths and line numbers are correct
- All code snippets are properly formatted

- [ ] **Step 5: Commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: finalize report with executive summary and category tables"
```

---

### Task 14: Verification — review report quality

**Files:**
- Review: `docs/superpowers/audits/2026-04-29-code-audit.md`
- Review: `docs/superpowers/specs/2026-04-29-code-audit-design.md`

- [ ] **Step 1: Cross-check report against spec**

Read the spec and verify:
- All four categories are covered in the report
- All severity levels are used (at least the ones that have findings)
- All areas in the scope table are represented
- Report format matches the spec structure

- [ ] **Step 2: Quality check on findings**

Spot-check a few findings:
- Is the severity appropriate?
- Is the description clear and actionable?
- Does the recommendation make sense?
- Is the code snippet accurate?

- [ ] **Step 3: Check for missing areas**

Verify no file in the scope was missed:
```bash
find src/ tests/ examples/ -name '*.js' -not -path '*/node_modules/*' | wc -l
```

Compare against the files reviewed across all tasks.

- [ ] **Step 4: Final commit**

```bash
git add docs/superpowers/audits/2026-04-29-code-audit.md
git commit -m "audit: verification pass — cross-check against spec"
```
