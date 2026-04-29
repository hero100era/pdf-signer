# Code Audit: Vulnerability, Bug, Inconsistency & Simplification Review

## Goal

Comprehensive audit of the pdf-signer codebase across four categories:
vulnerabilities, bugs, inconsistencies, and code simplifications.

Output: a categorized findings report (no fixes applied until user reviews and
prioritizes).

## Scope

| Area | Description |
|------|-------------|
| `src/core/` (18 files) | Core signing, verification, CMS, PDF manipulation |
| `src/providers/` (9 files) | P12, AWS KMS, Azure Key Vault, GCP KMS, SoftHSM drivers |
| `src/utils/` (13 files) | Certificate handling, OCSP, CRL, timestamping, logging |
| `src/` root (2 files) | index.js, lib/createProvider.js |
| `tests/` | All test files |
| `examples/` | All example scripts |
| Config files | package.json, jsconfig.json, .oxlintrc.json, .oxfmtrc.json |
| Dependencies | Audit for known CVEs and outdated packages |
| Root docs | GEMINI.md, README.md |

## Categories

### Vulnerability
Crypto misuse (weak algorithms, improper padding, timing issues), injection risks
(PDF structure injection, path traversal), unsafe buffer handling, signature
bypass risks, missing validation of external inputs (CRL/OCSP responses,
timestamps, certificates), hardcoded secrets, dependency CVEs.

### Bug
Logic errors, edge case handling (empty PDFs, malformed signatures, zero-length
buffers), spec non-compliance (PDF 32000, PAdES, RFC 3161, CMS), off-by-one
errors, race conditions, incorrect error propagation, broken null/undefined
checks.

### Inconsistency
Mixed patterns (async/sync style divergence, error handling styles), naming
inconsistencies, duplicate implementations of the same logic, parameter ordering
differences, import style drift, logger usage gaps.

### Code Simplification
Overly complex functions, dead code, unnecessary abstractions, redundant type
checks, opportunities to use built-in Node/Bun APIs, repeated boilerplate,
functions that do too much and should be split.

## Severity Levels

- **Critical** — Exploitable vulnerability, signature validation bypass, data
  loss, crypto fundamentally broken.
- **High** — Likely bug with real-world impact, significant spec violation,
  denial of service.
- **Medium** — Code quality issue that could lead to bugs, minor inconsistency,
  moderate simplification opportunity.
- **Low** — Style nits, trivial simplifications, cosmetic issues.

## Report Format

1. **Executive Summary** — total findings by severity, top 3-5 most important
2. **Findings by Category** — summary tables for each category with ID, severity, file, summary
3. **Detailed Findings by File** — each finding with full description, impact, recommendation, code snippet
4. **Dependency Scan** — known CVEs, outdated packages, unused dependencies
5. **Appendices** — files reviewed, methodology notes

## Approach

Systematic file-by-file review. Every file in scope examined for all four
categories in a single pass. Tools: manual code review supplemented with grep
for patterns (e.g., hardcoded strings, unsafe buffer ops, missing validation).

## Deliverable

Single markdown report file: `docs/superpowers/audits/2026-04-29-code-audit.md`
