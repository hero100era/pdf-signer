// tests/signature-appearance-sanitizer.test.js
import { describe, it, expect } from "vitest";
import { SignatureAppearanceBuilder } from "../src/core/SignatureAppearanceBuilder.js";

describe("SignatureAppearanceBuilder._sanitizeAppearanceText", () => {
  const build = () => new SignatureAppearanceBuilder();

  it("escapes PDF literal-string delimiters and backslash", () => {
    const out = build()._sanitizeAppearanceText(`Acme\\(Demo)\nCo`);
    // Order: backslash first, then parens, then CR/LF.
    expect(out).toBe("Acme\\\\\\(Demo\\)\\nCo");
  });

  it("emits octal escapes for control bytes outside the named set", () => {
    const out = build()._sanitizeAppearanceText("a\x00b\x01c\x7fd");
    // \0 -> \000, \x01 -> \001, \x7f -> \177
    expect(out).toBe("a\\000b\\001c\\177d");
  });

  it("emits octal escapes for 8-bit code units (Latin-1 range)", () => {
    // Text is encoded to UTF-8 before PDF literal-string escaping.
    const input = "caf" + String.fromCharCode(0xe9);
    const out = build()._sanitizeAppearanceText(input);
    expect(out).toBe("caf\\303\\251");
  });

  it("emits octal escapes for non-Latin Unicode text", () => {
    const out = build()._sanitizeAppearanceText("李");
    expect(out).toBe("\\346\\235\\216");
  });

  it("handles backspace via named escape (not octal)", () => {
    expect(build()._sanitizeAppearanceText("a\bc")).toBe("a\\bc");
  });

  it("prevents PDF-content injection by escaping an injected ') Tj' payload", () => {
    // Attacker-controlled signer name that tries to break out of the literal
    // string and append a new Tj operator.
    const malicious = "John) Tj /Helvetica 12 Tf (injected";
    const out = build()._sanitizeAppearanceText(malicious);
    // Every literal `)` and `(` must be escaped — no bare parens allowed.
    expect(out).toBe("John\\) Tj /Helvetica 12 Tf \\(injected");
    // No unescaped closing paren must remain in the output.
    expect(out.match(/(^|[^\\])\)/g)).toBeNull();
  });

  it("preserves printable ASCII (except the three reserved chars)", () => {
    expect(build()._sanitizeAppearanceText("Hello, World! 123")).toBe("Hello, World! 123");
  });
});
