import { describe, it, expect, beforeAll } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { PDFDocument, PDFName, PDFDict, PDFArray } from "pdf-lib";
import { getHashOID, getSignatureAlgorithmOID } from "../src/core/algorithms.js";
import { HASH_ALGORITHMS } from "../src/core/oids.js";
import { buildESSCertIDv2, EIDAS_LEVELS } from "../src/core/eidas.js";
import { BufferUtils } from "../src/utils/BufferUtils.js";
import { CertificateUtils } from "../src/utils/CertificateUtils.js";
import { SignatureComplianceAnalyzer } from "../src/core/SignatureComplianceAnalyzer.js";
import { SignatureVerifier } from "../src/core/SignatureVerifier.js";
import { ByteRangeManager } from "../src/core/ByteRangeManager.js";
import { RegexExtractor } from "../src/core/RegexExtractor.js";
import { AcroFormRepository } from "../src/core/AcroFormRepository.js";
import { SigningConfig } from "../src/core/SigningConfig.js";
import { createProviderConfig } from "../src/core/ProviderConfigSchema.js";
import { createProvider } from "../src/lib/createProvider.js";
import { PemProvider } from "../src/providers/PemProvider.js";
import { validateExternalUrl, sanitizeUrlForLog } from "../src/utils/HttpUtils.js";
import { RFC3161Protocol } from "../src/utils/RFC3161Protocol.js";
import { ValidationError, StructureError } from "../src/utils/Errors.js";
import { setupPkijs } from "../src/utils/pkijs-setup.js";
import fs from "fs";

setupPkijs();

describe("Code Review Fixes Regression Suite", () => {
  let certPem;
  let keyPem;
  let cert;

  beforeAll(() => {
    certPem = fs.readFileSync("./certs/cert.pem", "utf-8");
    keyPem = fs.readFileSync("./certs/key.pem", "utf-8");
    cert = CertificateUtils.fromPem(certPem);
  });

  describe("Hash OIDs and ESSCertIDv2", () => {
    it("resolves SHA-384 and SHA-512 OIDs accurately and rejects unknown hashes", () => {
      expect(getHashOID("SHA-256")).toBe(HASH_ALGORITHMS.SHA256);
      expect(getHashOID("SHA-384")).toBe(HASH_ALGORITHMS.SHA384);
      expect(getHashOID("SHA-512")).toBe(HASH_ALGORITHMS.SHA512);
      expect(getHashOID("SHA384withRSA")).toBe(HASH_ALGORITHMS.SHA384);
      expect(getHashOID("SHA512withECDSA")).toBe(HASH_ALGORITHMS.SHA512);
      expect(() => getHashOID("MD5")).toThrow(ValidationError);
      expect(() => getSignatureAlgorithmOID("INVALID")).toThrow(ValidationError);
    });

    it("builds DER-compliant ESSCertIDv2 with CONTEXT-SPECIFIC tagClass 3 and proper hash OID", () => {
      const sha256Ess = buildESSCertIDv2(cert, "SHA-256");
      // Default SHA-256 omits hashAlgorithm per RFC 5035 §4 -> [certHash, issuerSerial]
      expect(sha256Ess.valueBlock.value.length).toBe(2);
      expect(sha256Ess.valueBlock.value[0]).toBeInstanceOf(asn1js.OctetString);
      const issuerSerial = sha256Ess.valueBlock.value[1];
      const generalName = issuerSerial.valueBlock.value[0].valueBlock.value[0];
      expect(generalName.idBlock.tagClass).toBe(3); // CONTEXT-SPECIFIC
      expect(generalName.idBlock.tagNumber).toBe(4);

      const sha384Ess = buildESSCertIDv2(cert, "SHA-384");
      expect(sha384Ess.valueBlock.value.length).toBe(3);
      const algOid = sha384Ess.valueBlock.value[0].valueBlock.value[0].valueBlock.toString();
      expect(algOid).toBe(HASH_ALGORITHMS.SHA384);
    });
  });

  describe("BufferUtils.p1363ToDer and ASN.1 helpers", () => {
    it("converts IEEE P1363 raw ECDSA signatures to DER SEQUENCE { r, s }", () => {
      const r = Buffer.alloc(32, 0x00);
      r[0] = 0x80; // requires leading 0x00 in DER INTEGER
      r[31] = 0x01;
      const s = Buffer.alloc(32, 0x00);
      s[1] = 0x7f; // leading 0x00 should be stripped
      const raw = Buffer.concat([r, s]);

      const der = BufferUtils.p1363ToDer(raw);
      const parsed = asn1js.fromBER(BufferUtils.toArrayBuffer(der));
      expect(parsed.offset).toBe(der.length);
      expect(parsed.result).toBeInstanceOf(asn1js.Sequence);
      expect(parsed.result.valueBlock.value.length).toBe(2);

      // Idempotent when already DER
      expect(BufferUtils.p1363ToDer(der).equals(der)).toBe(true);
    });

    it("strips multiple leading zero bytes and handles all-zero buffers in trimAsn1Padding", () => {
      const stripped = BufferUtils.stripAsn1LeadingZeros(Buffer.from([0x00, 0x00, 0x80, 0x01]));
      expect(stripped.equals(Buffer.from([0x80, 0x01]))).toBe(true);

      const trimmedZeros = BufferUtils.trimAsn1Padding(Buffer.from([0x00, 0x00, 0x00]));
      expect(trimmedZeros.length).toBe(0);
    });
  });

  describe("CertificateUtils.validateChain default options", () => {
    it("still performs signature verification when trustedRoots is passed without verifySignatures", async () => {
      // Passing an empty trustedRoots array with an untrusted leaf cert should fail verification
      // (previously verifySignatures became undefined and silently returned { valid: true })
      const res = await CertificateUtils.validateChain([cert], { trustedRoots: [] });
      expect(res.valid).toBe(false);
    });
  });

  describe("SignatureComplianceAnalyzer constructor and indirect VRI", () => {
    it("initializes logger in constructor and dereferences indirect VRI entries", async () => {
      const analyzer = new SignatureComplianceAnalyzer();
      expect(analyzer.logger).toBeDefined();

      const pdfDoc = await PDFDocument.create();
      pdfDoc.addPage([300, 300]);
      const dssDict = pdfDoc.context.obj({});
      const vriDict = pdfDoc.context.obj({});
      const vriEntry = pdfDoc.context.obj({});
      const ocspArr = pdfDoc.context.obj([]);
      ocspArr.push(pdfDoc.context.register(pdfDoc.context.flateStream(Buffer.from("ocsp"))));
      vriEntry.set(PDFName.of("OCSP"), ocspArr);
      // Register VRI entry as an indirect PDFRef (matching DssRepository.addVRI)
      const vriEntryRef = pdfDoc.context.register(vriEntry);
      vriDict.set(PDFName.of("AABBCCDD"), vriEntryRef);
      dssDict.set(PDFName.of("VRI"), vriDict);
      pdfDoc.catalog.set(PDFName.of("DSS"), pdfDoc.context.register(dssDict));

      const evidence = analyzer._detectLtvEvidence(pdfDoc, { signature: Buffer.from("x") }, true);
      expect(evidence.hasDss).toBe(true);
      expect(evidence.hasLtvEvidence).toBe(true);
    });
  });

  describe("SignatureVerifier ByteRange validation", () => {
    it("rejects out-of-bounds and non-zero-start ByteRanges", () => {
      const verifier = new SignatureVerifier({ verifyChain: false });
      const buf = Buffer.alloc(100);
      expect(verifier._validateByteRange([10, 20, 40, 20], buf).valid).toBe(false);
      expect(verifier._validateByteRange([0, 50, 40, 20], buf).valid).toBe(false);
      expect(verifier._validateByteRange([0, 20, 40, 80], buf).valid).toBe(false);
      const ok = verifier._validateByteRange([0, 20, 40, 60], buf);
      expect(ok.valid).toBe(true);
      expect(ok.coversWholeDocument).toBe(true);
    });
  });

  describe("Provider config, key-algorithm checks, and config immutability", () => {
    it("preserves common BaseProvider options and blocks prototype lookups", async () => {
      const cfg = createProviderConfig("pem", {
        certPem,
        keyPem,
        verifyChain: false,
        skipCertValidation: true,
        isQSCD: true,
      });
      expect(cfg.verifyChain).toBe(false);
      expect(cfg.skipCertValidation).toBe(true);
      expect(cfg.isQSCD).toBe(true);

      expect(() => createProviderConfig("toString", {})).toThrow(ValidationError);
      await expect(createProvider("toString", {})).rejects.toThrow(ValidationError);
    });

    it("rejects cross-algorithm signing and does not mutate caller config", async () => {
      const callerConfig = { certPem, keyPem, verifyChain: false };
      const provider = new PemProvider(callerConfig);
      await provider.initialize();

      // Caller's config object should remain intact
      expect(callerConfig.keyPem).toBe(keyPem);
      expect(callerConfig.certPem).toBe(certPem);

      // Signing with ECDSA using an RSA private key must throw ValidationError
      await expect(provider.sign(Buffer.from("hello"), "SHA256withECDSA")).rejects.toThrow(
        ValidationError,
      );
      await provider.destroy();
    });
  });

  describe("SSRF protection, URL log sanitization, and RFC 3161 canonical DER", () => {
    it("blocks private/loopback/metadata IPs and non-HTTP schemes", async () => {
      await expect(validateExternalUrl("file:///etc/passwd")).rejects.toThrow(ValidationError);
      await expect(validateExternalUrl("http://127.0.0.1/ocsp")).rejects.toThrow(ValidationError);
      await expect(validateExternalUrl("http://169.254.169.254/latest/meta-data")).rejects.toThrow(
        ValidationError,
      );
      await expect(validateExternalUrl("http://10.0.0.1/crl")).rejects.toThrow(ValidationError);
      await expect(validateExternalUrl("http://localhost:8080/tsa")).rejects.toThrow(
        ValidationError,
      );
    });

    it("sanitizes credentials and query tokens from logged URLs", () => {
      expect(sanitizeUrlForLog("https://user:secret@tsa.example.com/path?token=abc")).toBe(
        "https://tsa.example.com/path",
      );
    });

    it("encodes nonces with leading zero bytes canonically in DER", () => {
      const nonce = Buffer.from([0x00, 0x05, 0x10, 0x20]);
      const encoded = RFC3161Protocol._encodeIntegerBytes(nonce);
      // Tag 0x02, length 0x03, value 05 10 20 (redundant leading 0x00 stripped)
      expect(encoded.equals(Buffer.from([0x02, 0x03, 0x05, 0x10, 0x20]))).toBe(true);
    });
  });

  describe("ByteRangeManager, RegexExtractor, AcroFormRepository, and SigningConfig", () => {
    it("throws StructureError when formatted ByteRange exceeds placeholder length", () => {
      expect(() =>
        ByteRangeManager.applyByteRange(Buffer.alloc(64), {
          byteRange: [0, 12345678901, 12345678999, 12345678901],
          placeholderOffset: 0,
          placeholderLength: 10,
        }),
      ).toThrow(StructureError);
    });

    it("extracts signature via RegexExtractor even when /Contents precedes /ByteRange", () => {
      const sample = Buffer.from(
        "<< /Type /Sig /SubFilter /ETSI.CAdES.detached /Contents <3003020101> /ByteRange [0 10 20 30] >>",
        "latin1",
      );
      const extractor = new RegexExtractor();
      const found = extractor.extract(sample);
      expect(found.length).toBe(1);
      expect(found[0].byteRange).toEqual([0, 10, 20, 30]);
      expect(found[0].subFilter).toBe("/ETSI.CAdES.detached");
      expect(found[0].type).toBe("Sig");
    });

    it("keeps AcroFormRepository.getFields read-only and detects inherited /FT /Sig", async () => {
      const pdfDoc = await PDFDocument.create();
      pdfDoc.addPage([300, 300]);
      const repo = new AcroFormRepository();

      // Read-only check must not create /AcroForm
      expect(repo.getFields(pdfDoc)).toEqual([]);
      expect(pdfDoc.catalog.get(PDFName.of("AcroForm"))).toBeUndefined();

      // Inherited /FT /Sig on parent with /V on terminal child
      const sigValRef = pdfDoc.context.register(pdfDoc.context.obj({ Type: PDFName.of("Sig") }));
      const child = pdfDoc.context.obj({ T: "ChildSig", V: sigValRef });
      const childRef = pdfDoc.context.register(child);
      const parent = pdfDoc.context.obj({ FT: PDFName.of("Sig"), Kids: [childRef] });
      const parentRef = pdfDoc.context.register(parent);
      const acroForm = pdfDoc.context.obj({ Fields: [parentRef] });
      pdfDoc.catalog.set(PDFName.of("AcroForm"), pdfDoc.context.register(acroForm));

      expect(repo.hasSignedField(pdfDoc)).toBe(true);
    });

    it("validates SigningConfig options and normalizes minimal custom loggers", () => {
      expect(() => SigningConfig.resolve({ eidasLevel: "invalid-level" })).toThrow(ValidationError);
      expect(() => SigningConfig.resolve({ signaturePlaceholderSize: 101 })).toThrow(
        ValidationError,
      );
      const cfg = SigningConfig.resolve(null);
      expect(cfg.eidasLevel).toBe(EIDAS_LEVELS.BASELINE);

      const minimal = SigningConfig.resolve({ logger: { info: () => {} } });
      expect(typeof minimal.logger.warn).toBe("function");
      expect(typeof minimal.logger.trace).toBe("function");
    });
  });
});
