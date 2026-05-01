// tests/rfc3161-protocol.test.js
import { describe, it, expect } from "vitest";
import crypto from "crypto";
import { RFC3161Protocol } from "../src/utils/RFC3161Protocol.js";

describe("RFC3161Protocol", () => {
  describe("buildRequest", () => {
    it("should build a valid TimeStampReq with SHA-256", () => {
      const hash = crypto.createHash("sha256").update("test data").digest();
      const nonce = crypto.randomBytes(16);
      const { der, nonce: returnedNonce } = RFC3161Protocol.buildRequest(hash, nonce, "SHA-256");

      expect(Buffer.isBuffer(der)).toBe(true);
      expect(der.length).toBeGreaterThan(0);
      expect(returnedNonce).toEqual(nonce);

      // DER should start with SEQUENCE tag (0x30)
      expect(der[0]).toBe(0x30);
    });

    it("should build a valid TimeStampReq with SHA-384", () => {
      const hash = crypto.createHash("sha384").update("test data").digest();
      const nonce = crypto.randomBytes(16);
      const { der } = RFC3161Protocol.buildRequest(hash, nonce, "SHA-384");
      expect(der[0]).toBe(0x30);
    });

    it("should generate a nonce if none is provided", () => {
      const hash = crypto.createHash("sha256").update("test").digest();
      const { nonce } = RFC3161Protocol.buildRequest(hash);
      expect(nonce).toBeDefined();
      expect(nonce.length).toBe(16);
    });

    it("should include certReq boolean", () => {
      const hash = crypto.createHash("sha256").update("test").digest();
      const nonce = crypto.randomBytes(8);
      const { der } = RFC3161Protocol.buildRequest(hash, nonce);

      // certReq is encoded as BOOLEAN TRUE: 01 01 ff
      const certReqPattern = Buffer.from([0x01, 0x01, 0xff]);
      const found = der.indexOf(certReqPattern);
      expect(found).toBeGreaterThan(-1);
    });
  });

  describe("extractToken", () => {
    it("should reject non-SEQUENCE outer tag", () => {
      const badResponse = Buffer.from([0x05, 0x00]); // NULL instead of SEQUENCE
      expect(() => RFC3161Protocol.extractToken(badResponse)).toThrow(/Expected SEQUENCE/);
    });

    it("should reject response with rejection status (status=2)", () => {
      // Build a minimal TimeStampResp with status=2 (rejection)
      // PKIStatusInfo SEQUENCE { INTEGER 2 }
      const statusInfo = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x02]);
      const outerSeq = Buffer.concat([Buffer.from([0x30, statusInfo.length]), statusInfo]);
      expect(() => RFC3161Protocol.extractToken(outerSeq)).toThrow(/rejection/);
    });

    it("should reject response without TimeStampToken", () => {
      // PKIStatusInfo SEQUENCE { INTEGER 0 } (granted) but no token
      const statusInfo = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]);
      const outerSeq = Buffer.concat([Buffer.from([0x30, statusInfo.length]), statusInfo]);
      expect(() => RFC3161Protocol.extractToken(outerSeq)).toThrow(/No TimeStampToken/);
    });
  });

  describe("validateToken", () => {
    it("should reject invalid ASN.1", async () => {
      const badToken = Buffer.from([0xff, 0xff]);
      await expect(RFC3161Protocol.validateToken(badToken, Buffer.alloc(32))).rejects.toThrow(
        /Timestamp validation failed/,
      );
    });

    it("should reject token that is not SignedData", async () => {
      // Build a ContentInfo with wrong contentType
      const badContentInfo = Buffer.from([
        0x30,
        0x0b, // SEQUENCE
        0x06,
        0x03,
        0x55,
        0x04,
        0x03, // OID (not id-signedData)
        0x04,
        0x04,
        0xde,
        0xad,
        0xbe,
        0xef, // OCTET STRING
      ]);
      await expect(
        RFC3161Protocol.validateToken(badContentInfo, Buffer.alloc(32)),
      ).rejects.toThrow();
    });
  });

  describe("createDigestInfo", () => {
    it("should create a DigestInfo structure", () => {
      const data = Buffer.from("test data");
      const digestInfo = RFC3161Protocol.createDigestInfo(data, "sha256");
      expect(Buffer.isBuffer(digestInfo)).toBe(true);
      expect(digestInfo[0]).toBe(0x30); // SEQUENCE tag
      expect(digestInfo.length).toBeGreaterThan(32);
    });
  });

  describe("_encodeInteger", () => {
    it("should encode small positive integers", () => {
      const result = RFC3161Protocol._encodeInteger(1);
      expect(result[0]).toBe(0x02); // INTEGER tag
      expect(result[2]).toBe(1);
    });

    it("should encode 0", () => {
      const result = RFC3161Protocol._encodeInteger(0);
      expect(result[0]).toBe(0x02);
      expect(result[2]).toBe(0);
    });

    it("should prepend 0x00 for values with high bit set", () => {
      const result = RFC3161Protocol._encodeInteger(255);
      expect(result[0]).toBe(0x02);
      expect(result[1]).toBe(2); // length = 2
      expect(result[2]).toBe(0x00);
      expect(result[3]).toBe(0xff);
    });
  });

  describe("_encodeOID", () => {
    it("should encode SHA-256 OID", () => {
      const result = RFC3161Protocol._encodeOID("2.16.840.1.101.3.4.2.1");
      expect(result[0]).toBe(0x06); // OID tag
      // First byte = 40*2 + 16 = 96
      expect(result[2]).toBe(96);
    });
  });
});
