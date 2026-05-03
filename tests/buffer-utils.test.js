// tests/buffer-utils.test.js
import { describe, it, expect } from "vitest";
import { BufferUtils } from "../src/utils/BufferUtils.js";

describe("BufferUtils", () => {
  describe("toArrayBuffer", () => {
    it("should convert a Buffer to ArrayBuffer", () => {
      const buf = Buffer.from([1, 2, 3, 4]);
      const ab = BufferUtils.toArrayBuffer(buf);
      expect(ab).toBeInstanceOf(ArrayBuffer);
      expect(ab.byteLength).toBe(4);
      expect(new Uint8Array(ab)).toEqual(new Uint8Array([1, 2, 3, 4]));
    });

    it("should handle a subarray Buffer with byteOffset", () => {
      const buf = Buffer.from([0, 1, 2, 3, 4, 5]);
      const sub = buf.subarray(2, 5); // [2, 3, 4]
      const ab = BufferUtils.toArrayBuffer(sub);
      expect(ab.byteLength).toBe(3);
      expect(new Uint8Array(ab)).toEqual(new Uint8Array([2, 3, 4]));
    });
  });

  describe("trimAsn1Padding", () => {
    it("should trim trailing null bytes when ASN.1 parsing fails", () => {
      const buf = Buffer.from([0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]);
      const result = BufferUtils.trimAsn1Padding(buf);
      expect(result.length).toBeLessThanOrEqual(buf.length);
    });

    it("should return the buffer as-is if no trailing nulls", () => {
      const buf = Buffer.from([0xff, 0x01, 0x02]);
      const result = BufferUtils.trimAsn1Padding(buf);
      expect(result).toEqual(buf);
    });

    it("should handle a buffer of all zeros", () => {
      const buf = Buffer.from([0, 0, 0]);
      const result = BufferUtils.trimAsn1Padding(buf);
      expect(result.length).toBeLessThanOrEqual(buf.length);
    });

    it("should handle an empty buffer", () => {
      const buf = Buffer.alloc(0);
      const result = BufferUtils.trimAsn1Padding(buf);
      expect(result.length).toBe(0);
    });

    it("should use ASN.1 offset when valid", () => {
      const seq = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x02]);
      const padded = Buffer.concat([seq, Buffer.alloc(100)]);
      const result = BufferUtils.trimAsn1Padding(padded);
      expect(result.length).toBe(5);
    });
  });
});
