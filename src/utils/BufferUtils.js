import * as asn1js from "asn1js";
import { defaultLogger } from "./Logger.js";
import { CryptoError } from "./Errors.js";

/**
 * Utility class for buffer operations
 */
export class BufferUtils {
  /**
   * Convert Node.js Buffer to ArrayBuffer for WebCrypto/pkijs compatibility.
   */
  static toArrayBuffer(buffer) {
    return buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
  }

  /**
   * Trim ASN.1 padding from signature buffer.
   * Validates top-level SEQUENCE tag (0x30) when using ASN.1 length parsing,
   * otherwise falls back to trimming trailing null bytes.
   */
  static trimAsn1Padding(buffer) {
    if (!buffer || buffer.length === 0) return buffer;

    if (buffer[0] === 0x30) {
      try {
        const asn1 = asn1js.fromBER(
          buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength),
        );
        if (asn1.offset > 0 && asn1.offset <= buffer.length) {
          return buffer.subarray(0, asn1.offset);
        }
      } catch (e) {
        defaultLogger.trace(
          `[BufferUtils] ASN.1 parsing failed in trimAsn1Padding, falling back to byte trimming: ${e.message}`,
        );
      }
    }

    let end = buffer.length;
    while (end > 0 && buffer[end - 1] === 0) end--;
    return buffer.subarray(0, end);
  }

  /**
   * Strip leading 0x00 bytes from an unsigned big-endian integer buffer
   * (e.g. ASN.1 DER INTEGER padding) for canonical equality comparison.
   */
  static stripAsn1LeadingZeros(buf) {
    let start = 0;
    while (start < buf.length - 1 && buf[start] === 0) {
      start++;
    }
    return start > 0 ? buf.subarray(start) : buf;
  }

  /**
   * Convert a raw IEEE P1363 ECDSA signature (r || s) into ASN.1 DER Ecdsa-Sig-Value
   * (SEQUENCE { r INTEGER, s INTEGER }) as required by CMS / RFC 5753.
   *
   * If the input is already a valid DER SEQUENCE matching the full buffer length,
   * returns it unchanged.
   *
   * @param {Buffer|Uint8Array} rawSig
   * @returns {Buffer}
   */
  static p1363ToDer(rawSig) {
    const buf = Buffer.isBuffer(rawSig) ? rawSig : Buffer.from(rawSig);
    if (buf.length === 0) {
      throw new CryptoError("Empty ECDSA signature buffer", "ecdsa_encoding");
    }

    // Check if already DER-encoded SEQUENCE covering the entire buffer
    if (buf[0] === 0x30) {
      const parsed = asn1js.fromBER(BufferUtils.toArrayBuffer(buf));
      if (parsed.offset === buf.length && parsed.result instanceof asn1js.Sequence) {
        return buf;
      }
    }

    if (buf.length % 2 !== 0) {
      throw new CryptoError(
        `Invalid IEEE P1363 ECDSA signature length (${buf.length} bytes); expected even length`,
        "ecdsa_encoding",
      );
    }

    const half = buf.length / 2;
    const encodeUnsignedInt = (part) => {
      let stripped = BufferUtils.stripAsn1LeadingZeros(part);
      if (stripped[0] & 0x80) {
        stripped = Buffer.concat([Buffer.from([0x00]), stripped]);
      }
      return new asn1js.Integer({ valueHex: BufferUtils.toArrayBuffer(stripped) });
    };

    const seq = new asn1js.Sequence({
      value: [encodeUnsignedInt(buf.subarray(0, half)), encodeUnsignedInt(buf.subarray(half))],
    });

    return Buffer.from(seq.toBER(false));
  }
}
