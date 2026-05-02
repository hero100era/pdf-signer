import * as asn1js from "asn1js";
import { defaultLogger } from "./Logger.js";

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
   * Convert ArrayBuffer to Node.js Buffer.
   */
  static fromArrayBuffer(arrayBuffer) {
    return Buffer.from(arrayBuffer);
  }

  /**
   * Trim ASN.1 padding from signature buffer.
   * Attempts ASN.1 parsing first, falls back to trimming null bytes.
   */
  static trimAsn1Padding(buffer) {
    try {
      const asn1 = asn1js.fromBER(
        buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength),
      );
      if (asn1.offset > 0) {
        return buffer.subarray(0, asn1.offset);
      }
    } catch (e) {
      defaultLogger.trace(
        `[BufferUtils] ASN.1 parsing failed in trimAsn1Padding, falling back to byte trimming: ${e.message}`,
      );
    }

    let end = buffer.length;
    while (end > 0 && buffer[end - 1] === 0) end--;
    return buffer.subarray(0, end);
  }
  /**
   * Strip ASN.1 DER leading zero padding from an INTEGER value.
   * DER encoding adds a leading 0x00 byte when the high bit of the next byte is set
   * (to distinguish from negative values). This removes such padding.
   */
  static stripAsn1LeadingZeros(buf) {
    let start = 0;
    while (start < buf.length - 1 && buf[start] === 0 && buf[start + 1] & 0x80) {
      start++;
    }
    return start > 0 ? buf.slice(start) : buf;
  }
}
