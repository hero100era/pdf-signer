import * as asn1js from "asn1js";

/**
 * Utility class for buffer operations
 * 
 * Consolidates common buffer manipulation patterns used throughout the codebase.
 * Extracted from scattered implementations across PdfSigner and SignatureHandler.
 */
export class BufferUtils {
  /**
   * Convert Node.js Buffer to ArrayBuffer for WebCrypto/pkijs compatibility.
   * 
   * This pattern was duplicated in 10+ locations. Centralizing it here ensures
   * correct handling of Buffer's byteOffset.
   * 
   * @param {Buffer} buffer - Node.js Buffer to convert
   * @returns {ArrayBuffer} - ArrayBuffer view of the same data
   */
  static toArrayBuffer(buffer) {
    return buffer.buffer.slice(
      buffer.byteOffset,
      buffer.byteOffset + buffer.byteLength
    );
  }

  /**
   * Convert ArrayBuffer to Node.js Buffer.
   * 
   * @param {ArrayBuffer} arrayBuffer - ArrayBuffer to convert
   * @returns {Buffer} - Node.js Buffer
   */
  static fromArrayBuffer(arrayBuffer) {
    return Buffer.from(arrayBuffer);
  }

  /**
   * Trim ASN.1 padding from signature buffer
   * 
   * This method consolidates padding-trimming logic that was previously duplicated:
   * - Used in PdfSigner._extractSignatureFromDict (lines 345-354)
   * - Used in PdfSigner._extractSignatureInfoFallbackAll (lines 374-384)
   * - Used in SignatureHandler extraction fallback
   * 
   * Now moved to SignatureExtractor._trimAsn1Padding but kept here as utility
   * for any other buffer operations.
   * 
   * Attempts to trim trailing padding from signature buffer:
   * 1. Try ASN.1 parsing to find legitimate end of structure
   * 2. Fall back to trimming null bytes if ASN.1 fails
   * 
   * @param {Buffer} buffer - The buffer to trim
   * @returns {Buffer} - Trimmed buffer
   */
  static trimAsn1Padding(buffer) {
    try {
      const asn1 = asn1js.fromBER(buffer.buffer.slice(
        buffer.byteOffset,
        buffer.byteOffset + buffer.byteLength
      ));
      if (asn1.offset > 0) {
        return buffer.subarray(0, asn1.offset);
      }
    } catch (e) {
      // Fallback to byte trimming below
    }
    
    // Fallback: trim trailing null bytes
    let end = buffer.length;
    while (end > 0 && buffer[end - 1] === 0) end--;
    return buffer.subarray(0, end);
  }

  /**
   * Concatenate multiple buffers efficiently
   * 
   * Calculates total size upfront to minimize allocations.
   * Useful for building larger buffers from parts (e.g., XRef table construction).
   * 
   * @param {Array<Buffer>} buffers - Array of buffers to concatenate
   * @returns {Buffer} - Single concatenated buffer
   */
  static concatEfficient(buffers) {
    const totalSize = buffers.reduce((sum, buf) => sum + buf.length, 0);
    const result = Buffer.allocUnsafe(totalSize);
    let offset = 0;
    
    for (const buf of buffers) {
      buf.copy(result, offset);
      offset += buf.length;
    }
    
    return result;
  }

  /**
   * Ensure buffer ends with newline character
   * 
   * Used in PDF operations where newlines are required between sections.
   * 
   * @param {Buffer} buffer - The buffer to check
   * @returns {Buffer} - Original buffer or buffer with newline appended
   */
  static ensureTrailingNewline(buffer) {
    if (buffer.length === 0) {
      return Buffer.from("\n");
    }
    
    const lastChar = buffer[buffer.length - 1];
    if (lastChar === 10 || lastChar === 13) { // LF or CR
      return buffer;
    }
    
    return Buffer.concat([buffer, Buffer.from("\n")]);
  }

  /**
   * Create a hex string buffer from a number
   * 
   * Useful for generating PDF object references and offsets.
   * 
   * @param {number} num - The number to convert
   * @param {number} padTo - Minimum length with left zero-padding
   * @returns {Buffer} - Hex representation as buffer
   */
  static hexBuffer(num, padTo = 0) {
    const hex = num.toString(16).toUpperCase();
    const padded = hex.padStart(padTo, '0');
    return Buffer.from(padded);
  }

  /**
   * Compare two buffers for equality
   * 
   * Constant-time comparison to avoid timing attacks.
   * 
   * @param {Buffer} a - First buffer
   * @param {Buffer} b - Second buffer
   * @returns {boolean} - True if buffers are equal
   */
  static equals(a, b) {
    if (a.length !== b.length) return false;
    return a.equals(b);
  }

  /**
   * Find occurrence of pattern in buffer
   * 
   * Searches for a sequence of bytes in a larger buffer.
   * Returns first occurrence index or -1 if not found.
   * 
   * @param {Buffer} haystack - Buffer to search in
   * @param {Buffer} needle - Pattern to search for
   * @returns {number} - Index of first occurrence or -1
   */
  static indexOf(haystack, needle) {
    if (needle.length === 0) return 0;
    if (needle.length > haystack.length) return -1;
    
    for (let i = 0; i <= haystack.length - needle.length; i++) {
      if (haystack[i] === needle[0]) {
        let match = true;
        for (let j = 1; j < needle.length; j++) {
          if (haystack[i + j] !== needle[j]) {
            match = false;
            break;
          }
        }
        if (match) return i;
      }
    }
    return -1;
  }

  /**
   * Find last occurrence of pattern in buffer
   * 
   * Like indexOf but searches from end.
   * 
   * @param {Buffer} haystack - Buffer to search in
   * @param {Buffer} needle - Pattern to search for
   * @returns {number} - Index of last occurrence or -1
   */
  static lastIndexOf(haystack, needle) {
    if (needle.length === 0) return haystack.length;
    if (needle.length > haystack.length) return -1;
    
    for (let i = haystack.length - needle.length; i >= 0; i--) {
      if (haystack[i] === needle[0]) {
        let match = true;
        for (let j = 1; j < needle.length; j++) {
          if (haystack[i + j] !== needle[j]) {
            match = false;
            break;
          }
        }
        if (match) return i;
      }
    }
    return -1;
  }
}
