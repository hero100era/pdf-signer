// src/core/ByteRangeManager.js
import { StructureError, CryptoError } from "../utils/Errors.js";
import { BYTERANGE_PLACEHOLDER, MIN_SIGNATURE_HEX, MAX_SIGNATURE_HEX } from "./constants.js";

/**
 * Manages ByteRange placeholder discovery and signature insertion in PDF buffers.
 *
 * Pure byte-manipulation utility — no pdf-lib dependency, no internal state.
 * All methods are static since this class has no state.
 */
export class ByteRangeManager {
  /**
   * Find the ByteRange placeholder and signature hex placeholder in a PDF buffer.
   * Returns offsets/lengths needed for signature insertion.
   */
  static calculateByteRange(pdfBytes) {
    const brSearch = Buffer.from("/ByteRange");
    let searchPos = pdfBytes.length;
    let byteRangeOffset = -1;
    let byteRangeLength = -1;

    // Search backwards for the latest placeholder (likely at the end of the buffer)
    while (searchPos > 0) {
      byteRangeOffset = pdfBytes.lastIndexOf(brSearch, searchPos);
      if (byteRangeOffset === -1) break;

      // Check if this match follows our placeholder pattern by converting only a small slice
      const slice = pdfBytes
        .slice(byteRangeOffset, Math.min(pdfBytes.length, byteRangeOffset + 128))
        .toString("latin1");
      const pattern = new RegExp(
        `^\\/ByteRange\\s*\\[\\s*0\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s*\\]`,
      );
      const match = pattern.exec(slice);
      if (match) {
        byteRangeLength = match[0].length;
        break;
      }
      searchPos = byteRangeOffset - 1;
    }

    if (byteRangeOffset === -1 || byteRangeLength === -1) {
      throw new StructureError("ByteRange placeholder not found", "missing-byterange");
    }

    // Find start of dictionary backwards from ByteRange
    const dictStart = pdfBytes.lastIndexOf(Buffer.from("<<"), byteRangeOffset);
    if (dictStart === -1) {
      throw new StructureError(
        "Could not find start of signature dictionary",
        "missing-dict-start",
      );
    }

    // Search for /Contents within a reasonable distance from the dictionary start
    const searchEnd = Math.min(pdfBytes.length, dictStart + 2048);
    const searchArea = pdfBytes.slice(dictStart, searchEnd).toString("latin1");
    const contentsMatch = /\/Contents\s*</g.exec(searchArea);

    if (!contentsMatch) {
      throw new StructureError(
        "Signature placeholder not found - /Contents missing",
        "missing-contents",
      );
    }

    const signatureOffset = dictStart + contentsMatch.index + contentsMatch[0].length;
    const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
    if (signatureEnd === -1) {
      throw new StructureError(
        "Invalid signature placeholder - hex string not closed",
        "invalid-hex-closure",
      );
    }

    const signatureLength = signatureEnd - signatureOffset;

    return {
      byteRange: [0, signatureOffset - 1, signatureEnd + 1, pdfBytes.length - (signatureEnd + 1)],
      signatureOffset,
      signatureLength,
      placeholderOffset: byteRangeOffset,
      placeholderLength: byteRangeLength,
    };
  }

  /**
   * Write ByteRange values and insert the CMS signature in a single copy.
   * Avoids the double-buffer-copy overhead of calling applyByteRange + insertSignature separately.
   */
  static applyByteRangeAndSignature(pdfBytes, byteRangeInfo, signatureDER) {
    const signatureHex = signatureDER.toString("hex");

    if (signatureHex.length > byteRangeInfo.signatureLength) {
      throw new CryptoError(
        `Signature too large: ${signatureHex.length} > ${byteRangeInfo.signatureLength}`,
        "signature-insert",
      );
    }

    if (signatureHex.length < MIN_SIGNATURE_HEX || signatureHex.length > MAX_SIGNATURE_HEX) {
      throw new CryptoError(
        `Signature size out of bounds: ${signatureHex.length}`,
        "signature-bounds",
      );
    }

    const result = Buffer.from(pdfBytes);

    // Write ByteRange
    const replacement = `/ByteRange [${byteRangeInfo.byteRange.join(" ")}]`.padEnd(
      byteRangeInfo.placeholderLength,
      " ",
    );
    result.write(replacement, byteRangeInfo.placeholderOffset, "latin1");

    // Write signature
    const paddedSignature = signatureHex.padEnd(byteRangeInfo.signatureLength, "0");
    Buffer.from(paddedSignature).copy(result, byteRangeInfo.signatureOffset);

    return result;
  }

  /**
   * Write the actual ByteRange values into the placeholder.
   * Prefer applyByteRangeAndSignature when also inserting a signature.
   */
  static applyByteRange(pdfBytes, info) {
    const replacement = `/ByteRange [${info.byteRange.join(" ")}]`.padEnd(
      info.placeholderLength,
      " ",
    );
    const result = Buffer.from(pdfBytes);
    result.write(replacement, info.placeholderOffset, "latin1");
    return result;
  }

  /**
   * Insert the DER-encoded CMS signature into the placeholder position.
   * Zero-pads if the signature is shorter than the placeholder.
   * Prefer applyByteRangeAndSignature when also applying ByteRange.
   */
  static insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength, precomputedHex) {
    const signatureHex = precomputedHex || signatureDER.toString("hex");

    if (signatureHex.length > signatureLength) {
      throw new CryptoError(
        `Signature too large: ${signatureHex.length} > ${signatureLength}`,
        "signature-insert",
      );
    }

    if (signatureHex.length < MIN_SIGNATURE_HEX || signatureHex.length > MAX_SIGNATURE_HEX) {
      throw new CryptoError(
        `Signature size out of bounds: ${signatureHex.length}`,
        "signature-bounds",
      );
    }

    const paddedSignature = signatureHex.padEnd(signatureLength, "0");
    const result = Buffer.from(pdfBytes);
    Buffer.from(paddedSignature).copy(result, signatureOffset);
    return result;
  }

  /**
   * Extract the bytes covered by a ByteRange for signing/verification.
   */
  static extractBytesToSign(pdfBytes, byteRange) {
    const [offset1, length1, offset2, length2] = byteRange;
    return Buffer.concat([
      pdfBytes.slice(offset1, offset1 + length1),
      pdfBytes.slice(offset2, offset2 + length2),
    ]);
  }
}
