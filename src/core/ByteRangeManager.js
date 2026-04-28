// src/core/ByteRangeManager.js
import { StructureError, CryptoError } from "../utils/Errors.js";
import {
  BYTERANGE_PLACEHOLDER,
  MIN_SIGNATURE_HEX,
  MAX_SIGNATURE_HEX,
} from "./constants.js";

/**
 * Manages ByteRange placeholder discovery and signature insertion in PDF buffers.
 *
 * Pure byte-manipulation utility — no pdf-lib dependency, no internal state.
 * All methods are effectively stateless.
 */
export class ByteRangeManager {
  /**
   * Find the ByteRange placeholder and signature hex placeholder in a PDF buffer.
   * Returns offsets/lengths needed for signature insertion.
   */
  calculateByteRange(pdfBytes) {
    const pdfStr = pdfBytes.toString("latin1");
    const pattern = new RegExp(
      `\\/ByteRange\\s*\\[\\s*0\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s*\\]`,
      "g",
    );
    const matches = [...pdfStr.matchAll(pattern)];

    if (matches.length === 0) {
      throw new StructureError("ByteRange placeholder not found", "missing-byterange");
    }

    const match = matches[matches.length - 1];
    const byteRangeOffset = match.index;
    const byteRangeLength = match[0].length;

    const dictStart = pdfStr.lastIndexOf("<<", byteRangeOffset);
    if (dictStart === -1) {
      throw new StructureError("Could not find start of signature dictionary", "missing-dict-start");
    }

    const searchArea = pdfStr.slice(dictStart, Math.min(pdfStr.length, byteRangeOffset + 2048));
    const contentsMatch = /\/Contents\s*</g.exec(searchArea);

    if (!contentsMatch) {
      throw new StructureError("Signature placeholder not found - /Contents missing", "missing-contents");
    }

    const signatureOffset = dictStart + contentsMatch.index + contentsMatch[0].length;
    const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
    if (signatureEnd === -1) {
      throw new StructureError("Invalid signature placeholder - hex string not closed", "invalid-hex-closure");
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
   * Write the actual ByteRange values into the placeholder.
   */
  applyByteRange(pdfBytes, info) {
    const replacement = `/ByteRange [${info.byteRange.join(" ")}]`.padEnd(info.placeholderLength, " ");
    const result = Buffer.from(pdfBytes);
    result.write(replacement, info.placeholderOffset, "latin1");
    return result;
  }

  /**
   * Insert the DER-encoded CMS signature into the placeholder position.
   * Zero-pads if the signature is shorter than the placeholder.
   */
  insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
    const signatureHex = signatureDER.toString("hex");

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
  extractBytesToSign(pdfBytes, byteRange) {
    const [offset1, length1, offset2, length2] = byteRange;
    return Buffer.concat([
      pdfBytes.slice(offset1, offset1 + length1),
      pdfBytes.slice(offset2, offset2 + length2),
    ]);
  }
}
