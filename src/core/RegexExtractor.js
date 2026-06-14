import { BufferUtils } from "../utils/BufferUtils.js";
import { BYTE_RANGE_PATTERN } from "./constants.js";

/**
 * Fallback regex-based signature extraction strategy.
 * Pattern matches ByteRange and Contents in raw PDF bytes.
 * Used when structure-based extraction fails (unusual/malformed PDFs).
 *
 * Scans the buffer in small string slices instead of converting the entire
 * buffer to a string, keeping memory usage proportional to the number of
 * signature placeholders rather than the size of the PDF.
 */
export class RegexExtractor {
  /**
   * @param {object} [options]
   * @param {object} [options.logger]
   */
  constructor(options = {}) {
    this.logger = options.logger;
  }

  /**
   * Extract signatures from raw PDF bytes using regex pattern matching.
   * @param {Buffer} pdfBuffer
   * @returns {Array<object>} Extracted signature info objects
   */
  extract(pdfBuffer) {
    const byteRangeMatches = this._findByteRanges(pdfBuffer);
    if (byteRangeMatches.length === 0) return [];

    const contentsMatches = this._findContents(pdfBuffer);

    const results = [];
    let cmIdx = 0;
    for (const br of byteRangeMatches) {
      while (cmIdx < contentsMatches.length && contentsMatches[cmIdx].index < br.index) {
        cmIdx++;
      }
      if (cmIdx < contentsMatches.length) {
        const sigBuffer = Buffer.from(contentsMatches[cmIdx].hex, "hex");
        const signature = BufferUtils.trimAsn1Padding(sigBuffer);
        results.push({
          byteRange: br.byteRange,
          signature,
          fieldName: `SigFallback${results.length}`,
        });
        cmIdx++;
      }
    }

    return results;
  }

  // ── Private helpers ──────────────────────────────────────────────────────

  /**
   * Scan the buffer for `/ByteRange [...]` placeholders using Buffer.indexOf.
   * Only converts small slices around each match position to string.
   *
   * @param {Buffer} pdfBuffer
   * @returns {Array<{ index: number, byteRange: number[] }>}
   */
  _findByteRanges(pdfBuffer) {
    const needle = Buffer.from("/ByteRange");
    const results = [];
    let searchStart = 0;
    const maxSlice = 256; // generous upper bound for a ByteRange line

    while (searchStart < pdfBuffer.length) {
      const pos = pdfBuffer.indexOf(needle, searchStart);
      if (pos === -1) break;

      // Extract a small slice (±maxSlice/2) around the match
      const sliceStart = Math.max(0, pos);
      const sliceEnd = Math.min(pdfBuffer.length, pos + maxSlice);
      const slice = pdfBuffer.slice(sliceStart, sliceEnd).toString("latin1");

      const match = BYTE_RANGE_PATTERN.exec(slice);
      if (match) {
        results.push({
          index: pos,
          byteRange: [1, 2, 3, 4].map((j) => parseInt(match[j], 10)),
        });
      }

      searchStart = pos + 1;
    }

    return results;
  }

  /**
   * Scan the buffer for `/Contents <hex>` using Buffer.indexOf.
   *
   * Avoids converting large slices — finds the closing `>` via
   * Buffer.indexOf directly on the raw bytes.
   *
   * @param {Buffer} pdfBuffer
   * @returns {Array<{ index: number, hex: string }>}
   */
  _findContents(pdfBuffer) {
    const marker = Buffer.from("/Contents");
    const results = [];
    let searchStart = 0;

    while (searchStart < pdfBuffer.length) {
      const pos = pdfBuffer.indexOf(marker, searchStart);
      if (pos === -1) break;

      // Find the opening '<' after /Contents
      const hexStart = pdfBuffer.indexOf(Buffer.from("<"), pos + marker.length);
      if (hexStart === -1) {
        searchStart = pos + 1;
        continue;
      }

      // Find the closing '>' after the hex content
      const hexEnd = pdfBuffer.indexOf(Buffer.from(">"), hexStart + 1);
      if (hexEnd === -1) {
        searchStart = pos + 1;
        continue;
      }

      // Extract hex string between '<' and '>'
      const hexHex = pdfBuffer.slice(hexStart + 1, hexEnd).toString("latin1");

      // Validate it's hex content (not something else between < >)
      if (/^[0-9a-fA-F]+$/.test(hexHex)) {
        results.push({
          index: pos,
          hex: hexHex,
        });
      }

      searchStart = pos + 1;
    }

    return results;
  }
}
