import { BufferUtils } from "../utils/BufferUtils.js";
import { BYTE_RANGE_PATTERN } from "./constants.js";

/**
 * Fallback regex-based signature extraction strategy.
 * Pattern matches ByteRange and Contents in raw PDF bytes.
 * Used when structure-based extraction fails (unusual/malformed PDFs).
 *
 * Scopes matching to the enclosing signature dictionary (`<< ... >>`) so
 * `/Contents` before `/ByteRange` works properly and page `/Contents` refs
 * cannot be mis-paired with unrelated hex strings.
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

    const results = [];
    for (const br of byteRangeMatches) {
      const dictBounds = this._findEnclosingDict(pdfBuffer, br.index);
      if (!dictBounds) continue;

      const contentsHex = this._findContentsInRange(pdfBuffer, dictBounds.start, dictBounds.end);
      if (!contentsHex) continue;

      const sigBuffer = Buffer.from(contentsHex, "hex");
      const signature = BufferUtils.trimAsn1Padding(sigBuffer);

      // Extract /SubFilter and /Type from the same dictionary slice (bounded around non-hex regions)
      const headerSlice = pdfBuffer
        .subarray(dictBounds.start, Math.min(dictBounds.end, dictBounds.start + 4096))
        .toString("latin1");
      const subFilterMatch = /\/SubFilter\s*(\/[^\s/<>\[\]()]+)/.exec(headerSlice);
      const typeMatch = /\/Type\s*\/([^\s/<>\[\]()]+)/.exec(headerSlice);

      results.push({
        byteRange: br.byteRange,
        signature,
        subFilter: subFilterMatch ? subFilterMatch[1] : undefined,
        type: typeMatch ? typeMatch[1] : null,
        fieldName: `SigFallback${results.length}`,
      });
    }

    return results;
  }

  // ── Private helpers ──────────────────────────────────────────────────────

  _findEnclosingDict(pdfBuffer, pos) {
    const dictStart = pdfBuffer.lastIndexOf(Buffer.from("<<"), pos);
    if (dictStart === -1) return null;

    const endObj = pdfBuffer.indexOf(Buffer.from("endobj"), pos);
    const dictEnd = pdfBuffer.indexOf(Buffer.from(">>"), pos);
    const end =
      dictEnd !== -1 && (endObj === -1 || dictEnd < endObj)
        ? dictEnd + 2
        : endObj !== -1
          ? endObj
          : Math.min(pdfBuffer.length, dictStart + 256 * 1024);

    return { start: dictStart, end };
  }

  _findByteRanges(pdfBuffer) {
    const needle = Buffer.from("/ByteRange");
    const results = [];
    let searchStart = 0;
    const maxSlice = 256;

    while (searchStart < pdfBuffer.length) {
      const pos = pdfBuffer.indexOf(needle, searchStart);
      if (pos === -1) break;

      const sliceEnd = Math.min(pdfBuffer.length, pos + maxSlice);
      const slice = pdfBuffer.subarray(pos, sliceEnd).toString("latin1");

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

  _findContentsInRange(pdfBuffer, rangeStart, rangeEnd) {
    const marker = Buffer.from("/Contents");
    let searchStart = rangeStart;

    while (searchStart < rangeEnd) {
      const pos = pdfBuffer.indexOf(marker, searchStart);
      if (pos === -1 || pos >= rangeEnd) break;

      // Advance past whitespace only; reject `/Contents 12 0 R`
      let cursor = pos + marker.length;
      while (
        cursor < rangeEnd &&
        (pdfBuffer[cursor] === 0x20 ||
          pdfBuffer[cursor] === 0x09 ||
          pdfBuffer[cursor] === 0x0a ||
          pdfBuffer[cursor] === 0x0d)
      ) {
        cursor++;
      }

      if (cursor < rangeEnd && pdfBuffer[cursor] === 0x3c) {
        // '<'
        const hexStart = cursor + 1;
        const hexEnd = pdfBuffer.indexOf(Buffer.from(">"), hexStart);
        if (hexEnd !== -1 && hexEnd <= rangeEnd) {
          const rawHex = pdfBuffer.subarray(hexStart, hexEnd).toString("latin1");
          const cleaned = rawHex.replace(/\s+/g, "");
          if (cleaned.length > 0 && /^[0-9a-fA-F]+$/.test(cleaned)) {
            return cleaned;
          }
        }
      }

      searchStart = pos + marker.length;
    }

    return null;
  }
}
