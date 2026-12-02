import { BufferUtils } from "../utils/BufferUtils.js";

const ANCHORED_BYTE_RANGE_PATTERN = /^\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/;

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

      const contentsMatch = this._findContentsInRange(pdfBuffer, dictBounds.start, dictBounds.end);
      if (!contentsMatch) continue;

      const sigBuffer = Buffer.from(contentsMatch.hex, "hex");
      const signature = BufferUtils.trimAsn1Padding(sigBuffer);

      // Extract /SubFilter and /Type from dictionary regions outside /Contents <...>
      const beforeContents = pdfBuffer
        .subarray(dictBounds.start, Math.min(contentsMatch.spanStart, dictBounds.start + 4096))
        .toString("latin1");
      const afterContents = pdfBuffer
        .subarray(contentsMatch.spanEnd, Math.min(dictBounds.end, contentsMatch.spanEnd + 4096))
        .toString("latin1");
      const headerSlice = `${beforeContents}\n${afterContents}`;
      const subFilterMatch = /\/SubFilter\s*(\/[^\s/<>[\]()]+)/.exec(headerSlice);
      const typeMatch = /\/Type\s*\/([^\s/<>[\]()]+)/.exec(headerSlice);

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
    const minStart = Math.max(0, pos - 256 * 1024);
    let dictStart = -1;
    let depth = 0;

    for (let i = pos - 1; i >= minStart; i--) {
      if (pdfBuffer[i] === 0x3e && i > 0 && pdfBuffer[i - 1] === 0x3e) {
        depth++;
        i--;
      } else if (pdfBuffer[i] === 0x3c && i > 0 && pdfBuffer[i - 1] === 0x3c) {
        if (depth === 0) {
          dictStart = i - 1;
          break;
        }
        depth--;
        i--;
      }
    }

    if (dictStart === -1) return null;

    const maxEnd = Math.min(pdfBuffer.length, dictStart + 256 * 1024);
    const endObj = pdfBuffer.indexOf(Buffer.from("endobj"), pos);
    const scanLimit = endObj !== -1 && endObj < maxEnd ? endObj : maxEnd;

    depth = 1;
    for (let i = dictStart + 2; i < scanLimit; i++) {
      const b = pdfBuffer[i];
      if (b === 0x3c && i + 1 < scanLimit && pdfBuffer[i + 1] === 0x3c) {
        depth++;
        i++;
      } else if (b === 0x3e && i + 1 < scanLimit && pdfBuffer[i + 1] === 0x3e) {
        depth--;
        i++;
        if (depth === 0) {
          return { start: dictStart, end: i + 1 };
        }
      } else if (b === 0x3c) {
        // Skip single <...> hex string
        const hexEnd = pdfBuffer.indexOf(0x3e, i + 1);
        if (hexEnd === -1 || hexEnd >= scanLimit) break;
        i = hexEnd;
      } else if (b === 0x28) {
        // Skip (...) PDF literal string (handling backslash escapes and nested parens)
        let parenDepth = 1;
        for (i = i + 1; i < scanLimit && parenDepth > 0; i++) {
          if (pdfBuffer[i] === 0x5c) i++;
          else if (pdfBuffer[i] === 0x28) parenDepth++;
          else if (pdfBuffer[i] === 0x29) parenDepth--;
        }
        i--;
      }
    }

    return { start: dictStart, end: scanLimit };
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

      const match = ANCHORED_BYTE_RANGE_PATTERN.exec(slice);
      if (match) {
        results.push({
          index: pos,
          byteRange: [1, 2, 3, 4].map((j) => parseInt(match[j], 10)),
        });
      }

      searchStart = pos + needle.length;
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
        const hexEnd = pdfBuffer.indexOf(0x3e, hexStart);
        if (hexEnd !== -1 && hexEnd < rangeEnd) {
          const rawHex = pdfBuffer.subarray(hexStart, hexEnd).toString("latin1");
          const cleaned = rawHex.replace(/\s+/g, "");
          if (cleaned.length > 0 && /^[0-9a-fA-F]+$/.test(cleaned)) {
            return { hex: cleaned, spanStart: pos, spanEnd: hexEnd + 1 };
          }
        }
      }

      searchStart = pos + marker.length;
    }

    return null;
  }
}
