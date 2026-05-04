import { BufferUtils } from "../utils/BufferUtils.js";

const BYTE_RANGE_REGEX = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/;
const CONTENTS_REGEX = /\/Contents\s*<([0-9a-fA-F]+)>/s;

/**
 * Fallback regex-based signature extraction strategy.
 * Pattern matches ByteRange and Contents in raw PDF bytes.
 * Used when structure-based extraction fails (unusual/malformed PDFs).
 *
 * Extracted from SignatureExtractor to isolate the extraction strategy.
 * Deliberately avoids converting the entire buffer to string for large PDFs —
 * only converts when regex extraction is needed.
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
    const pdfStr = pdfBuffer.toString("latin1");
    const byteRangeRegex = new RegExp(BYTE_RANGE_REGEX.source, "g");
    const contentsRegex = new RegExp(CONTENTS_REGEX.source, "g");

    const byteRangeMatches = [];
    const contentsMatches = [];
    let match;
    while ((match = byteRangeRegex.exec(pdfStr)) !== null) {
      byteRangeMatches.push({
        index: match.index,
        byteRange: [1, 2, 3, 4].map((j) => parseInt(match[j])),
      });
    }
    if (byteRangeMatches.length === 0) return [];

    while ((match = contentsRegex.exec(pdfStr)) !== null) {
      contentsMatches.push({
        index: match.index,
        hex: match[1],
      });
    }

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
}
