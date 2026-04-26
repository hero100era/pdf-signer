import { PDFDocument, PDFName, PDFArray } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { ValidationError } from "../utils/Errors.js";

/**
 * Extracts digital signatures from PDF documents.
 * 
 * Provides two extraction strategies:
 * 1. Structure-based: Uses PDF AcroForm structure for reliable extraction
 * 2. Fallback regex: Pattern matching as fallback for unusual PDFs
 */
export class SignatureExtractor {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this.minSignatureHex = options.minSignatureHex || 32;
  }

  /**
   * Extract all signatures from PDF buffer
   */
  async extractAll(pdfBuffer) {
    if (!pdfBuffer || !Buffer.isBuffer(pdfBuffer)) {
      throw new ValidationError("pdfBuffer must be a Buffer");
    }
    try {
      const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });
      
      // Try structure-based extraction first (more reliable)
      const results = await this._extractFromStructure(pdfDoc, pdfBuffer);
      if (results.length > 0) {
        this.logger.info(`[SignatureExtractor] Found ${results.length} signatures`);
        return this._sortByRevision(results);
      }
      
      // Fall back to regex-based extraction
      this.logger.trace("[SignatureExtractor] Trying regex fallback");
      return this._sortByRevision(this._extractFromFallback(pdfBuffer));
    } catch (error) {
      this.logger.warn(`[SignatureExtractor] Extraction failed: ${error.message}`);
      return [];
    }
  }

  /**
   * Extract latest (most recent) signature from PDF
   */
  async extractLatest(pdfBuffer) {
    const all = await this.extractAll(pdfBuffer);
    return all.length > 0 ? all[all.length - 1] : null;
  }

  /**
   * Extract count of signatures in PDF
   */
  async countSignatures(pdfBuffer) {
    const all = await this.extractAll(pdfBuffer);
    return all.length;
  }

  /**
   * Structure-based extraction using PDF AcroForm
   * @private
   */
  async _extractFromStructure(pdfDoc, pdfBuffer) {
    const catalog = pdfDoc.context.lookup(pdfDoc.catalog);
    if (!catalog) return [];

    const acroForm = catalog.get(PDFName.of("AcroForm"));
    if (!acroForm) return [];

    const acroFormObj = pdfDoc.context.lookup(acroForm);
    if (!acroFormObj) return [];

    const fieldsRef = acroFormObj.get(PDFName.of("Fields"));
    if (!fieldsRef) return [];

    const fieldsArray = pdfDoc.context.lookup(fieldsRef);
    if (!(fieldsArray instanceof PDFArray)) return [];

    const results = [];
    for (let i = 0; i < fieldsArray.size(); i++) {
      const fieldRef = fieldsArray.get(i);
      const field = pdfDoc.context.lookup(fieldRef);
      if (!field) continue;

      const vRef = field.get(PDFName.of("V"));
      if (!vRef) continue;

      const sigDict = pdfDoc.context.lookup(vRef);
      if (!sigDict) continue;

      const fieldType = field.get(PDFName.of("FT"));
      if (fieldType?.toString() !== "/Sig") continue;

      const fieldName = field.get(PDFName.of("T"))?.value || "Unknown";
      const sigInfo = this._extractFromDict(
        pdfDoc,
        sigDict,
        pdfBuffer,
        vRef,
      );
      if (sigInfo) {
        results.push({ ...sigInfo, fieldName });
      }
    }

    return results;
  }

  /**
   * Extract signature from a signature dictionary
   * @private
   */
  _extractFromDict(pdfDoc, sigDict, pdfBuffer, sigDictRef) {
    const subFilter = sigDict.get(PDFName.of("SubFilter"))?.toString();
    // Extract /Type to distinguish /Sig from /DocTimeStamp (needed for PAdES-LTA detection)
    const type = sigDict.get(PDFName.of("Type"))?.toString()?.replace("/", "") || null;

    const byteRangeRef = sigDict.get(PDFName.of("ByteRange"));
    if (!byteRangeRef) return null;

    const byteRangeArray = pdfDoc.context.lookup(byteRangeRef);
    if (!(byteRangeArray instanceof PDFArray) || byteRangeArray.size() !== 4) return null;

    const byteRange = [];
    for (let i = 0; i < 4; i++) {
      const val = byteRangeArray.get(i);
      byteRange.push(typeof val === "object" ? val.asNumber() : Number(val));
    }

    const rawSig = this._extractRawSignatureFromObject(pdfBuffer, sigDictRef);

    // Check if ByteRange contains placeholder values (indicating it wasn't updated during incremental signing)
    // If so, extract the actual ByteRange from the raw signature dictionary bytes.
    const BYTERANGE_PLACEHOLDER = 1000000000;
    if (byteRange.some(val => val === BYTERANGE_PLACEHOLDER) && rawSig?.byteRange) {
      byteRange[0] = rawSig.byteRange[0];
      byteRange[1] = rawSig.byteRange[1];
      byteRange[2] = rawSig.byteRange[2];
      byteRange[3] = rawSig.byteRange[3];
    }

    const contentsRef = sigDict.get(PDFName.of("Contents"));
    if (!contentsRef) return null;

    const lookupContents = pdfDoc.context.lookup(contentsRef);
    let contentsBuffer;
    let isPlaceholder = false;
    
    if (lookupContents && typeof lookupContents.asString === "function") {
      const hexStr = lookupContents.asString();
      // Check if this is a placeholder (all zeros)
      isPlaceholder = /^0+$/.test(hexStr);
      contentsBuffer = Buffer.from(hexStr, "hex");
    } else {
      const hexString = lookupContents.toString();
      if (hexString.startsWith("<") && hexString.endsWith(">")) {
        isPlaceholder = /^0+$/.test(hexString.slice(1, -1));
        contentsBuffer = Buffer.from(hexString.slice(1, -1), "hex");
      } else {
        return null;
      }
    }

    // If Contents is a placeholder, extract from the raw signature dictionary bytes.
    if (isPlaceholder && rawSig?.contentsHex) {
      contentsBuffer = Buffer.from(rawSig.contentsHex, "hex");
    }

    const signature = BufferUtils.trimAsn1Padding(contentsBuffer);
    return { byteRange, signature, subFilter, type };
  }

  /**
   * Extract a signature dictionary's ByteRange and Contents directly from the raw PDF bytes.
   * @private
   */
  _extractRawSignatureFromObject(pdfBuffer, sigDictRef) {
    if (!pdfBuffer || !sigDictRef || typeof sigDictRef.objectNumber !== "number") {
      return null;
    }

    const pdfStr = pdfBuffer.toString("latin1");
    const refPattern = new RegExp(
      `(?:^|[\\r\\n])${sigDictRef.objectNumber}\\s+${sigDictRef.generationNumber}\\s+obj\\b`,
      "g",
    );
    const refMatch = refPattern.exec(pdfStr);
    if (!refMatch) return null;

    const objStart = refMatch.index + refMatch[0].length;
    const objEnd = pdfStr.indexOf("endobj", objStart);
    if (objEnd === -1) return null;

    const objText = pdfStr.slice(objStart, objEnd);
    const byteRangeMatch = objText.match(
      /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/,
    );
    const contentsMatch = objText.match(/\/Contents\s*<([0-9a-fA-F]+)>/s);

    if (!byteRangeMatch && !contentsMatch) {
      return null;
    }

    return {
      byteRange: byteRangeMatch
        ? [1, 2, 3, 4].map((index) => parseInt(byteRangeMatch[index], 10))
        : null,
      contentsHex: contentsMatch ? contentsMatch[1] : null,
    };
  }

  /**
   * Fallback regex-based extraction
   * @private
   */
  _extractFromFallback(pdfBuffer) {
    const pdfStr = pdfBuffer.toString("latin1");
    const byteRangeMatches = [...pdfStr.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)];
    if (byteRangeMatches.length === 0) return [];

    const contentsMatches = [...pdfStr.matchAll(/\/Contents\s*<([0-9a-fA-F]+)>/g)];
    
    const results = [];
    for (let i = 0; i < byteRangeMatches.length; i++) {
      const byteRange = [1, 2, 3, 4].map(j => parseInt(byteRangeMatches[i][j]));
      
      if (contentsMatches[i]) {
        const sigBuffer = Buffer.from(contentsMatches[i][1], "hex");
        const signature = BufferUtils.trimAsn1Padding(sigBuffer);
        results.push({ byteRange, signature, fieldName: `SigFallback${i}` });
      }
    }

    return results;
  }

  /**
   * Sort signatures by PDF revision order.
   * Later revisions have larger ByteRange offsets.
   * @private
   */
  _sortByRevision(signatures) {
    return [...signatures].sort((left, right) => {
      const leftOffset = left?.byteRange?.[1] ?? -1;
      const rightOffset = right?.byteRange?.[1] ?? -1;

      if (leftOffset !== rightOffset) {
        return leftOffset - rightOffset;
      }

      const leftTail = left?.byteRange?.[2] ?? -1;
      const rightTail = right?.byteRange?.[2] ?? -1;
      return leftTail - rightTail;
    });
  }
}
