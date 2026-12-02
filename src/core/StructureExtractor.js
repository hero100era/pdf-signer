import { PDFName, PDFArray, PDFString, PDFHexString } from "pdf-lib";
import { BufferUtils } from "../utils/BufferUtils.js";
import { BYTERANGE_PLACEHOLDER, BYTE_RANGE_PATTERN, CONTENTS_PATTERN } from "./constants.js";
import { AcroFormRepository } from "./AcroFormRepository.js";

/**
 * Structure-based signature extraction strategy.
 * Uses PDF AcroForm structure for reliable extraction.
 * Extracted from SignatureExtractor to isolate the extraction strategy.
 */
export class StructureExtractor {
  /**
   * @param {object} [options]
   * @param {object} [options.logger]
   */
  constructor(options = {}) {
    this.logger = options.logger;
  }

  /**
   * Extract signatures from a loaded PDFDocument using AcroForm structure.
   * @param {import("pdf-lib").PDFDocument} pdfDoc
   * @param {Buffer} pdfBuffer
   * @returns {Array<object>} Extracted signature info objects
   */
  extract(pdfDoc, pdfBuffer) {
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

    const allFields = [];
    AcroFormRepository.collectTerminalFields(pdfDoc, fieldsArray, allFields);

    const results = [];
    for (const field of allFields) {
      if (AcroFormRepository.getEffectiveFieldType(field) !== "/Sig") continue;

      const vRef = field.get(PDFName.of("V"));
      if (!vRef) continue;

      const sigDict = pdfDoc.context.lookup(vRef);
      if (!sigDict) continue;

      const tObj = pdfDoc.context.lookup(field.get(PDFName.of("T")));
      let fieldName = "Unknown";
      if (tObj instanceof PDFString || tObj instanceof PDFHexString) {
        fieldName = tObj.decodeText() || "Unknown";
      } else if (tObj?.value) {
        fieldName = tObj.value;
      }

      const sigInfo = this._extractFromDict(pdfDoc, sigDict, pdfBuffer, vRef);
      if (sigInfo) {
        results.push({ ...sigInfo, fieldName });
      }
    }
    return results;
  }

  /**
   * Extract signature from a signature dictionary.
   * @private
   */
  _extractFromDict(pdfDoc, sigDict, pdfBuffer, sigDictRef) {
    const subFilter = sigDict.get(PDFName.of("SubFilter"))?.toString();
    const type = sigDict.get(PDFName.of("Type"))?.toString() || null;
    const normalizedType = type?.startsWith("/") ? type.slice(1) : type;

    const byteRangeRef = sigDict.get(PDFName.of("ByteRange"));
    if (!byteRangeRef) return null;

    const byteRangeArray = pdfDoc.context.lookup(byteRangeRef);
    if (!(byteRangeArray instanceof PDFArray) || byteRangeArray.size() !== 4) return null;

    const byteRange = [];
    for (let i = 0; i < 4; i++) {
      const val = pdfDoc.context.lookup(byteRangeArray.get(i));
      byteRange.push(val && typeof val.asNumber === "function" ? val.asNumber() : Number(val));
    }

    const rawSig = this._extractRawSignatureFromObject(pdfBuffer, sigDictRef);

    if (byteRange.some((val) => val === BYTERANGE_PLACEHOLDER) && rawSig?.byteRange) {
      byteRange[0] = rawSig.byteRange[0];
      byteRange[1] = rawSig.byteRange[1];
      byteRange[2] = rawSig.byteRange[2];
      byteRange[3] = rawSig.byteRange[3];
    }

    const contentsRef = sigDict.get(PDFName.of("Contents"));
    if (!contentsRef) return null;

    const lookupContents = pdfDoc.context.lookup(contentsRef);
    if (!lookupContents) return null;

    let contentsBuffer;
    let isPlaceholder = false;

    if (lookupContents instanceof PDFHexString) {
      const hexStr = lookupContents.asString().replace(/\s+/g, "");
      isPlaceholder = /^0+$/.test(hexStr);
      contentsBuffer = Buffer.from(hexStr, "hex");
    } else if (lookupContents instanceof PDFString) {
      contentsBuffer = Buffer.from(lookupContents.asBytes());
      isPlaceholder = contentsBuffer.every((b) => b === 0);
    } else if (typeof lookupContents.asString === "function") {
      const hexStr = lookupContents.asString().replace(/\s+/g, "");
      isPlaceholder = /^0+$/.test(hexStr);
      contentsBuffer = Buffer.from(hexStr, "hex");
    } else {
      const hexString = lookupContents.toString();
      if (hexString.startsWith("<") && hexString.endsWith(">")) {
        const cleaned = hexString.slice(1, -1).replace(/\s+/g, "");
        isPlaceholder = /^0+$/.test(cleaned);
        contentsBuffer = Buffer.from(cleaned, "hex");
      } else {
        return null;
      }
    }

    if (isPlaceholder && rawSig?.contentsHex) {
      contentsBuffer = Buffer.from(rawSig.contentsHex.replace(/\s+/g, ""), "hex");
    }

    const signature = BufferUtils.trimAsn1Padding(contentsBuffer);
    return { byteRange, signature, subFilter, type: normalizedType };
  }

  /**
   * Extract raw ByteRange and Contents from the PDF bytes at a known object location.
   * Uses line-boundary-anchored reverse search so incremental revisions are preferred
   * and "12 0 obj" cannot match "112 0 obj".
   * @private
   */
  _extractRawSignatureFromObject(pdfBuffer, sigDictRef) {
    if (!pdfBuffer || !sigDictRef || typeof sigDictRef.objectNumber !== "number") {
      return null;
    }

    const needle = Buffer.from(`${sigDictRef.objectNumber} ${sigDictRef.generationNumber} obj`);
    let searchEnd = pdfBuffer.length;
    let objStart = -1;

    while (searchEnd > 0) {
      const pos = pdfBuffer.lastIndexOf(needle, searchEnd);
      if (pos === -1) break;

      const prevByte = pos === 0 ? 0x0a : pdfBuffer[pos - 1];
      const nextByte = pdfBuffer[pos + needle.length];
      const validBefore = prevByte === 0x0a || prevByte === 0x0d;
      const validAfter =
        nextByte === undefined ||
        nextByte === 0x0a ||
        nextByte === 0x0d ||
        nextByte === 0x20 ||
        nextByte === 0x09 ||
        nextByte === 0x3c; // '<'

      if (validBefore && validAfter) {
        objStart = pos + needle.length;
        break;
      }
      searchEnd = pos - 1;
    }

    if (objStart === -1) return null;

    const objEnd = pdfBuffer.indexOf(Buffer.from("endobj"), objStart);
    if (objEnd === -1) return null;

    const objText = pdfBuffer.subarray(objStart, objEnd).toString("latin1");
    const byteRangeMatch = BYTE_RANGE_PATTERN.exec(objText);
    const contentsMatch = CONTENTS_PATTERN.exec(objText);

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
}
