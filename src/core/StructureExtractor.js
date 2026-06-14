import { PDFName, PDFArray } from "pdf-lib";
import { BufferUtils } from "../utils/BufferUtils.js";
import {
    BYTERANGE_PLACEHOLDER,
    BYTE_RANGE_PATTERN,
    CONTENTS_PATTERN,
} from "./constants.js";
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
        AcroFormRepository.collectTerminalFields(
            pdfDoc,
            fieldsArray,
            allFields,
        );

        const results = [];
        for (const field of allFields) {
            const fieldType = field.get(PDFName.of("FT"));
            if (fieldType?.toString() !== "/Sig") continue;

            const vRef = field.get(PDFName.of("V"));
            if (!vRef) continue;

            const sigDict = pdfDoc.context.lookup(vRef);
            if (!sigDict) continue;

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
        if (
            !(byteRangeArray instanceof PDFArray) ||
            byteRangeArray.size() !== 4
        )
            return null;

        const byteRange = [];
        for (let i = 0; i < 4; i++) {
            const val = byteRangeArray.get(i);
            byteRange.push(
                typeof val === "object" ? val.asNumber() : Number(val),
            );
        }

        const rawSig = this._extractRawSignatureFromObject(
            pdfBuffer,
            sigDictRef,
        );

        if (
            byteRange.some((val) => val === BYTERANGE_PLACEHOLDER) &&
            rawSig?.byteRange
        ) {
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

        if (isPlaceholder && rawSig?.contentsHex) {
            contentsBuffer = Buffer.from(rawSig.contentsHex, "hex");
        }

        const signature = BufferUtils.trimAsn1Padding(contentsBuffer);
        return { byteRange, signature, subFilter, type: normalizedType };
    }

    /**
     * Extract raw ByteRange and Contents from the PDF bytes at a known object location.
     * @private
     */
    _extractRawSignatureFromObject(pdfBuffer, sigDictRef) {
        if (
            !pdfBuffer ||
            !sigDictRef ||
            typeof sigDictRef.objectNumber !== "number"
        ) {
            return null;
        }

        const objHeader = Buffer.from(
            `\n${sigDictRef.objectNumber} ${sigDictRef.generationNumber} obj`,
        );
        let objStart = pdfBuffer.lastIndexOf(objHeader);
        if (objStart !== -1) {
            objStart += objHeader.length;
        } else {
            const altHeader = Buffer.from(
                `${sigDictRef.objectNumber} ${sigDictRef.generationNumber} obj`,
            );
            const altStart = pdfBuffer.indexOf(altHeader);
            if (altStart === -1) return null;
            objStart = altStart + altHeader.length;
        }
        const objEnd = pdfBuffer.indexOf(Buffer.from("endobj"), objStart);
        if (objEnd === -1) return null;

        const objText = pdfBuffer.slice(objStart, objEnd).toString("latin1");
        const byteRangeMatch = BYTE_RANGE_PATTERN.exec(objText);
        const contentsMatch = CONTENTS_PATTERN.exec(objText);

        if (!byteRangeMatch && !contentsMatch) {
            return null;
        }

        return {
            byteRange: byteRangeMatch
                ? [1, 2, 3, 4].map((index) =>
                      parseInt(byteRangeMatch[index], 10),
                  )
                : null,
            contentsHex: contentsMatch ? contentsMatch[1] : null,
        };
    }
}
