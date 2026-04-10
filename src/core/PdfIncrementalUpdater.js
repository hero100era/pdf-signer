import {
    PDFDocument,
    PDFName,
    PDFDict,
    PDFRef,
} from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError } from "../utils/Errors.js";
import { BufferUtils } from "../utils/BufferUtils.js";

/**
 * Handles incremental PDF updates for multi-signature support
 * Manages XRef tables, trailers, and incremental object serialization
 */
export class PdfIncrementalUpdater {
    constructor(options = {}) {
        this.logger = options.logger || defaultLogger;
    }

    /**
     * Perform an incremental save of the PDF.
     * Appends new and modified objects to the existing buffer.
     * 
     * @param {PDFDocument} pdfDoc - The PDF document with new/modified objects
     * @param {Buffer} originalBuffer - The original PDF buffer
     * @param {Array<PDFRef>} modifiedRefs - References to objects that were added or changed
     * @param {number} originalLargestObjNum - The largest object number in the original PDF
     * @returns {Buffer} - The new PDF buffer with incremental update
     */
    async saveIncremental(pdfDoc, originalBuffer, modifiedRefs, originalLargestObjNum) {
        // 1. Get unique refs to serialize (remove duplicates and invalid refs)
        const allRefs = [...modifiedRefs];
        
        // Ensure all new objects are included
        pdfDoc.context.enumerateIndirectObjects().forEach(([ref]) => {
            if (ref.objectNumber > originalLargestObjNum) {
                allRefs.push(ref);
            }
        });

        const uniqueRefs = [...new Set(allRefs)]
            .filter(ref => ref && typeof ref.objectNumber === "number")
            .sort((a, b) => a.objectNumber - b.objectNumber);
        
        // 2. Serialize modified objects
        const incrementalPart = [];
        const objectOffsets = {};

        // Ensure there is a newline after the original buffer if it doesn't have one
        let currentOffset = originalBuffer.length;
        const lastChar = originalBuffer[originalBuffer.length - 1];
        if (lastChar !== 10 && lastChar !== 13) {
            const nl = Buffer.from("\n");
            incrementalPart.push(nl);
            currentOffset += nl.length;
        }

        for (const ref of uniqueRefs) {
            const obj = pdfDoc.context.lookup(ref);
            if (!obj) continue;

            const objHeader = Buffer.from(`${ref.objectNumber} ${ref.generationNumber} obj\n`);
            const objFooter = Buffer.from("\nendobj\n");
            
            const objBytes = new Uint8Array(obj.sizeInBytes());
            obj.copyBytesInto(objBytes, 0);
            
            objectOffsets[ref.objectNumber] = currentOffset;
            incrementalPart.push(objHeader);
            incrementalPart.push(Buffer.from(objBytes));
            incrementalPart.push(objFooter);
            
            currentOffset += objHeader.length + objBytes.length + objFooter.length;
        }

        // 3. Create incremental XRef table
        const sortedObjectNumbers = Object.keys(objectOffsets).map(Number).sort((a, b) => a - b);
        
        const xrefOffset = currentOffset;
        const xrefLines = ["xref\n"];
        
        if (sortedObjectNumbers.length > 0) {
            let start = sortedObjectNumbers[0];
            let count = 1;
            for (let i = 1; i < sortedObjectNumbers.length; i++) {
                if (sortedObjectNumbers[i] === start + count) {
                    count++;
                } else {
                    this.appendXrefSubsection(xrefLines, start, count, objectOffsets);
                    start = sortedObjectNumbers[i];
                    count = 1;
                }
            }
            this.appendXrefSubsection(xrefLines, start, count, objectOffsets);
        }
        
        const xrefBuffer = Buffer.from(xrefLines.join(""));
        incrementalPart.push(xrefBuffer);

        // 4. Create new trailer
        const prevXrefOffset = this.findLastXrefOffset(originalBuffer);
        
        // Get Root reference from the catalog or context
        let rootRef = pdfDoc.catalog ? pdfDoc.catalog.ref : null;
        if (!rootRef) {
            // Fallback: search for Root in context
            pdfDoc.context.enumerateIndirectObjects().forEach(([ref, obj]) => {
                if (obj instanceof PDFDict && obj.get(PDFName.of("Type")) === PDFName.of("Catalog")) {
                    rootRef = ref;
                }
            });
        }
        const rootStr = rootRef instanceof PDFRef ? rootRef.toString() : (rootRef?.toString() || "");

        // Construct trailer manually to ensure all required fields are present and properly formatted
        let trailerString = `<< /Size ${pdfDoc.context.largestObjectNumber + 1} /Root ${rootStr} /Prev ${prevXrefOffset}`;
        
        // Try to preserve ID if it exists in original trailer
        const originalTrailerInfo = this._extractTrailer(originalBuffer);
        if (originalTrailerInfo && originalTrailerInfo.rawID) {
            trailerString += ` /ID ${originalTrailerInfo.rawID}`;
        }
        
        trailerString += " >>";
        
        const trailerBuffer = Buffer.concat([
            Buffer.from("trailer\n"),
            Buffer.from(trailerString, "latin1"),
            Buffer.from(`\nstartxref\n${xrefOffset}\n%%EOF\n`)
        ]);
        incrementalPart.push(trailerBuffer);

        return Buffer.concat([originalBuffer, ...incrementalPart]);
    }

    /**
     * Append xref subsection
     */
    appendXrefSubsection(lines, start, count, offsets) {
        lines.push(`${start} ${count}\n`);
        for (let i = 0; i < count; i++) {
            const offset = offsets[start + i];
            // PDF 32000-1:2008, 7.5.4 Cross-Reference Table
            // Each entry shall be 20 bytes long, including EOL.
            // 10 digits offset, space, 5 digits gen, space, f/n, EOL
            // Total: 10 + 1 + 5 + 1 + 1 + 2 (EOL) = 20 bytes
            // We use \r\n for EOL (2 bytes).
            lines.push(offset.toString().padStart(10, "0") + " 00000 n\r\n");
        }
    }

    /**
     * Find the last xref offset in the PDF
     */
    findLastXrefOffset(buffer) {
        const lastEOF = buffer.lastIndexOf("%%EOF");
        if (lastEOF === -1) throw new StructureError("Invalid PDF: %%EOF not found");
        
        const beforeEOF = buffer.lastIndexOf("startxref", lastEOF);
        if (beforeEOF === -1) throw new StructureError("Invalid PDF: startxref not found");
        
        const offsetLine = buffer.slice(beforeEOF + 9, lastEOF).toString().trim();
        return parseInt(offsetLine, 10);
    }

    _extractTrailer(buffer) {
        const trailerIndex = buffer.lastIndexOf("trailer");
        if (trailerIndex === -1) return null;
        
        const startxrefIndex = buffer.indexOf("startxref", trailerIndex);
        if (startxrefIndex === -1) return null;
        
        const trailerPart = buffer.slice(trailerIndex + 7, startxrefIndex).toString("latin1");
        
        // Try to extract ID raw string
        const idMatch = trailerPart.match(/\/ID\s*(\[\s*<[0-9a-fA-F]+>\s*<[0-9a-fA-F]+>\s*\])/);
        const result = {};
        if (idMatch) {
            result.rawID = idMatch[1];
        }
        
        return result;
    }
}
