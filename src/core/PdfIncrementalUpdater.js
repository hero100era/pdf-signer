import {
    PDFDocument,
    PDFName,
    PDFDict,
    PDFRef,
} from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError } from "../utils/Errors.js";

/**
 * Handles incremental PDF updates for multi-signature support.
 * Consolidates the logic for appending new and modified objects, 
 * constructing XRef tables, and building the incremental trailer.
 * 
 * Complies with ISO 32000-1:2008, Section 7.5.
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
     * @returns {Promise<Buffer>} - The new PDF buffer with incremental update
     */
    async saveIncremental(pdfDoc, originalBuffer, modifiedRefs, originalLargestObjNum) {
        this.logger.trace(`[PdfIncrementalUpdater] Saving incremental update with ${modifiedRefs.length} initial refs`);
        
        // 1. Get unique refs to serialize (remove duplicates and invalid refs)
        const allRefs = [...modifiedRefs];
        
        // Ensure all new objects (those added during this session) are included
        pdfDoc.context.enumerateIndirectObjects().forEach(([ref]) => {
            if (ref.objectNumber > originalLargestObjNum) {
                allRefs.push(ref);
            }
        });

        const uniqueRefs = [...new Set(allRefs)]
            .filter(ref => ref && typeof ref.objectNumber === "number")
            .sort((a, b) => a.objectNumber - b.objectNumber);
        
        this.logger.trace(`[PdfIncrementalUpdater] Serializing ${uniqueRefs.length} unique objects`);

        // 2. Serialize modified objects
        const incrementalPart = [];
        const objectOffsets = {};

        // Ensure there is a newline after the original buffer if it doesn't have one
        // This is critical for PDF integrity when appending data.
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
        
        // Ensure xref starts on a clean line with standard CRLF
        // The xrefOffset MUST point exactly to the 'x' word.
        const xrefHeader = "\r\nxref\r\n";
        const xrefOffset = currentOffset + 2; // +2 for the leading \r\n
        const xrefLines = [xrefHeader];
        
        if (sortedObjectNumbers.length > 0) {
            let start = sortedObjectNumbers[0];
            let count = 1;
            for (let i = 1; i < sortedObjectNumbers.length; i++) {
                if (sortedObjectNumbers[i] === start + count) {
                    count++;
                } else {
                    this._appendXrefSubsection(xrefLines, start, count, objectOffsets);
                    start = sortedObjectNumbers[i];
                    count = 1;
                }
            }
            this._appendXrefSubsection(xrefLines, start, count, objectOffsets);
        }
        
        const xrefBuffer = Buffer.from(xrefLines.join(""), "latin1");
        incrementalPart.push(xrefBuffer);

        // 4. Create new trailer
        const prevXrefOffset = this._findLastXrefOffset(originalBuffer);
        
        // Get Root reference from the catalog
        let rootRef = pdfDoc.catalog ? pdfDoc.catalog.ref : null;
        if (!rootRef) {
            // Fallback: search for Root in context if catalog is not available
            pdfDoc.context.enumerateIndirectObjects().forEach(([ref, obj]) => {
                if (obj instanceof PDFDict && obj.get(PDFName.of("Type")) === PDFName.of("Catalog")) {
                    rootRef = ref;
                }
            });
        }
        
        if (!rootRef) {
            throw new StructureError("Could not find PDF Root catalog for incremental update");
        }
        
        const rootStr = rootRef.toString();

        let maxObjNum = pdfDoc.context.largestObjectNumber;
        if (sortedObjectNumbers.length > 0) {
            maxObjNum = Math.max(maxObjNum, sortedObjectNumbers[sortedObjectNumbers.length - 1]);
        }

        // Construct trailer manually to ensure all required fields are present and properly formatted
        // Prev points to the previous XRef table for backward chaining.
        // All fields separated by single spaces, dictionary wrapped in standard delimiters.
        let trailerString = `<< /Size ${maxObjNum + 1} /Root ${rootStr} /Prev ${prevXrefOffset}`;
        
        // Try to preserve ID if it exists in original trailer for consistency
        const originalTrailerInfo = this._extractTrailer(originalBuffer);
        if (originalTrailerInfo && originalTrailerInfo.rawID) {
            trailerString += ` /ID ${originalTrailerInfo.rawID}`;
        }
        
        // Include Info if it exists to maintain metadata tree
        if (originalTrailerInfo && originalTrailerInfo.rawInfo) {
            trailerString += ` /Info ${originalTrailerInfo.rawInfo}`;
        }
        
        trailerString += " >>";
        
        const trailerBuffer = Buffer.concat([
            Buffer.from("trailer\r\n"),
            Buffer.from(trailerString, "latin1"),
            Buffer.from(`\r\nstartxref\r\n${xrefOffset}\r\n%%EOF\r\n`)
        ]);
        incrementalPart.push(trailerBuffer);

        return Buffer.concat([originalBuffer, ...incrementalPart]);
    }

    /**
     * Append an XRef subsection to the table lines.
     * Each entry must be exactly 20 bytes long.
     * @private
     */
    _appendXrefSubsection(lines, start, count, offsets) {
        lines.push(`${start} ${count}\r\n`);
        for (let i = 0; i < count; i++) {
            const offset = offsets[start + i];
            // PDF 32000-1:2008, 7.5.4 Cross-Reference Table:
            // "Each entry shall be 20 bytes long, including EOL."
            // Format: 10-digit offset (10) + space (1) + 5-digit gen (5) + space (1) + 'n' (1) + space (1) + LF (1) = 20
            // OR: 10-digit offset (10) + space (1) + 5-digit gen (5) + space (1) + 'n' (1) + 2-char EOL (2) = 20
            // We'll use the latter with standard \r\n (CRLF).
            lines.push(offset.toString().padStart(10, "0") + " 00000 n\r\n");
        }
    }

    /**
     * Find the offset of the most recent XRef table in the buffer.
     * @private
     */
    _findLastXrefOffset(buffer) {
        const lastEOF = buffer.lastIndexOf("%%EOF");
        if (lastEOF === -1) throw new StructureError("Invalid PDF: %%EOF not found");
        
        const beforeEOF = buffer.lastIndexOf("startxref", lastEOF);
        if (beforeEOF === -1) throw new StructureError("Invalid PDF: startxref not found");
        
        const offsetLine = buffer.slice(beforeEOF + 9, lastEOF).toString().trim();
        return parseInt(offsetLine, 10);
    }

    /**
     * Extract trailer info from the last part of a PDF buffer.
     * @private
     */
    _extractTrailer(buffer) {
        const trailerIndex = buffer.lastIndexOf("trailer");
        if (trailerIndex === -1) return null;
        
        const startxrefIndex = buffer.indexOf("startxref", trailerIndex);
        if (startxrefIndex === -1) return null;
        
        const trailerPart = buffer.slice(trailerIndex + 7, startxrefIndex).toString("latin1");
        
        // Try to extract ID raw string (as it appears in PDF: /ID [ <...> <...> ])
        const idMatch = trailerPart.match(/\/ID\s*(\[\s*<[0-9a-fA-F]+>\s*<[0-9a-fA-F]+>\s*\])/);
        const result = {};
        if (idMatch) {
            result.rawID = idMatch[1];
        }

        const infoMatch = trailerPart.match(/\/Info\s+(\d+\s+\d+\s+R)/);
        if (infoMatch) {
            result.rawInfo = infoMatch[1];
        }
        
        return result;
    }
}
