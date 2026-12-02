import { PDFName, PDFDict } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError } from "../utils/Errors.js";

/**
 * Resolve the PDF Catalog root PDFRef from a pdf-lib PDFDocument.
 * In pdf-lib, PDFCatalog does not expose `.ref`; the root reference lives
 * on `pdfDoc.context.trailerInfo.Root`.
 */
export function resolveCatalogRef(pdfDoc) {
  if (pdfDoc?.context?.trailerInfo?.Root) {
    return pdfDoc.context.trailerInfo.Root;
  }
  if (pdfDoc?.catalog?.ref) {
    return pdfDoc.catalog.ref;
  }
  let rootRef = null;
  pdfDoc?.context?.enumerateIndirectObjects().forEach(([ref, obj]) => {
    if (obj instanceof PDFDict && obj.get(PDFName.of("Type")) === PDFName.of("Catalog")) {
      rootRef = ref;
    }
  });
  return rootRef;
}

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
    this.logger.trace(
      `[PdfIncrementalUpdater] Saving incremental update with ${modifiedRefs.length} initial refs`,
    );

    // 1. Get unique refs to serialize (remove duplicates and invalid refs)
    const allRefs = [...modifiedRefs];

    // Ensure all new objects (those added during this session) are included
    pdfDoc.context.enumerateIndirectObjects().forEach(([ref]) => {
      if (ref.objectNumber > originalLargestObjNum) {
        allRefs.push(ref);
      }
    });

    const seenObjNums = new Set();
    const uniqueRefs = [];
    for (const ref of allRefs) {
      if (ref && typeof ref.objectNumber === "number" && !seenObjNums.has(ref.objectNumber)) {
        seenObjNums.add(ref.objectNumber);
        uniqueRefs.push(ref);
      }
    }
    uniqueRefs.sort((a, b) => a.objectNumber - b.objectNumber);

    this.logger.trace(`[PdfIncrementalUpdater] Serializing ${uniqueRefs.length} unique objects`);

    // 2. Serialize modified objects
    const incrementalPart = [];
    const objectEntries = {};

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

      const genNum = typeof ref.generationNumber === "number" ? ref.generationNumber : 0;
      const objHeader = Buffer.from(`${ref.objectNumber} ${genNum} obj\n`);
      const objFooter = Buffer.from("\nendobj\n");

      const objBytes = new Uint8Array(obj.sizeInBytes());
      obj.copyBytesInto(objBytes, 0);

      objectEntries[ref.objectNumber] = { offset: currentOffset, generation: genNum };
      incrementalPart.push(objHeader);
      incrementalPart.push(Buffer.from(objBytes));
      incrementalPart.push(objFooter);

      currentOffset += objHeader.length + objBytes.length + objFooter.length;
    }

    // 3. Create incremental XRef table
    const sortedObjectNumbers = Object.keys(objectEntries)
      .map(Number)
      .sort((a, b) => a - b);

    // Ensure xref starts on a clean line with standard CRLF.
    // The xrefOffset MUST point exactly to the 'x' character in 'xref'.
    const xrefHeader = "\r\nxref\r\n";
    const xrefLineStart = xrefHeader.indexOf("xref");
    const xrefOffset = currentOffset + xrefLineStart;
    const xrefLines = [xrefHeader];

    if (sortedObjectNumbers.length > 0) {
      let start = sortedObjectNumbers[0];
      let count = 1;
      for (let i = 1; i < sortedObjectNumbers.length; i++) {
        if (sortedObjectNumbers[i] === start + count) {
          count++;
        } else {
          this._appendXrefSubsection(xrefLines, start, count, objectEntries);
          start = sortedObjectNumbers[i];
          count = 1;
        }
      }
      this._appendXrefSubsection(xrefLines, start, count, objectEntries);
    }

    const xrefBuffer = Buffer.from(xrefLines.join(""), "latin1");
    incrementalPart.push(xrefBuffer);

    // 4. Create new trailer
    const prevXrefOffset = this._findLastXrefOffset(originalBuffer);

    const rootRef = resolveCatalogRef(pdfDoc);
    if (!rootRef) {
      throw new StructureError("Could not find PDF Root catalog for incremental update");
    }

    const rootStr = rootRef.toString();

    let maxObjNum = pdfDoc.context.largestObjectNumber;
    if (sortedObjectNumbers.length > 0) {
      maxObjNum = Math.max(maxObjNum, sortedObjectNumbers[sortedObjectNumbers.length - 1]);
    }

    // Construct trailer preserving /ID, /Info, and /Encrypt from pdfDoc.context.trailerInfo
    let trailerString = `<< /Size ${maxObjNum + 1} /Root ${rootStr} /Prev ${prevXrefOffset}`;

    const trailerInfo = pdfDoc.context.trailerInfo;
    if (trailerInfo) {
      if (trailerInfo.ID) {
        trailerString += ` /ID ${trailerInfo.ID.toString()}`;
      }
      if (trailerInfo.Info) {
        trailerString += ` /Info ${trailerInfo.Info.toString()}`;
      }
      if (trailerInfo.Encrypt) {
        trailerString += ` /Encrypt ${trailerInfo.Encrypt.toString()}`;
      }
    } else if (pdfDoc.context.trailer) {
      const id = pdfDoc.context.trailer.get(PDFName.of("ID"));
      if (id) trailerString += ` /ID ${id.toString()}`;
      const info = pdfDoc.context.trailer.get(PDFName.of("Info"));
      if (info) trailerString += ` /Info ${info.toString()}`;
      const encrypt = pdfDoc.context.trailer.get(PDFName.of("Encrypt"));
      if (encrypt) trailerString += ` /Encrypt ${encrypt.toString()}`;
    }

    trailerString += " >>";

    const trailerBuffer = Buffer.concat([
      Buffer.from("trailer\r\n"),
      Buffer.from(trailerString, "latin1"),
      Buffer.from(`\r\nstartxref\r\n${xrefOffset}\r\n%%EOF\r\n`),
    ]);
    incrementalPart.push(trailerBuffer);

    return Buffer.concat([originalBuffer, ...incrementalPart]);
  }

  /**
   * Append an XRef subsection to the table lines.
   * Each entry must be exactly 20 bytes long.
   * @private
   */
  _appendXrefSubsection(lines, start, count, entries) {
    lines.push(`${start} ${count}\r\n`);
    for (let i = 0; i < count; i++) {
      const entry = entries[start + i];
      const offset = typeof entry === "number" ? entry : entry.offset;
      const generation = typeof entry === "number" ? 0 : entry.generation || 0;
      // PDF 32000-1:2008, 7.5.4 Cross-Reference Table:
      // 10-digit offset (10) + space (1) + 5-digit gen (5) + space (1) + 'n' (1) + CRLF (2) = 20
      lines.push(
        `${offset.toString().padStart(10, "0")} ${generation.toString().padStart(5, "0")} n\r\n`,
      );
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

    const offsetLine = buffer
      .subarray(beforeEOF + 9, lastEOF)
      .toString("latin1")
      .trim();
    const offset = Number.parseInt(offsetLine, 10);
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw new StructureError(`Invalid PDF: malformed startxref offset "${offsetLine}"`);
    }
    return offset;
  }
}
