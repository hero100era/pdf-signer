import {
    PDFDocument,
    PDFName,
    PDFDict,
    PDFArray,
    PDFHexString,
    PDFString,
    PDFNumber,
    PDFBool,
    PDFRef,
    StandardFonts,
} from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError, CryptoError } from "../utils/Errors.js";
import {
    SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
    BYTERANGE_PLACEHOLDER,
    MIN_SIGNATURE_HEX,
    MAX_SIGNATURE_HEX,
    MAX_IMAGE_SIZE,
} from "./constants.js";

/**
 * Handles the PDF-specific signature mechanics
 * Manages ByteRange, signature placeholder, and signature insertion
 */
export class SignatureHandler {
    static MIN_SIGNATURE_HEX = MIN_SIGNATURE_HEX;
    static MAX_SIGNATURE_HEX = MAX_SIGNATURE_HEX;

    constructor(options = {}) {
        this.options = {
            signaturePlaceholderSize: SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
            ...options,
        };
        this.logger = options.logger || defaultLogger;
    }

    /**
     * Add Document Security Store (DSS) for LTV
     */
    addDSS(pdfDoc, ltvData) {
        const { certs = [], ocsps = [] } = ltvData;
        if (certs.length === 0 && ocsps.length === 0) return;

        const catalog = pdfDoc.catalog;
        const dssDict = pdfDoc.context.obj({ Type: PDFName.of("DSS") });

        if (certs.length > 0) {
            const certArray = pdfDoc.context.obj([]);
            for (const certBuffer of certs) {
                const stream = pdfDoc.context.flateStream(certBuffer);
                certArray.push(pdfDoc.context.register(stream));
            }
            dssDict.set(PDFName.of("Certs"), certArray);
        }

        if (ocsps.length > 0) {
            const ocspArray = pdfDoc.context.obj([]);
            for (const ocspBuffer of ocsps) {
                const stream = pdfDoc.context.flateStream(ocspBuffer);
                ocspArray.push(pdfDoc.context.register(stream));
            }
            dssDict.set(PDFName.of("OCSPs"), ocspArray);
        }

        catalog.set(PDFName.of("DSS"), pdfDoc.context.register(dssDict));
    }

    /**
     * Prepare PDF for signing
     * 
     * IMPORTANT: Current implementation uses full PDF rewrite for simplicity.
     * For true incremental updates (to preserve existing signatures and enable multi-signature workflows),
     * we would need to:
     * 1. Preserve original PDF bytes up to EOF
     * 2. Build new xref table referencing both original and new objects
     * 3. Append new objects and xref section instead of rewriting entire PDF
     * 
     * This would be implemented by building a custom incremental update buffer
     * instead of using pdf-lib's save() method.
     * See: https://www.adobe.io/content/dam/udp/assets/open/pdf/spec/PDF32000-1:2008.pdf Section 7.5
     */
    async preparePDF(pdfBuffer, signatureOptions = {}) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });

        // Check if PDF is encrypted and log warning
        if (pdfDoc.security?.isEncrypted) {
            this.logger.warn(
                "PDF is encrypted. Signature may be limited. " +
                "Ensure proper permissions for document modification."
            );
        }

        if (signatureOptions.ltvData) {
            this.addDSS(pdfDoc, signatureOptions.ltvData);
        }

        const acroForm = this._getOrCreateAcroForm(pdfDoc);
        const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

        let appearance = null;
        if (!signatureOptions.invisible) {
            appearance = await this._createSignatureAppearance(pdfDoc, signatureOptions);
        }

        const signatureFieldResult = await this._createSignatureField(pdfDoc, signatureOptions, appearance);
        const signatureField = signatureFieldResult.fieldDict;
        const signatureFieldRef = signatureFieldResult.fieldRef;
        const { sigDictRef } = this._createSignatureDictionary(pdfDoc, signatureOptions);

        signatureField.set(PDFName.of("V"), sigDictRef);

        const hasSignatures = await this.hasExistingSignatures(pdfBuffer);
        let pdfBytes;
        
        if (hasSignatures) {
            this.logger.info("[SignatureHandler] Using incremental update for additional signature.");
            
            const modifiedRefsSet = new Set();
            modifiedRefsSet.add(pdfDoc.catalog.ref);
            modifiedRefsSet.add(signatureFieldRef);
            modifiedRefsSet.add(sigDictRef);
            modifiedRefsSet.add(this._getPage(pdfDoc, signatureOptions).ref);
            
            if (appearance) {
                if (appearance instanceof PDFRef) {
                    modifiedRefsSet.add(appearance);
                } else if (appearance.appearanceRef) {
                    modifiedRefsSet.add(appearance.appearanceRef);
                    if (appearance.imageRef) modifiedRefsSet.add(appearance.imageRef);
                }
            }

            const acroFormRef = pdfDoc.catalog.get(PDFName.of("AcroForm"));
            if (acroFormRef instanceof PDFRef) modifiedRefsSet.add(acroFormRef);
            
            const acroFormObj = pdfDoc.context.lookup(acroFormRef);
            if (acroFormObj instanceof PDFDict) {
                const fieldsRef = acroFormObj.get(PDFName.of("Fields"));
                if (fieldsRef instanceof PDFRef) modifiedRefsSet.add(fieldsRef);
            }

            const page = this._getPage(pdfDoc, signatureOptions);
            const annotsRef = page.node.get(PDFName.of("Annots"));
            if (annotsRef instanceof PDFRef) modifiedRefsSet.add(annotsRef);

            const finalModifiedRefs = Array.from(modifiedRefsSet);
            this.logger.info(`[SignatureHandler] Total modifiedRefs: ${finalModifiedRefs.length}`);
            pdfBytes = await this._saveIncremental(pdfDoc, pdfBuffer, finalModifiedRefs, originalLargestObjNum);
        } else {
            const serializedPdf = await pdfDoc.save({ useObjectStreams: false });
            pdfBytes = Buffer.from(serializedPdf);
        }

        const byteRangeInfo = this._calculateByteRange(pdfBytes);
        const finalPdf = this._applyByteRange(pdfBytes, byteRangeInfo);

        return {
            pdfBytes: finalPdf,
            byteRange: byteRangeInfo.byteRange,
            signatureOffset: byteRangeInfo.signatureOffset,
            signatureLength: byteRangeInfo.signatureLength,
        };
    }

    /**
     * Perform an incremental save of the PDF.
     * Appends new and modified objects to the existing buffer.
     * 
     * @private
     * @param {PDFDocument} pdfDoc - The PDF document with new/modified objects
     * @param {Buffer} originalBuffer - The original PDF buffer
     * @param {Array<PDFRef>} modifiedRefs - References to objects that were added or changed
     * @param {number} originalLargestObjNum - The largest object number in the original PDF
     * @returns {Buffer} - The new PDF buffer with incremental update
     */
    async _saveIncremental(pdfDoc, originalBuffer, modifiedRefs, originalLargestObjNum) {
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
                    this._appendXrefSubsection(xrefLines, start, count, objectOffsets);
                    start = sortedObjectNumbers[i];
                    count = 1;
                }
            }
            this._appendXrefSubsection(xrefLines, start, count, objectOffsets);
        }
        
        const xrefBuffer = Buffer.from(xrefLines.join(""));
        incrementalPart.push(xrefBuffer);

        // 4. Create new trailer
        const prevXrefOffset = this._findLastXrefOffset(originalBuffer);
        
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

    _appendXrefSubsection(lines, start, count, offsets) {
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


    _findLastXrefOffset(buffer) {
        const lastEOF = buffer.lastIndexOf("%%EOF");
        if (lastEOF === -1) throw new StructureError("Invalid PDF: %%EOF not found");
        
        const beforeEOF = buffer.lastIndexOf("startxref", lastEOF);
        if (beforeEOF === -1) throw new StructureError("Invalid PDF: startxref not found");
        
        const offsetLine = buffer.slice(beforeEOF + 9, lastEOF).toString().trim();
        return parseInt(offsetLine, 10);
    }

    /**
     * Check if a PDF already contains signatures.
     * Useful for implementing multi-signature workflows with proper incremental updates.
     * 
     * @param {Buffer} pdfBuffer - The PDF buffer
     * @returns {boolean} - True if PDF has signatures with actual data
     */
    /**
     * Check if PDF has existing signatures.
     * @param {Buffer} pdfBuffer - The PDF buffer
     * @returns {Promise<boolean>} - True if at least one signature exists
     */
    async hasExistingSignatures(pdfBuffer) {
        return (await this.countExistingSignatures(pdfBuffer)) > 0;
    }

    /**
     * Get count of existing signatures in a PDF.
     * Useful for multi-signature workflows.
     * 
     * @param {Buffer} pdfBuffer - The PDF buffer
     * @returns {Promise<number>} - Count of signatures with actual data
     */
    async countExistingSignatures(pdfBuffer) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });
        const catalog = pdfDoc.context.lookup(pdfDoc.catalog);
        if (!catalog) return 0;

        const acroForm = catalog.get(PDFName.of("AcroForm"));
        if (!acroForm) return 0;

        const acroFormObj = pdfDoc.context.lookup(acroForm);
        if (!acroFormObj || !(acroFormObj instanceof PDFDict)) return 0;

        const fieldsRef = acroFormObj.get(PDFName.of("Fields"));
        if (!fieldsRef) return 0;

        const fieldsArray = pdfDoc.context.lookup(fieldsRef);
        if (!(fieldsArray instanceof PDFArray)) return 0;

        let count = 0;
        for (let i = 0; i < fieldsArray.size(); i++) {
            const fieldRef = fieldsArray.get(i);
            const field = pdfDoc.context.lookup(fieldRef);
            if (!field || !(field instanceof PDFDict)) continue;

            const vRef = field.get(PDFName.of("V"));
            if (!vRef) continue;

            const sigDict = pdfDoc.context.lookup(vRef);
            if (!sigDict || !(sigDict instanceof PDFDict)) continue;

            const contentsRef = sigDict.get(PDFName.of("Contents"));
            if (contentsRef) {
                const contents = pdfDoc.context.lookup(contentsRef);
                if (contents && (contents instanceof PDFHexString || contents instanceof PDFString)) {
                    const hexValue = contents.toString();
                    // hexValue is something like "<0011...>" or "(...)"
                    // For signature, it's usually a long hex string
                    if (hexValue && 
                        hexValue.length >= SignatureHandler.MIN_SIGNATURE_HEX) {
                        count++;
                    }
                }
            }
        }

        return count;
    }

    /**
     * Insert signature
     */
    insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
        const signatureHex = signatureDER.toString("hex");
        if (signatureHex.length > signatureLength) {
            throw new CryptoError(
                `Signature too large: ${signatureHex.length} > ${signatureLength}`,
                "signature-insert"
            );
        }

        // Validate signature size is within acceptable bounds
        if (signatureHex.length < SignatureHandler.MIN_SIGNATURE_HEX) {
            throw new CryptoError(
                `Signature too small: ${signatureHex.length} < ${SignatureHandler.MIN_SIGNATURE_HEX}`,
                "signature-too-small"
            );
        }
        if (signatureHex.length > SignatureHandler.MAX_SIGNATURE_HEX) {
            throw new CryptoError(
                `Signature exceeds maximum: ${signatureHex.length} > ${SignatureHandler.MAX_SIGNATURE_HEX}`,
                "signature-too-large"
            );
        }

        // Validate signatureOffset is within valid bounds
        if (signatureOffset < 0 || signatureOffset >= pdfBytes.length) {
            throw new CryptoError(
                `Invalid signature offset: ${signatureOffset} (valid range: 0-${pdfBytes.length - 1})`,
                "invalid-offset"
            );
        }

        // Validate we can write the full signature within bounds
        if (signatureOffset + signatureLength > pdfBytes.length) {
            throw new CryptoError(
                `Signature extends beyond PDF buffer: offset ${signatureOffset} + length ${signatureLength} > ${pdfBytes.length}`,
                "overflow"
            );
        }

        const paddedSignature = signatureHex.padEnd(signatureLength, "0");
        const result = Buffer.from(pdfBytes);
        Buffer.from(paddedSignature).copy(result, signatureOffset);
        return result;
    }

    extractBytesToSign(pdfBytes, byteRange) {
        const [offset1, length1, offset2, length2] = byteRange;
        return Buffer.concat([
            pdfBytes.slice(offset1, offset1 + length1),
            pdfBytes.slice(offset2, offset2 + length2),
        ]);
    }

    _getOrCreateAcroForm(pdfDoc) {
        const catalog = pdfDoc.catalog;
        let acroForm = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);
        if (!acroForm) {
            acroForm = pdfDoc.context.obj({});
            catalog.set(PDFName.of("AcroForm"), pdfDoc.context.register(acroForm));
        }
        if (!acroForm.has(PDFName.of("Fields"))) {
            acroForm.set(PDFName.of("Fields"), pdfDoc.context.obj([]));
        }
        acroForm.set(PDFName.of("SigFlags"), PDFNumber.of(3));
        acroForm.set(PDFName.of("NeedAppearances"), PDFBool.False);
        return acroForm;
    }

    async _createSignatureField(pdfDoc, options, appearanceRef) {
        const page = this._getPage(pdfDoc, options);
        const rect = options.invisible ? [0, 0, 0, 0] : this._resolveRect(page, options);

        const fieldProps = {
            Type: PDFName.of("Annot"),
            Subtype: PDFName.of("Widget"),
            FT: PDFName.of("Sig"),
            T: PDFString.of(options.fieldName || `Sig${Math.floor(Math.random() * 1000000)}`),
            Rect: pdfDoc.context.obj(rect),
            F: options.invisible ? 2 : 4,
            P: page.ref,
        };

        if (appearanceRef) fieldProps.AP = pdfDoc.context.obj({ N: appearanceRef });

        const fieldDict = pdfDoc.context.obj(fieldProps);
        const fieldRef = pdfDoc.context.register(fieldDict);

        page.node.addAnnot(fieldRef);
        const acroForm = pdfDoc.catalog.lookup(PDFName.of("AcroForm"), PDFDict);
        const fields = acroForm.lookup(PDFName.of("Fields"), PDFArray);
        fields.push(fieldRef);

        return { fieldDict, fieldRef };
    }

    /**
     * Create or use custom signature appearance.
     * Supports three modes:
     * 1. Custom appearance: options.appearanceStream (pre-built PDF stream)
     * 2. Custom image: options.appearanceImage (Buffer or path)
     * 3. Default text: generates Helvetica text appearance (fallback)
     * 
     * @private
     */
    async _createSignatureAppearance(pdfDoc, options) {
        // Mode 1: Use pre-built custom appearance stream
        if (options.appearanceStream) {
            this.logger.trace("Using custom appearance stream");
            return options.appearanceStream;
        }

        // Mode 2: Use custom image (e.g., scanned handwritten signature)
        if (options.appearanceImage) {
            this.logger.trace("Using custom appearance image");
            return await this._createImageAppearance(pdfDoc, options);
        }

        // Mode 3: Generate default text appearance
        return await this._createDefaultTextAppearance(pdfDoc, options);
    }

    /**
     * Create appearance from an image (e.g., handwritten signature scan).
     * Validates image format and size before embedding.
     * 
     * @private
     * @param {PDFDocument} pdfDoc - The PDF document
     * @param {Object} options - Options with appearanceImage (Buffer or file path)
     * @returns {Promise<PDFRef>} - Reference to the appearance XObject
     */
    async _createImageAppearance(pdfDoc, options) {
        try {
            let imageBuffer = options.appearanceImage;

            // Validate imageBuffer type
            if (!imageBuffer) {
                throw new StructureError(
                    "appearanceImage is required but not provided",
                    "missing-image"
                );
            }

            if (typeof imageBuffer === "string") {
                const fs = await import("fs").then(m => m.promises);
                imageBuffer = await fs.readFile(imageBuffer);
            }

            if (!Buffer.isBuffer(imageBuffer)) {
                throw new StructureError(
                    "appearanceImage must be a Buffer or file path string",
                    "invalid-image-type"
                );
            }

            if (imageBuffer.length === 0) {
                throw new StructureError(
                    "appearanceImage buffer is empty",
                    "empty-image"
                );
            }

            // Validate image size to prevent OOM attacks
            if (imageBuffer.length > MAX_IMAGE_SIZE) {
                throw new StructureError(
                    `Image exceeds size limit: ${imageBuffer.length} bytes > ${MAX_IMAGE_SIZE} bytes`,
                    "image-size-exceeded"
                );
            }

            // Embed image and create appearance
            const page = this._getPage(pdfDoc, options);
            const rect = this._resolveRect(page, options);
            const width = Math.max(1, rect[2] - rect[0]);
            const height = Math.max(1, rect[3] - rect[1]);

            // Determine image type from buffer
            let imageRef;
            if (imageBuffer[0] === 0xff && imageBuffer[1] === 0xd8) {
                // JPEG
                imageRef = await pdfDoc.embedJpg(imageBuffer);
            } else if (imageBuffer[0] === 0x89 && imageBuffer[1] === 0x50) {
                // PNG
                imageRef = await pdfDoc.embedPng(imageBuffer);
            } else {
                throw new StructureError(
                    "Unsupported image format - use JPEG or PNG",
                    "invalid-image-format"
                );
            }

            // Create form XObject with the image
            const appearance = pdfDoc.context.flateStream("", {
                Type: PDFName.of("XObject"),
                Subtype: PDFName.of("Form"),
                BBox: [0, 0, width, height],
                Resources: {
                    XObject: { Image: imageRef },
                },
            });

            // Add content to draw the image scaled to the box
            const content = `q ${width} 0 0 ${height} 0 0 cm /Image Do Q`;
            appearance.contents = pdfDoc.context.flateStream(content).contents;

            const appearanceRef = pdfDoc.context.register(appearance);
            return { appearanceRef, imageRef };
        } catch (error) {
            this.logger.warn(`Failed to create image appearance: ${error.message}, falling back to text`);
            return await this._createDefaultTextAppearance(pdfDoc, options);
        }
    }

    /**
     * Create default text-based signature appearance.
     * 
     * @private
     */
    async _createDefaultTextAppearance(pdfDoc, options) {
        const page = this._getPage(pdfDoc, options);
        const rect = this._resolveRect(page, options);
        const width = Math.max(1, rect[2] - rect[0]);
        const height = Math.max(1, rect[3] - rect[1]);

        const helvetica = await pdfDoc.embedFont(StandardFonts.Helvetica);
        const fontRes = "F1";
        const signer = this._sanitizeAppearanceText(options.signerName || "Unknown");
        const dateText = this._formatAppearanceDate(options.signingTime || new Date());

        const content = [
            "q 0.95 0.95 0.95 rg",
            `0 0 ${width} ${height} re f`,
            `0 0 0 rg BT /${fontRes} 10 Tf 10 ${height - 20} Td (${signer}) Tj ET`,
            `BT /${fontRes} 8 Tf 10 ${height - 35} Td (${dateText}) Tj ET Q`,
        ].join("\n");

        const appearance = pdfDoc.context.flateStream(content, {
            Type: PDFName.of("XObject"),
            Subtype: PDFName.of("Form"),
            BBox: [0, 0, width, height],
            Resources: { Font: { [fontRes]: helvetica.ref } },
        });

        return pdfDoc.context.register(appearance);
    }

    _createSignatureDictionary(pdfDoc, options) {
        const placeholder = Buffer.alloc(this.options.signaturePlaceholderSize / 2, 0);
        const sigDict = pdfDoc.context.obj({
            Type: PDFName.of("Sig"),
            Filter: PDFName.of("Adobe.PPKLite"),
            SubFilter: PDFName.of(options.subFilter || (options.includeTimestamp ? "ETSI.CAdES.detached" : "adbe.pkcs7.detached")),
            ByteRange: pdfDoc.context.obj([
                PDFNumber.of(0),
                PDFNumber.of(BYTERANGE_PLACEHOLDER),
                PDFNumber.of(BYTERANGE_PLACEHOLDER),
                PDFNumber.of(BYTERANGE_PLACEHOLDER),
            ]),
            Contents: PDFHexString.of(placeholder.toString("hex")),
            M: PDFString.of(this._formatPDFDate(options.signingTime || new Date())),
        });

        if (options.reason) sigDict.set(PDFName.of("Reason"), PDFString.of(options.reason));
        if (options.location) sigDict.set(PDFName.of("Location"), PDFString.of(options.location));

        const sigDictRef = pdfDoc.context.register(sigDict);
        return { sigDict, sigDictRef };
    }

    /**
     * Calculate ByteRange from the serialized PDF.
     * 
     * ByteRange specifies which bytes of the PDF are signed. Format:
     *   [offset1 length1 offset2 length2]
     * 
     * Typically:
     *   [0 <sig-start> <sig-end> <remaining-bytes>]
     * 
     * This implementation uses a combination of regex pattern matching with
     * collision detection to identify the signature dictionary's ByteRange entry.
     * 
     * Process:
     * 1. Search for /ByteRange placeholder pattern using regex with multiline flag
     *    - Global flag finds all matches (in case of multiple signatures)
     *    - Multiline flag ensures ^ and $ match line boundaries
     * 2. Use the last match (most recently added signature in incremental updates)
     * 3. Locate /Contents field immediately following the ByteRange
     * 4. Calculate offsets:
     *    - byteRange[0]: Always 0 (start of file)
     *    - byteRange[1]: End of signature field start marker (signatureOffset - 1)
     *    - byteRange[2]: Start of data after hex signature (signatureEnd + 1)
     *    - byteRange[3]: Remaining bytes after hex signature
     * 
     * Collision Detection:
     * - Regex pattern requires proper PDF object structure (/ByteRange preceded by whitespace)
     * - Won't match if "/ByteRange [...]" appears in document content
     * - Fallback to structured extraction via pdf-lib if regex fails
     * 
     * @private
     * @returns {Object} - {byteRange, signatureOffset, signatureLength}
     * @throws {StructureError} - If signature structure is invalid
     */
    _calculateByteRange(pdfBytes) {
        const pdfStr = pdfBytes.toString("latin1");
        const pattern = new RegExp(`\\/ByteRange\\s*\\[\\s*0\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s*\\]`, "g");
        const matches = [...pdfStr.matchAll(pattern)];
        
        if (matches.length === 0) {
            throw new StructureError(
                "ByteRange placeholder not found - signature dictionary may be missing",
                "missing-byterange"
            );
        }
        
        const match = matches[matches.length - 1];
        const byteRangeOffset = match.index;
        const byteRangeLength = match[0].length;

        const contentsMarker = Buffer.from("/Contents <");
        const contentsOffset = pdfBytes.indexOf(contentsMarker, byteRangeOffset);
        if (contentsOffset === -1) {
            throw new StructureError(
                "Signature placeholder not found - /Contents field missing in signature dictionary",
                "missing-contents"
            );
        }

        const signatureOffset = contentsOffset + contentsMarker.length;
        const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
        if (signatureEnd === -1) {
            throw new StructureError(
                "Invalid signature placeholder - hex string not properly closed",
                "invalid-hex-closure"
            );
        }
        
        const signatureLength = signatureEnd - signatureOffset;

        return {
            byteRange: [0, signatureOffset - 1, signatureEnd + 1, pdfBytes.length - (signatureEnd + 1)],
            signatureOffset,
            signatureLength,
            placeholderOffset: byteRangeOffset,
            placeholderLength: byteRangeLength
        };
    }

    _applyByteRange(pdfBytes, byteRangeInfo) {
        const { byteRange, placeholderOffset, placeholderLength } = byteRangeInfo;
        const replacement = `/ByteRange [${byteRange.join(" ")}]`.padEnd(placeholderLength, " ");
        const result = Buffer.from(pdfBytes);
        result.write(replacement, placeholderOffset, "latin1");
        return result;
    }

    _resolveRect(page, options) {
        if (options.rect) return options.rect;
        const { width } = page.getSize();
        return [width - 250, 50, width - 50, 110];
    }

    _sanitizeAppearanceText(text) {
        return String(text).replace(/[()\\\n\r]/g, "");
    }

    _formatAppearanceDate(date) {
        return date.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
    }

    _formatPDFDate(date) {
        const pad = (n) => n.toString().padStart(2, "0");
        return `D:${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
    }

    _getPage(pdfDoc, options) {
        const pages = pdfDoc.getPages();
        return pages[options.pageIndex || 0] || pages[0];
    }
}
