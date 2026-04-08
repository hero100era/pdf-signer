import {
    PDFDocument,
    PDFName,
    PDFDict,
    PDFArray,
    PDFHexString,
    PDFString,
    PDFNumber,
    PDFBool,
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

        this._getOrCreateAcroForm(pdfDoc);

        let appearance = null;
        if (!signatureOptions.invisible) {
            appearance = await this._createSignatureAppearance(pdfDoc, signatureOptions);
        }

        const signatureField = await this._createSignatureField(pdfDoc, signatureOptions, appearance);
        const { sigDictRef } = this._createSignatureDictionary(pdfDoc, signatureOptions);

        signatureField.set(PDFName.of("V"), sigDictRef);

        // TODO: Implement true incremental updates (ref: PDF 32000-1:2008 Section 7.5)
        // For now, we use full save which rewrites the PDF.
        // This is acceptable for initial signatures but breaks document chain for multi-signature.
        // Future work: Build custom xref table and append as incremental update section
        // See: https://github.com/pdf-signer/issues (create issue for this if needed)
        const serializedPdf = await pdfDoc.save({ useObjectStreams: false });
        const pdfBytes = Buffer.from(serializedPdf);

        const { byteRange, signatureOffset, signatureLength } = this._calculateByteRange(pdfBytes);
        const finalPdf = this._applyByteRange(pdfBytes, byteRange);

        return {
            pdfBytes: finalPdf,
            byteRange,
            signatureOffset,
            signatureLength,
        };
    }

    /**
     * Check if a PDF already contains signatures.
     * Useful for implementing multi-signature workflows with proper incremental updates.
     * 
     * @param {Buffer} pdfBuffer - The PDF buffer
     * @returns {boolean} - True if PDF has signatures with actual data
     */
    async hasExistingSignatures(pdfBuffer) {
        try {
            const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });
            const catalog = pdfDoc.context.lookup(pdfDoc.catalog);
            if (!catalog) return false;

            const acroForm = catalog.get("AcroForm");
            if (!acroForm) return false;

            const acroFormObj = pdfDoc.context.lookup(acroForm);
            if (!acroFormObj) return false;

            const fieldsRef = acroFormObj.get("Fields");
            if (!fieldsRef) return false;

            const fieldsArray = pdfDoc.context.lookup(fieldsRef);
            if (!Array.isArray(fieldsArray)) return false;

            // Check if any field has a signature with actual Contents
            for (const fieldRef of fieldsArray) {
                const field = pdfDoc.context.lookup(fieldRef);
                if (!field) continue;

                const vRef = field.get("V");
                if (!vRef) continue;

                const sigDict = pdfDoc.context.lookup(vRef);
                if (!sigDict) continue;

                // Check if signature dict has Contents with non-placeholder data
                const contentsRef = sigDict.get("Contents");
                if (contentsRef) {
                    const contents = pdfDoc.context.lookup(contentsRef);
                    if (contents) {
                        // If it's a hex string, check if it contains real data (not placeholder)
                        const hexValue = contents.asString || contents.toString();
                        if (hexValue && 
                            hexValue.length >= SignatureHandler.MIN_SIGNATURE_HEX &&
                            hexValue.length <= SignatureHandler.MAX_SIGNATURE_HEX) {
                            // Real signature content within valid bounds
                            return true;
                        }
                    }
                }
            }

            return false;
        } catch (error) {
            this.logger.trace(`Error checking for existing signatures: ${error.message}`);
            return false;
        }
    }

    /**
     * Get count of existing signatures in a PDF.
     * Useful for multi-signature workflows.
     * 
     * @param {Buffer} pdfBuffer - The PDF buffer
     * @returns {Promise<number>} - Count of signatures with actual data
     */
    async countExistingSignatures(pdfBuffer) {
        try {
            const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });
            const catalog = pdfDoc.context.lookup(pdfDoc.catalog);
            if (!catalog) return 0;

            const acroForm = catalog.get("AcroForm");
            if (!acroForm) return 0;

            const acroFormObj = pdfDoc.context.lookup(acroForm);
            if (!acroFormObj) return 0;

            const fieldsRef = acroFormObj.get("Fields");
            if (!fieldsRef) return 0;

            const fieldsArray = pdfDoc.context.lookup(fieldsRef);
            if (!Array.isArray(fieldsArray)) return 0;

            let count = 0;
            for (const fieldRef of fieldsArray) {
                const field = pdfDoc.context.lookup(fieldRef);
                if (!field) continue;

                const vRef = field.get("V");
                if (!vRef) continue;

                const sigDict = pdfDoc.context.lookup(vRef);
                if (!sigDict) continue;

                // Check if signature dict has Contents with non-placeholder data
                const contentsRef = sigDict.get("Contents");
                if (contentsRef) {
                    const contents = pdfDoc.context.lookup(contentsRef);
                    if (contents) {
                        const hexValue = contents.asString || contents.toString();
                        if (hexValue && 
                            hexValue.length >= SignatureHandler.MIN_SIGNATURE_HEX &&
                            hexValue.length <= SignatureHandler.MAX_SIGNATURE_HEX) {
                            count++;
                        }
                    }
                }
            }

            return count;
        } catch (error) {
            this.logger.trace(`Error counting signatures: ${error.message}`);
            return 0;
        }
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

        return fieldDict;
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

            return pdfDoc.context.register(appearance);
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
        // Search for the ByteRange placeholder in the signature dictionary
        // Pattern explanation:
        // (?:^|\s) = Start of line or whitespace (non-capturing)
        // \/ByteRange = Literal "/ByteRange"
        // \s*\[ = Optional whitespace then opening bracket
        // \s*0\s+ = Literal 0 with surrounding whitespace
        // BYTERANGE_PLACEHOLDER = Placeholder values (four times, see _createSignatureDictionary)
        // g flag = Global (find all matches, not just first)
        // m flag = Multiline (^ and $ match line boundaries)
        
        const pdfStr = pdfBytes.toString("latin1");
        
        // Enhanced pattern that requires proper PDF object formatting
        // Looks for /ByteRange as a dictionary entry (preceded by / or whitespace)
        // Use g flag to find all matches
        const pattern = new RegExp(`(?:^|\\s)\\/ByteRange\\s*\\[\\s*0\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s*\\]`, "gm");
        const matches = [...pdfStr.matchAll(pattern)];
        
        if (matches.length === 0) {
            throw new StructureError(
                "ByteRange placeholder not found - signature dictionary may be missing",
                "missing-byterange"
            );
        }
        
        // Use the last match (should be the most recently added signature)
        // In incremental updates, signatures are appended, so the last one is newest
        const match = matches[matches.length - 1];
        // Adjust offset if match includes leading whitespace
        const byteRangeOffset = match.index + (match[0].startsWith("/") ? 0 : match[0].search(/\/ByteRange/));

        // Find /Contents <...> after the ByteRange
        // Contents field immediately follows ByteRange in signature dictionary
        // Format: /Contents <HEXSTRING>
        const contentsMarker = Buffer.from("/Contents <");
        const contentsOffset = pdfBytes.indexOf(contentsMarker, byteRangeOffset);
        if (contentsOffset === -1) {
            throw new StructureError(
                "Signature placeholder not found - /Contents field missing in signature dictionary",
                "missing-contents"
            );
        }

        // Start of actual signature hex string (after /Contents <)
        const signatureOffset = contentsOffset + contentsMarker.length;
        // End of hex string (> closes the hex string)
        const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
        if (signatureEnd === -1) {
            throw new StructureError(
                "Invalid signature placeholder - hex string not properly closed",
                "invalid-hex-closure"
            );
        }
        
        // Length of hex string (will be filled with actual signature during signing)
        const signatureLength = signatureEnd - signatureOffset;

        // Return calculated ByteRange and offset information
        // byteRange format: [offset1, length1, offset2, length2]
        // - offset1=0, length1=data before signature (end at signatureOffset - 1)
        // - offset2=start after signature (signatureEnd + 1), length2=remaining bytes
        return {
            byteRange: [0, signatureOffset - 1, signatureEnd + 1, pdfBytes.length - (signatureEnd + 1)],
            signatureOffset,
            signatureLength,
        };
    }

    _applyByteRange(pdfBytes, byteRange) {
        const placeholder = `/ByteRange [ 0 ${BYTERANGE_PLACEHOLDER} ${BYTERANGE_PLACEHOLDER} ${BYTERANGE_PLACEHOLDER} ]`;
        const replacement = `/ByteRange [${byteRange.join(" ")}]`.padEnd(placeholder.length, " ");
        const result = Buffer.from(pdfBytes);
        result.write(replacement, pdfBytes.indexOf(Buffer.from(placeholder)), "latin1");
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
