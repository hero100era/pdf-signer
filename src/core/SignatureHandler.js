// src/core/SignatureHandler.js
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

/**
 * Handles the PDF-specific signature mechanics
 * Manages ByteRange, signature placeholder, and signature insertion
 */
export class SignatureHandler {
    constructor(options = {}) {
        this.options = {
            signaturePlaceholderSize: 32768, // 32KB - adjust based on cert chain size
            ...options,
        };
        this.logger = options.logger || defaultLogger;
    }

    /**
     * Add Document Security Store (DSS) for LTV
     * @param {PDFDocument} pdfDoc
     * @param {object} ltvData - { certs: Buffer[], ocsps: Buffer[] }
     */
    addDSS(pdfDoc, ltvData) {
        const { certs = [], ocsps = [] } = ltvData;

        if (certs.length === 0 && ocsps.length === 0) return;

        const catalog = pdfDoc.catalog;
        const dssDict = pdfDoc.context.obj({
            Type: PDFName.of("DSS"),
        });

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
     * Prepare PDF for signing by adding signature placeholder
     * @param {Buffer} pdfBuffer - Original PDF
     * @param {object} signatureOptions - Visual and metadata options
     * @returns {object} { pdfWithPlaceholder, byteRange, signatureOffset }
     */
    async preparePDF(pdfBuffer, signatureOptions = {}) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, {
            ignoreEncryption: true,
        });

        // Add DSS if provided
        if (signatureOptions.ltvData) {
            this.addDSS(pdfDoc, signatureOptions.ltvData);
        }

        // Get or create AcroForm
        const acroForm = this._getOrCreateAcroForm(pdfDoc);

        let appearance = null;
        if (!signatureOptions.invisible) {
            appearance = await this._createSignatureAppearance(
                pdfDoc,
                signatureOptions,
            );
        }

        // Create signature field
        const signatureField = await this._createSignatureField(
            pdfDoc,
            signatureOptions,
            appearance,
        );

        // Create signature dictionary
        const sigDict = this._createSignatureDictionary(
            pdfDoc,
            signatureOptions,
        );

        // Associate field with signature dict
        signatureField.set(PDFName.of("V"), sigDict);

        // Serialize PDF with placeholder
        const serializedPdf = await pdfDoc.save({ useObjectStreams: false });
        const pdfBytes = Buffer.from(serializedPdf);

        // Find and calculate ByteRange
        const { byteRange, signatureOffset, signatureLength } =
            this._calculateByteRange(pdfBytes);

        // Apply ByteRange
        const finalPdf = this._applyByteRange(pdfBytes, byteRange);

        return {
            pdfBytes: finalPdf,
            byteRange,
            signatureOffset,
            signatureLength,
        };
    }

    /**
     * Insert the actual signature into the PDF placeholder
     * @param {Buffer} pdfBytes - PDF with placeholder
     * @param {Buffer} signatureDER - DER-encoded CMS signature
     * @param {number} signatureOffset - Offset of signature placeholder
     * @param {number} signatureLength - Length of placeholder
     */
    insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
        const signatureHex = signatureDER.toString("hex");

        if (signatureHex.length > signatureLength) {
            throw new Error(
                `Signature too large: ${signatureHex.length} bytes, ` +
                `placeholder is ${signatureLength} bytes. ` +
                `Increase signaturePlaceholderSize.`,
            );
        }

        // Pad signature with zeros
        const paddedSignature = signatureHex.padEnd(signatureLength, "0");

        const result = Buffer.from(pdfBytes);
        const signatureBuffer = Buffer.from(paddedSignature);
        signatureBuffer.copy(result, signatureOffset);

        return result;
    }

    /**
     * Extract bytes to sign based on ByteRange
     * @param {Buffer} pdfBytes
     * @param {number[]} byteRange - [offset1, length1, offset2, length2]
     */
    extractBytesToSign(pdfBytes, byteRange) {
        const [offset1, length1, offset2, length2] = byteRange;

        const part1 = pdfBytes.slice(offset1, offset1 + length1);
        const part2 = pdfBytes.slice(offset2, offset2 + length2);

        return Buffer.concat([part1, part2]);
    }

    _getOrCreateAcroForm(pdfDoc) {
        const catalog = pdfDoc.catalog;
        let acroForm = catalog.lookupMaybe(PDFName.of("AcroForm"), PDFDict);

        if (!acroForm) {
            acroForm = pdfDoc.context.obj({});
            catalog.set(
                PDFName.of("AcroForm"),
                pdfDoc.context.register(acroForm),
            );
        }

        // Ensure Fields array exists
        if (!acroForm.has(PDFName.of("Fields"))) {
            acroForm.set(PDFName.of("Fields"), pdfDoc.context.obj([]));
        }

        // Set SigFlags to indicate signature exists (1 = signatures exist)
        acroForm.set(PDFName.of("SigFlags"), PDFNumber.of(1));
        acroForm.set(PDFName.of("NeedAppearances"), PDFBool.False);
        if (!acroForm.has(PDFName.of("DR"))) {
            acroForm.set(PDFName.of("DR"), pdfDoc.context.obj({}));
        }

        return acroForm;
    }

    async _createSignatureField(pdfDoc, options, appearanceRef) {
        const page = this._getPage(pdfDoc, options);

        // Signature field rectangle
        const rect = options.invisible
            ? [0, 0, 0, 0]
            : this._resolveRect(page, options);

        const fieldProps = {
            Type: PDFName.of("Annot"),
            Subtype: PDFName.of("Widget"),
            FT: PDFName.of("Sig"),
            T: PDFString.of(options.fieldName || "Signature1"),
            Rect: pdfDoc.context.obj(rect),
            F: options.invisible ? 2 : 132, // 2 = Hidden, 132 = Print + Locked
            P: page.ref,
        };

        if (appearanceRef) {
            fieldProps.AP = pdfDoc.context.obj({
                N: appearanceRef,
            });
            fieldProps.DA = PDFString.of("/Helvetica 10 Tf 0 g");
            fieldProps.MK = pdfDoc.context.obj({
                BC: [0.2, 0.2, 0.2],
                BG: [0.96, 0.97, 0.99],
            });
        }

        const fieldDict = pdfDoc.context.obj(fieldProps);

        const fieldRef = pdfDoc.context.register(fieldDict);

        // Add to page annotations if it's NOT invisible or if it's a Widget
        // Invisible signatures (no widget) should still be in AcroForm fields
        // but not in page annotations according to spec. 
        // However, many libraries add it anyway with F: 2.
        page.node.addAnnot(fieldRef);

        // Add to AcroForm fields
        const catalog = pdfDoc.catalog;
        const acroForm = catalog.lookup(PDFName.of("AcroForm"), PDFDict);
        const fields = acroForm.lookup(PDFName.of("Fields"), PDFArray);
        fields.push(fieldRef);

        return fieldDict;
    }

    async _createSignatureAppearance(pdfDoc, options) {
        const page = this._getPage(pdfDoc, options);
        const rect = this._resolveRect(page, options);
        const width = Math.max(1, rect[2] - rect[0]);
        const height = Math.max(1, rect[3] - rect[1]);

        const helvetica = await pdfDoc.embedFont(StandardFonts.Helvetica);
        const fontResourceName = "F1";
        const signer = this._sanitizeAppearanceText(
            options.signerName || "Unknown signer",
        );
        const reason = this._sanitizeAppearanceText(
            options.reason || "Document signing",
        );
        const dateText = this._sanitizeAppearanceText(
            this._formatAppearanceDate(options.signingTime || new Date()),
        );
        const location = this._sanitizeAppearanceText(options.location || "");

        const titleSize = 10;
        const bodySize = 8;
        const textX = 10;
        let cursorY = height - 16;

        const lines = [
            {
                text: "Digitally signed",
                size: titleSize,
            },
            {
                text: `By: ${signer}`,
                size: bodySize,
            },
            {
                text: `Reason: ${reason}`,
                size: bodySize,
            },
            {
                text: `Date: ${dateText}`,
                size: bodySize,
            },
        ];

        if (location) {
            lines.push({
                text: `Location: ${location}`,
                size: bodySize,
            });
        }

        const textOps = [];
        for (const line of lines) {
            const fittingText = this._fitTextToWidth(
                helvetica,
                line.text,
                line.size,
                width - textX * 2,
            );
            const encoded = helvetica.encodeText(fittingText).toString();
            textOps.push(
                `BT /${fontResourceName} ${line.size} Tf 0.15 0.15 0.15 rg ${textX} ${cursorY} Td ${encoded} Tj ET`,
            );
            cursorY -= line.size + 6;
            if (cursorY < 8) break;
        }

        const content = [
            "q",
            "0.96 0.97 0.99 rg",
            `0 0 ${width} ${height} re f`,
            "0.2 0.2 0.2 RG",
            "1 w",
            `0.5 0.5 ${Math.max(0, width - 1)} ${Math.max(0, height - 1)} re S`,
            "0.20 0.45 0.75 rg",
            `0 ${Math.max(0, height - 4)} ${Math.min(width, 56)} 4 re f`,
            ...textOps,
            "Q",
        ].join("\n");

        const appearance = pdfDoc.context.flateStream(content, {
            Type: PDFName.of("XObject"),
            Subtype: PDFName.of("Form"),
            FormType: 1,
            BBox: [0, 0, width, height],
            Resources: {
                Font: {
                    [fontResourceName]: helvetica.ref,
                },
            },
        });

        return pdfDoc.context.register(appearance);
    }

    _createSignatureDictionary(pdfDoc, options) {
        const placeholder = Buffer.alloc(
            this.options.signaturePlaceholderSize / 2,
            0,
        );

        // Pre-calculated ByteRange placeholder
        // We use a PDFArray of PDFNumbers to ensure correct serialization.
        const sigDict = pdfDoc.context.obj({
            Type: PDFName.of("Sig"),
            Filter: PDFName.of("Adobe.PPKLite"),
            // Keep the advertised PDF signature format aligned with the CMS we
            // actually build. Acrobat is stricter about ETSI.CAdES.detached and
            // will mark the signature unsupported if the CAdES profile is not
            // fully satisfied.
            SubFilter: PDFName.of("adbe.pkcs7.detached"),
            ByteRange: pdfDoc.context.obj([
                PDFNumber.of(0),
                PDFNumber.of(1000000000),
                PDFNumber.of(1000000000),
                PDFNumber.of(1000000000),
            ]),
            Contents: PDFHexString.of(placeholder.toString("hex")),
            Reason: PDFString.of(options.reason || ""),
            Location: PDFString.of(options.location || ""),
            Name: PDFString.of(options.signerName || ""),
            ContactInfo: PDFString.of(options.contactInfo || ""),
            M: PDFString.of(
                this._formatPDFDate(options.signingTime || new Date()),
            ),
        });

        return pdfDoc.context.register(sigDict);
    }

    _calculateByteRange(pdfBytes) {
        // Find the ByteRange placeholder
        const byteRangeMarker = Buffer.from("/ByteRange [");
        const byteRangeOffset = pdfBytes.indexOf(byteRangeMarker);

        if (byteRangeOffset === -1) {
            throw new Error("ByteRange not found in PDF");
        }

        // Find Contents (signature placeholder)
        const contentsMarker = Buffer.from("/Contents <");
        const contentsOffset = pdfBytes.indexOf(contentsMarker, byteRangeOffset);
        if (contentsOffset === -1) {
            throw new Error("Signature placeholder (/Contents) not found");
        }
        const signatureOffset = contentsOffset + contentsMarker.length;

        // Find end of signature placeholder
        const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
        if (signatureEnd === -1) {
            throw new Error("End of signature placeholder not found");
        }
        const signatureLength = signatureEnd - signatureOffset;

        // Calculate ByteRange values
        // Part 1: byte 0 up to (but not including) '<'
        const part1End = signatureOffset - 1;
        // Part 2: byte after '>' to end of file
        const part2Start = signatureEnd + 1;
        const part2Length = pdfBytes.length - part2Start;

        const byteRange = [0, part1End, part2Start, part2Length];

        return { byteRange, signatureOffset, signatureLength };
    }

    _applyByteRange(pdfBytes, byteRange) {
        // Pattern: /ByteRange [ 0 1000000000 1000000000 1000000000 ]
        // We use a more flexible search but still within the buffer
        const placeholderStart = Buffer.from("/ByteRange [ 0 1000000000");
        const matchIndex = pdfBytes.indexOf(placeholderStart);

        if (matchIndex === -1) {
            throw new Error("ByteRange placeholder not found");
        }

        // Find the end of the placeholder array ']'
        const matchEnd = pdfBytes.indexOf(Buffer.from("]"), matchIndex);
        if (matchEnd === -1) {
            throw new Error("ByteRange placeholder closing bracket not found");
        }

        const placeholderLength = matchEnd + 1 - matchIndex;
        const replacement = `/ByteRange [${byteRange.join(" ")}]`;
        
        if (replacement.length > placeholderLength) {
            throw new Error("Calculated ByteRange exceeds placeholder length");
        }

        const result = Buffer.from(pdfBytes);
        const replacementBuffer = Buffer.from(
            replacement.padEnd(placeholderLength, " "),
            "latin1",
        );
        replacementBuffer.copy(result, matchIndex);

        return result;
    }

    _resolveRect(page, options) {
        if (options.rect) return options.rect;

        const { width } = page.getSize();
        const defaultWidth = 220;
        const defaultHeight = 64;
        const margin = 36;
        const rectWidth = Math.min(defaultWidth, Math.max(120, width - margin * 2));
        const x1 = Math.max(margin, width - rectWidth - margin);
        const x2 = Math.min(width - margin, x1 + rectWidth);

        return [
            x1,
            margin,
            x2,
            margin + defaultHeight,
        ];
    }

    _sanitizeAppearanceText(text) {
        return String(text).replace(/[^\x20-\x7E]/g, "?");
    }

    _fitTextToWidth(font, text, size, maxWidth) {
        if (font.widthOfTextAtSize(text, size) <= maxWidth) return text;

        const ellipsis = "...";
        let result = text;
        while (result.length > 0) {
            result = result.slice(0, -1);
            const candidate = result + ellipsis;
            if (font.widthOfTextAtSize(candidate, size) <= maxWidth) {
                return candidate;
            }
        }

        return ellipsis;
    }

    _formatAppearanceDate(date) {
        return date.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
    }

    _formatPDFDate(date) {
        const pad = (n) => n.toString().padStart(2, "0");
        const year = date.getFullYear();
        const month = pad(date.getMonth() + 1);
        const day = pad(date.getDate());
        const hour = pad(date.getHours());
        const min = pad(date.getMinutes());
        const sec = pad(date.getSeconds());
        return `D:${year}${month}${day}${hour}${min}${sec}+00'00'`;
    }

    _getPage(pdfDoc, options) {
        const pages = pdfDoc.getPages();
        if (pages.length === 0) {
            throw new Error("PDF has no pages");
        }

        const pageIndex = options.pageIndex || 0;
        if (pageIndex < 0 || pageIndex >= pages.length) {
            throw new Error(
                `pageIndex ${pageIndex} is out of bounds for PDF with ${pages.length} pages`,
            );
        }

        return pages[pageIndex];
    }
}
