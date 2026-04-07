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
            signaturePlaceholderSize: 32768, // 32KB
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
     */
    async preparePDF(pdfBuffer, signatureOptions = {}) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, { ignoreEncryption: true });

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

    insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
        const signatureHex = signatureDER.toString("hex");
        if (signatureHex.length > signatureLength) {
            throw new Error(`Signature too large: ${signatureHex.length} > ${signatureLength}`);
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

    async _createSignatureAppearance(pdfDoc, options) {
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
                PDFNumber.of(1000000000),
                PDFNumber.of(1000000000),
                PDFNumber.of(1000000000),
            ]),
            Contents: PDFHexString.of(placeholder.toString("hex")),
            M: PDFString.of(this._formatPDFDate(options.signingTime || new Date())),
        });

        if (options.reason) sigDict.set(PDFName.of("Reason"), PDFString.of(options.reason));
        if (options.location) sigDict.set(PDFName.of("Location"), PDFString.of(options.location));

        const sigDictRef = pdfDoc.context.register(sigDict);
        return { sigDict, sigDictRef };
    }

    _calculateByteRange(pdfBytes) {
        const pdfStr = pdfBytes.toString("latin1");
        const pattern = /\/ByteRange\s*\[\s*0\s+1000000000\s+1000000000\s+1000000000\s*\]/;
        const match = pdfStr.match(pattern);
        if (!match) throw new Error("ByteRange placeholder not found");
        const byteRangeOffset = match.index;

        const contentsMarker = Buffer.from("/Contents <");
        const contentsOffset = pdfBytes.indexOf(contentsMarker, byteRangeOffset);
        if (contentsOffset === -1) throw new Error("Signature placeholder not found");

        const signatureOffset = contentsOffset + contentsMarker.length;
        const signatureEnd = pdfBytes.indexOf(Buffer.from(">"), signatureOffset);
        const signatureLength = signatureEnd - signatureOffset;

        return {
            byteRange: [0, signatureOffset - 1, signatureEnd + 1, pdfBytes.length - (signatureEnd + 1)],
            signatureOffset,
            signatureLength,
        };
    }

    _applyByteRange(pdfBytes, byteRange) {
        const placeholder = "/ByteRange [ 0 1000000000 1000000000 1000000000 ]";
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
