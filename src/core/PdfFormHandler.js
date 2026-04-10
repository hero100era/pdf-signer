import {
    PDFDocument,
    PDFName,
    PDFDict,
    PDFArray,
    PDFString,
    PDFHexString,
    PDFNumber,
    PDFBool,
    PDFRef,
} from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError } from "../utils/Errors.js";
import { BYTERANGE_PLACEHOLDER, SIGNATURE_PLACEHOLDER_SIZE_DEFAULT } from "./constants.js";

/**
 * Handles PDF form creation and signature field management
 * Manages AcroForm, signature dictionaries, and signature fields
 */
export class PdfFormHandler {
    constructor(options = {}) {
        this.logger = options.logger || defaultLogger;
        this.placeholderSize = options.signaturePlaceholderSize || SIGNATURE_PLACEHOLDER_SIZE_DEFAULT;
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
     * Get or create AcroForm in the PDF
     */
    getOrCreateAcroForm(pdfDoc) {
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

    /**
     * Create signature dictionary
     */
    createSignatureDictionary(pdfDoc, options) {
        const placeholder = Buffer.alloc(this.placeholderSize / 2, 0);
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
     * Create signature field
     */
    async createSignatureField(pdfDoc, options, appearanceRef, getPage, resolveRect) {
        const page = getPage(pdfDoc, options);
        const rect = options.invisible ? [0, 0, 0, 0] : resolveRect(page, options);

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

    _formatPDFDate(date) {
        const pad = (n) => n.toString().padStart(2, "0");
        return `D:${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
    }
}
