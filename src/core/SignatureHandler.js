import { PDFDocument, PDFName, PDFDict, PDFRef } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError, CryptoError } from "../utils/Errors.js";
import { PdfIncrementalUpdater } from "./PdfIncrementalUpdater.js";
import { PdfFormHandler } from "./PdfFormHandler.js";
import { SignatureAppearanceBuilder } from "./SignatureAppearanceBuilder.js";
import {
    SIGNATURE_PLACEHOLDER_SIZE_DEFAULT,
    BYTERANGE_PLACEHOLDER,
    MIN_SIGNATURE_HEX,
    MAX_SIGNATURE_HEX,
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
        this.incrementalUpdater =
            options.incrementalUpdater ||
            new PdfIncrementalUpdater({ logger: this.logger });
        this.formHandler =
            options.formHandler ||
            new PdfFormHandler({
                logger: this.logger,
                signaturePlaceholderSize: this.options.signaturePlaceholderSize,
            });
        this.appearanceBuilder =
            options.appearanceBuilder ||
            new SignatureAppearanceBuilder({ logger: this.logger });
    }

    /**
     * Prepare PDF for signing
     *
     * Uses incremental updates when the PDF already contains signatures,
     * preserving existing signatures and enabling multi-signature workflows.
     * For unsigned PDFs, uses full rewrite for simplicity.
     *
     * See: https://www.adobe.io/content/dam/udp/assets/open/pdf/spec/PDF32000-1:2008.pdf Section 7.5
     */
    async preparePDF(pdfBuffer, signatureOptions = {}) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, {
            ignoreEncryption: true,
        });

        // Check if PDF is encrypted and log warning
        if (pdfDoc.security?.isEncrypted) {
            this.logger.warn(
                "PDF is encrypted. Signature may be limited. " +
                    "Ensure proper permissions for document modification.",
            );
        }

        if (signatureOptions.ltvData) {
            this.formHandler.addDSS(pdfDoc, signatureOptions.ltvData);
        }

        this.formHandler.getOrCreateAcroForm(pdfDoc);
        const originalLargestObjNum = pdfDoc.context.largestObjectNumber;
        const appearanceRef =
            signatureOptions.appearance instanceof PDFRef
                ? signatureOptions.appearance
                : signatureOptions.appearance?.appearanceRef;

        const finalSignatureOptions = {
            ...signatureOptions,
            subFilter: signatureOptions.subFilter || "adbe.pkcs7.detached",
        };

        if (signatureOptions.ltvData) {
            this.logger.info(
                "[SignatureHandler] Embedding DSS for integrated LTV...",
            );
            this.formHandler.addVRI(pdfDoc, null, signatureOptions.ltvData);
        }

        const hasExistingSignatures = this.formHandler.hasSignedField(pdfDoc);

        let appearance = null;
        if (!signatureOptions.invisible) {
            appearance = await this.appearanceBuilder.createAppearance(
                pdfDoc,
                finalSignatureOptions,
                this._getPage.bind(this),
                this._resolveRect.bind(this),
            );
        }

        const signatureFieldResult =
            await this.formHandler.createSignatureField(
                pdfDoc,
                finalSignatureOptions,
                appearance instanceof PDFRef
                    ? appearance
                    : appearance?.appearanceRef,
                this._getPage.bind(this),
                this._resolveRect.bind(this),
            );

        const signatureField = signatureFieldResult.fieldDict;
        const signatureFieldRef = signatureFieldResult.fieldRef;
        const { sigDictRef } = this.formHandler.createSignatureDictionary(
            pdfDoc,
            finalSignatureOptions,
        );

        signatureField.set(PDFName.of("V"), sigDictRef);

        let pdfBytes;

        if (hasExistingSignatures) {
            this.logger.info(
                "[SignatureHandler] Using incremental update for additional signature.",
            );
            const finalModifiedRefs = this._collectModifiedRefs(
                pdfDoc,
                signatureFieldRef,
                sigDictRef,
                appearance,
                signatureFieldResult.modifiedPageRefs,
            );
            this.logger.info(
                `[SignatureHandler] Total modifiedRefs: ${finalModifiedRefs.length}`,
            );
            pdfBytes = await this.incrementalUpdater.saveIncremental(
                pdfDoc,
                pdfBuffer,
                finalModifiedRefs,
                originalLargestObjNum,
            );
        } else {
            const serializedPdf = await pdfDoc.save({
                useObjectStreams: false,
            });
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
     * Prepare PDF for Document Timestamp (PAdES-LTA)
     */
    async prepareDocumentTimestamp(pdfBuffer, options = {}) {
        const pdfDoc = await PDFDocument.load(pdfBuffer, {
            ignoreEncryption: true,
        });
        const originalLargestObjNum = pdfDoc.context.largestObjectNumber;

        this.formHandler.getOrCreateAcroForm(pdfDoc);

        if (options.ltvData) {
            this.formHandler.addDSS(pdfDoc, options.ltvData);
            this.formHandler.addVRI(pdfDoc, null, options.ltvData);
        }

        const signatureFieldResult =
            await this.formHandler.createSignatureField(
                pdfDoc,
                { ...options, invisible: true, isDocumentTimestamp: true },
                null,
                this._getPage.bind(this),
                this._resolveRect.bind(this),
            );

        const signatureField = signatureFieldResult.fieldDict;
        const signatureFieldRef = signatureFieldResult.fieldRef;
        const { sigDictRef } =
            this.formHandler.createDocumentTimestampDictionary(pdfDoc, options);

        signatureField.set(PDFName.of("V"), sigDictRef);

        const modifiedRefs = this._collectModifiedRefs(
            pdfDoc,
            signatureFieldRef,
            sigDictRef,
            null,
            signatureFieldResult.modifiedPageRefs,
        );

        const pdfBytes = await this.incrementalUpdater.saveIncremental(
            pdfDoc,
            pdfBuffer,
            modifiedRefs,
            originalLargestObjNum,
        );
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
     * Insert signature
     */
    insertSignature(pdfBytes, signatureDER, signatureOffset, signatureLength) {
        const signatureHex = signatureDER.toString("hex");
        if (signatureHex.length > signatureLength) {
            throw new CryptoError(
                `Signature too large: ${signatureHex.length} > ${signatureLength}`,
                "signature-insert",
            );
        }

        // Validate signature size is within acceptable bounds
        if (signatureHex.length < SignatureHandler.MIN_SIGNATURE_HEX) {
            throw new CryptoError(
                `Signature too small: ${signatureHex.length} < ${SignatureHandler.MIN_SIGNATURE_HEX}`,
                "signature-too-small",
            );
        }
        if (signatureHex.length > SignatureHandler.MAX_SIGNATURE_HEX) {
            throw new CryptoError(
                `Signature exceeds maximum: ${signatureHex.length} > ${SignatureHandler.MAX_SIGNATURE_HEX}`,
                "signature-too-large",
            );
        }

        // Validate signatureOffset is within valid bounds
        if (signatureOffset < 0 || signatureOffset >= pdfBytes.length) {
            throw new CryptoError(
                `Invalid signature offset: ${signatureOffset} (valid range: 0-${pdfBytes.length - 1})`,
                "invalid-offset",
            );
        }

        // Validate we can write the full signature within bounds
        if (signatureOffset + signatureLength > pdfBytes.length) {
            throw new CryptoError(
                `Signature extends beyond PDF buffer: offset ${signatureOffset} + length ${signatureLength} > ${pdfBytes.length}`,
                "overflow",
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

    /**
     * Calculate ByteRange from the serialized PDF.
     * @private
     */
    _calculateByteRange(pdfBytes) {
        const pdfStr = pdfBytes.toString("latin1");
        const pattern = new RegExp(
            `\\/ByteRange\\s*\\[\\s*0\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s+${BYTERANGE_PLACEHOLDER}\\s*\\]`,
            "g",
        );
        const matches = [...pdfStr.matchAll(pattern)];

        if (matches.length === 0) {
            throw new StructureError(
                "ByteRange placeholder not found - signature dictionary may be missing",
                "missing-byterange",
            );
        }

        const match = matches[matches.length - 1];
        const byteRangeOffset = match.index;
        const byteRangeLength = match[0].length;

        // Find the start of the current object/dictionary to correctly locate its /Contents
        // Objects in incremental updates start with "N M obj" and "<<"
        const dictStart = pdfStr.lastIndexOf("<<", byteRangeOffset);
        if (dictStart === -1) {
            throw new StructureError(
                "Could not find start of signature dictionary",
                "missing-dict-start",
            );
        }

        // Search for /Contents between dictStart and the end of the current part
        const searchArea = pdfStr.slice(
            dictStart,
            Math.min(pdfStr.length, byteRangeOffset + 2048),
        );
        const contentsPattern = /\/Contents\s*</g;
        const contentsMatch = contentsPattern.exec(searchArea);

        if (!contentsMatch) {
            throw new StructureError(
                "Signature placeholder not found - /Contents field missing in signature dictionary",
                "missing-contents",
            );
        }

        const contentsOffset = dictStart + contentsMatch.index;
        const signatureOffset = contentsOffset + contentsMatch[0].length;
        const signatureEnd = pdfBytes.indexOf(
            Buffer.from(">"),
            signatureOffset,
        );
        if (signatureEnd === -1) {
            throw new StructureError(
                "Invalid signature placeholder - hex string not properly closed",
                "invalid-hex-closure",
            );
        }

        const signatureLength = signatureEnd - signatureOffset;

        return {
            byteRange: [
                0,
                signatureOffset - 1,
                signatureEnd + 1,
                pdfBytes.length - (signatureEnd + 1),
            ],
            signatureOffset,
            signatureLength,
            placeholderOffset: byteRangeOffset,
            placeholderLength: byteRangeLength,
        };
    }

    _applyByteRange(pdfBytes, byteRangeInfo) {
        const { byteRange, placeholderOffset, placeholderLength } =
            byteRangeInfo;
        const replacement = `/ByteRange [${byteRange.join(" ")}]`.padEnd(
            placeholderLength,
            " ",
        );
        const result = Buffer.from(pdfBytes);
        result.write(replacement, placeholderOffset, "latin1");
        return result;
    }

    _collectModifiedRefs(
        pdfDoc,
        signatureFieldRef,
        sigDictRef,
        appearance,
        modifiedPageRefs = [],
    ) {
        const modifiedRefsSet = new Set([
            pdfDoc.catalog.ref,
            signatureFieldRef,
            sigDictRef,
        ]);

        for (const ref of modifiedPageRefs) {
            modifiedRefsSet.add(ref);
        }

        if (appearance instanceof PDFRef) {
            modifiedRefsSet.add(appearance);
        } else if (appearance?.appearanceRef) {
            modifiedRefsSet.add(appearance.appearanceRef);
            if (appearance.imageRef) {
                modifiedRefsSet.add(appearance.imageRef);
            }
        }

        const acroFormRef = pdfDoc.catalog.get(PDFName.of("AcroForm"));
        if (acroFormRef instanceof PDFRef) {
            modifiedRefsSet.add(acroFormRef);
        }

        const dssRef = pdfDoc.catalog.get(PDFName.of("DSS"));
        if (dssRef instanceof PDFRef) {
            modifiedRefsSet.add(dssRef);
        }

        const acroFormObj = pdfDoc.context.lookup(acroFormRef);
        if (acroFormObj instanceof PDFDict) {
            const fieldsRef = acroFormObj.get(PDFName.of("Fields"));
            if (fieldsRef instanceof PDFRef) {
                modifiedRefsSet.add(fieldsRef);
            }
        }

        return Array.from(modifiedRefsSet);
    }

    _resolveRect(page, options) {
        if (options.rect) return options.rect;
        const { width } = page.getSize();
        return [width - 250, 50, width - 50, 110];
    }

    _getPage(pdfDoc, options) {
        const pages = pdfDoc.getPages();
        return pages[options.pageIndex || 0] || pages[0];
    }
}
