import { PDFName, StandardFonts } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { StructureError } from "../utils/Errors.js";
import { MAX_IMAGE_SIZE } from "./constants.js";

/**
 * Builds signature appearance for visual representation
 * Handles text, image, and custom appearance streams
 */
export class SignatureAppearanceBuilder {
    constructor(options = {}) {
        this.logger = options.logger || defaultLogger;
    }

    /**
     * Create appearance from an image (e.g., handwritten signature scan).
     * Validates image format and size before embedding.
     *
     * @param {PDFDocument} pdfDoc - The PDF document
     * @param {Object} options - Options with appearanceImage (Buffer or file path)
     * @returns {Promise<PDFRef>} - Reference to the appearance XObject
     */
    async createImageAppearance(pdfDoc, options, getPage, resolveRect) {
        let imageBuffer = options.appearanceImage;

        // Validate imageBuffer type
        if (!imageBuffer) {
            throw new StructureError(
                "appearanceImage is required but not provided",
                "missing-image",
            );
        }

        if (typeof imageBuffer === "string") {
            const fs = await import("fs").then((m) => m.promises);
            imageBuffer = await fs.readFile(imageBuffer);
        }

        if (!Buffer.isBuffer(imageBuffer)) {
            throw new StructureError(
                "appearanceImage must be a Buffer or file path string",
                "invalid-image-type",
            );
        }

        if (imageBuffer.length === 0) {
            throw new StructureError(
                "appearanceImage buffer is empty",
                "empty-image",
            );
        }

        // Validate image size to prevent OOM attacks
        if (imageBuffer.length > MAX_IMAGE_SIZE) {
            throw new StructureError(
                `Image exceeds size limit: ${imageBuffer.length} bytes > ${MAX_IMAGE_SIZE} bytes`,
                "image-size-exceeded",
            );
        }

        // Embed image and create appearance
        const page = getPage(pdfDoc, options);
        const rect = resolveRect(page, options);
        const width = Math.max(1, rect[2] - rect[0]);
        const height = Math.max(1, rect[3] - rect[1]);

        // Determine image type from buffer
        let imageRef;
        if (imageBuffer[0] === 0xff && imageBuffer[1] === 0xd8) {
            // JPEG
            try {
                imageRef = await pdfDoc.embedJpg(imageBuffer);
            } catch (embedError) {
                this.logger.warn(
                    `JPEG embedding failed, falling back to text: ${embedError.message}`,
                );
                return await this.createDefaultTextAppearance(
                    pdfDoc,
                    options,
                    getPage,
                    resolveRect,
                );
            }
        } else if (imageBuffer[0] === 0x89 && imageBuffer[1] === 0x50) {
            // PNG
            try {
                imageRef = await pdfDoc.embedPng(imageBuffer);
            } catch (embedError) {
                this.logger.warn(
                    `PNG embedding failed, falling back to text: ${embedError.message}`,
                );
                return await this.createDefaultTextAppearance(
                    pdfDoc,
                    options,
                    getPage,
                    resolveRect,
                );
            }
        } else {
            throw new StructureError(
                "Unsupported image format - use JPEG or PNG",
                "invalid-image-format",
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
    }

    /**
     * Create default text-based signature appearance.
     *
     * @returns {Promise<{ appearanceRef: PDFRef, imageRef?: PDFRef }>}
     */
    async createDefaultTextAppearance(pdfDoc, options, getPage, resolveRect) {
        const page = getPage(pdfDoc, options);
        const rect = resolveRect(page, options);
        const width = Math.max(1, rect[2] - rect[0]);
        const height = Math.max(1, rect[3] - rect[1]);

        const helvetica = await pdfDoc.embedFont(StandardFonts.Helvetica);
        const fontRes = "F1";
        const signer = this._sanitizeAppearanceText(
            options.signerName || "Unknown",
        );
        const dateText = this._formatAppearanceDate(
            options.signingTime || new Date(),
        );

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

        return { appearanceRef: pdfDoc.context.register(appearance) };
    }

    /**
     * Create appearance from options.
     * Supports three modes:
     * 1. Custom appearance: options.appearanceStream (pre-built PDF stream)
     * 2. Custom image: options.appearanceImage (Buffer or path)
     * 3. Default text: generates Helvetica text appearance (fallback)
     *
     * All modes return the same shape: { appearanceRef, imageRef? }
     */
    async createAppearance(pdfDoc, options, getPage, resolveRect) {
        // Mode 1: Use pre-built custom appearance stream
        if (options.appearanceStream) {
            this.logger.trace("Using custom appearance stream");
            // Normalise to the uniform shape — if it's a bare ref, wrap it
            const stream = options.appearanceStream;
            return stream?.appearanceRef
                ? stream
                : { appearanceRef: stream, imageRef: undefined };
        }

        // Mode 2: Use custom image (e.g., scanned handwritten signature)
        if (options.appearanceImage) {
            this.logger.trace("Using custom appearance image");
            return await this.createImageAppearance(
                pdfDoc,
                options,
                getPage,
                resolveRect,
            );
        }

        // Mode 3: Generate default text appearance
        return await this.createDefaultTextAppearance(
            pdfDoc,
            options,
            getPage,
            resolveRect,
        );
    }

    _sanitizeAppearanceText(text) {
        // Escape PDF literal-string special characters per PDF 32000-1:2008 §7.3.4.2.
        // Encode to UTF-8 first so every emitted escape represents a PDF string byte,
        // not a JavaScript UTF-16 code unit.
        return Array.from(Buffer.from(String(text), "utf-8"), (byte) => {
            switch (byte) {
                case 0x08:
                    return "\\b";
                case 0x09:
                    return "\\t";
                case 0x0a:
                    return "\\n";
                case 0x0c:
                    return "\\f";
                case 0x0d:
                    return "\\r";
                case 0x28:
                    return "\\(";
                case 0x29:
                    return "\\)";
                case 0x5c:
                    return "\\\\";
                default:
                    if (byte < 0x20 || byte > 0x7e) {
                        return "\\" + byte.toString(8).padStart(3, "0");
                    }
                    return String.fromCharCode(byte);
            }
        }).join("");
    }

    _formatAppearanceDate(date) {
        return date
            .toISOString()
            .replace("T", " ")
            .replace(/\.\d{3}Z$/, " UTC");
    }
}
