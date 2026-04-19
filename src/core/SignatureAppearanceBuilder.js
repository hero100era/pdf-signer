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
        try {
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
                imageRef = await pdfDoc.embedJpg(imageBuffer);
            } else if (imageBuffer[0] === 0x89 && imageBuffer[1] === 0x50) {
                // PNG
                imageRef = await pdfDoc.embedPng(imageBuffer);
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
        } catch (error) {
            this.logger.warn(
                `Failed to create image appearance: ${error.message}, falling back to text`,
            );
            return await this.createDefaultTextAppearance(
                pdfDoc,
                options,
                getPage,
                resolveRect,
            );
        }
    }

    /**
     * Create default text-based signature appearance.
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

        return pdfDoc.context.register(appearance);
    }

    /**
     * Create appearance from options.
     * Supports three modes:
     * 1. Custom appearance: options.appearanceStream (pre-built PDF stream)
     * 2. Custom image: options.appearanceImage (Buffer or path)
     * 3. Default text: generates Helvetica text appearance (fallback)
     */
    async createAppearance(pdfDoc, options, getPage, resolveRect) {
        // Mode 1: Use pre-built custom appearance stream
        if (options.appearanceStream) {
            this.logger.trace("Using custom appearance stream");
            return options.appearanceStream;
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
        // Escape PDF string special characters per PDF 32000-1:2008 Section 7.3.4.2
        // Parenthesized strings use backslash escaping
        return String(text)
            .replace(/\\/g, "\\\\")
            .replace(/\(/g, "\\(")
            .replace(/\)/g, "\\)")
            .replace(/\r/g, "\\r")
            .replace(/\n/g, "\\n");
    }

    _formatAppearanceDate(date) {
        return date
            .toISOString()
            .replace("T", " ")
            .replace(/\.\d{3}Z$/, " UTC");
    }
}
