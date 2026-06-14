// src/core/constants.js

export const SIGNATURE_PLACEHOLDER_SIZE_DEFAULT = 32768;
export const SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP = 65536;

export const BYTERANGE_PLACEHOLDER = 1000000000;

export const MIN_SIGNATURE_HEX = 100;
export const MAX_SIGNATURE_HEX = 200000;

export const MAX_IMAGE_SIZE = 10 * 1024 * 1024; // 10MB

// ── Default signature appearance rect ─────────────────────────────────────
/** Default signature rectangle dimensions (right-aligned at page bottom-right). */
export const SIGNATURE_RECT = {
    RIGHT_MARGIN: 250,
    BOTTOM_OFFSET: 50,
    WIDTH: 200,
    HEIGHT: 60,
};

// ── PDF ByteRange & Contents regex patterns ───────────────────────────────
// Shared by StructureExtractor and RegexExtractor for signature extraction.

/** ByteRange array: `/ByteRange [0 999999999 999999999 999999999]` */
export const BYTE_RANGE_PATTERN =
    /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/;

/** Contents hex string: `/Contents <hex>` */
export const CONTENTS_PATTERN = /\/Contents\s*<([0-9a-fA-F]+)>/s;

/**
 * Format a Date as a PDF date string (D:YYYYMMDDHHmmSSZ).
 * Per PDF 32000-1:2008, Section 7.9.4.
 */
export function formatPDFDate(date) {
    const pad = (n) => n.toString().padStart(2, "0");
    return `D:${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
}
