// src/core/constants.js

export const SIGNATURE_PLACEHOLDER_SIZE_DEFAULT = 32768;
export const SIGNATURE_PLACEHOLDER_SIZE_WITH_TIMESTAMP = 65536;

export const BYTERANGE_PLACEHOLDER = 1000000000;

export const MIN_SIGNATURE_HEX = 100;
export const MAX_SIGNATURE_HEX = 200000;

export const MAX_IMAGE_SIZE = 10 * 1024 * 1024; // 10MB

/**
 * Format a Date as a PDF date string (D:YYYYMMDDHHmmSSZ).
 * Per PDF 32000-1:2008, Section 7.9.4.
 */
export function formatPDFDate(date) {
  const pad = (n) => n.toString().padStart(2, "0");
  return `D:${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
}
