/**
 * Shared HTTP utilities with SSRF protection, timeout covering body reading,
 * response size limits, and URL sanitization for logging.
 */

import dns from "dns/promises";
import net from "net";
import { CryptoError, ValidationError } from "./Errors.js";

const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_MAX_BYTES = 10 * 1024 * 1024; // 10 MB
const DEFAULT_MAX_REDIRECTS = 3;

/**
 * Strip embedded credentials and query parameters from a URL for safe logging.
 * @param {string} rawUrl
 * @returns {string}
 */
export function sanitizeUrlForLog(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return "<invalid-url>";
  }
}

/**
 * Check whether an IPv4 or IPv6 address is loopback, private, link-local, or unspecified.
 * @param {string} ip
 * @returns {boolean}
 */
export function isPrivateOrReservedIp(ip) {
  const normalized = ip.toLowerCase().trim();
  const version = net.isIP(normalized);
  if (version === 4) {
    const parts = normalized.split(".").map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p))) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (version === 6) {
    if (normalized === "::" || normalized === "::1") return true;
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // fc00::/7 ULA
    if (normalized.startsWith("fe8") || normalized.startsWith("fe9") || normalized.startsWith("fea") || normalized.startsWith("feb")) {
      return true; // fe80::/10 link-local
    }
    if (normalized.startsWith("ff")) return true; // multicast
    // IPv4-mapped IPv6 (::ffff:a.b.c.d)
    const mappedMatch = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mappedMatch) {
      return isPrivateOrReservedIp(mappedMatch[1]);
    }
    return false;
  }
  return true;
}

/**
 * Validate that a URL uses http/https and (unless allowPrivateNetwork is true)
 * does not resolve to a loopback, link-local, or private IP address.
 * @param {string} rawUrl
 * @param {object} [options]
 * @param {boolean} [options.allowPrivateNetwork=false]
 * @returns {Promise<URL>}
 */
export async function validateExternalUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ValidationError(`Invalid URL: "${sanitizeUrlForLog(rawUrl)}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ValidationError(
      `Unsupported URL protocol "${parsed.protocol}". Only http: and https: are permitted.`,
    );
  }

  if (options.allowPrivateNetwork) {
    return parsed;
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
  if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    throw new ValidationError(`Blocked request to local hostname "${hostname}"`);
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new ValidationError(`Blocked request to private/reserved IP "${hostname}"`);
    }
    return parsed;
  }

  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true });
  } catch {
    // Let fetch() surface the DNS error naturally if resolution fails
    return parsed;
  }

  for (const entry of addresses) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new ValidationError(
        `Blocked request to "${hostname}" resolving to private/reserved IP "${entry.address}"`,
      );
    }
  }

  return parsed;
}

/**
 * Read a Fetch Response body into a Buffer while enforcing a strict byte limit.
 */
async function readResponseWithLimit(response, maxBytes) {
  const contentLengthHeader = response.headers?.get?.("content-length");
  if (contentLengthHeader) {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      throw new CryptoError(
        `HTTP response Content-Length (${declaredLength} bytes) exceeds limit (${maxBytes} bytes)`,
        "http_size_limit",
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
        total += chunk.length;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new CryptoError(
            `HTTP response size exceeded limit of ${maxBytes} bytes`,
            "http_size_limit",
          );
        }
        chunks.push(chunk);
      }
    } finally {
      reader.releaseLock();
    }

    return Buffer.concat(chunks, total);
  }

  const arrayBuffer = await response.arrayBuffer();
  if (arrayBuffer.byteLength > maxBytes) {
    throw new CryptoError(
      `HTTP response size (${arrayBuffer.byteLength} bytes) exceeds limit (${maxBytes} bytes)`,
      "http_size_limit",
    );
  }
  return Buffer.from(arrayBuffer);
}

/**
 * Fetch a URL with SSRF protection, manual redirect validation, timeout covering
 * the entire body read, and a strict maximum response size.
 *
 * @param {string} url - URL to fetch
 * @param {Object} [fetchOptions] - Options passed to fetch()
 * @param {Object} [limits]
 * @param {number} [limits.timeout=15000] - Total timeout in milliseconds
 * @param {number} [limits.maxBytes=10485760] - Maximum response body size in bytes
 * @param {number} [limits.maxRedirects=3] - Maximum HTTP redirects to follow
 * @param {boolean} [limits.allowPrivateNetwork=false] - Allow private/loopback IPs (for local tests)
 * @returns {Promise<{ response: Response, buffer: Buffer }>}
 */
export async function fetchBufferWithLimits(url, fetchOptions = {}, limits = {}) {
  const timeout =
    Number.isFinite(limits.timeout) && limits.timeout > 0 ? limits.timeout : DEFAULT_TIMEOUT_MS;
  const maxBytes =
    Number.isFinite(limits.maxBytes) && limits.maxBytes > 0 ? limits.maxBytes : DEFAULT_MAX_BYTES;
  const maxRedirects =
    Number.isInteger(limits.maxRedirects) && limits.maxRedirects >= 0
      ? limits.maxRedirects
      : DEFAULT_MAX_REDIRECTS;
  const allowPrivateNetwork = limits.allowPrivateNetwork === true;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    let currentUrl = url;
    let currentOptions = { ...fetchOptions };
    let response;

    for (let redirectCount = 0; redirectCount <= maxRedirects; redirectCount++) {
      const parsedCurrent = await validateExternalUrl(currentUrl, { allowPrivateNetwork });
      response = await fetch(currentUrl, {
        ...currentOptions,
        redirect: "manual",
        signal: controller.signal,
      });

      const isRedirect = response.status >= 300 && response.status < 400;
      const location = response.headers?.get?.("location");
      if (!isRedirect || !location) {
        break;
      }

      if (redirectCount === maxRedirects) {
        throw new CryptoError(`Too many HTTP redirects (max ${maxRedirects})`, "http_redirect");
      }

      const nextUrl = new URL(location, parsedCurrent).toString();
      const parsedNext = new URL(nextUrl);

      // Strip Authorization header on cross-origin redirects
      if (parsedNext.origin !== parsedCurrent.origin && currentOptions.headers) {
        const sanitizedHeaders = { ...currentOptions.headers };
        for (const key of Object.keys(sanitizedHeaders)) {
          if (key.toLowerCase() === "authorization") {
            delete sanitizedHeaders[key];
          }
        }
        currentOptions = { ...currentOptions, headers: sanitizedHeaders };
      }

      currentUrl = nextUrl;
    }

    if (!response) {
      throw new CryptoError("No HTTP response received", "http_transport");
    }

    if (!response.ok) {
      return { response, buffer: Buffer.alloc(0) };
    }

    const buffer = await readResponseWithLimit(response, maxBytes);
    return { response, buffer };
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Fetch a URL with an automatic timeout via AbortController.
 * @param {string} url - URL to fetch
 * @param {Object} [fetchOptions] - Options passed to fetch()
 * @param {number} [timeout=15000] - Timeout in milliseconds
 * @returns {Promise<Response>} - Fetch Response object
 */
export async function fetchWithTimeout(url, fetchOptions = {}, timeout = DEFAULT_TIMEOUT_MS) {
  const safeTimeout = Number.isFinite(timeout) && timeout > 0 ? timeout : DEFAULT_TIMEOUT_MS;
  await validateExternalUrl(url, { allowPrivateNetwork: fetchOptions.allowPrivateNetwork === true });

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), safeTimeout);

  try {
    const response = await fetch(url, {
      ...fetchOptions,
      signal: controller.signal,
    });
    return response;
  } finally {
    clearTimeout(timeoutId);
  }
}
