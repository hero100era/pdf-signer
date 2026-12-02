import { fetchBufferWithLimits } from "./HttpUtils.js";
import { CryptoError, ValidationError } from "./Errors.js";

const DEFAULT_MAX_TSA_RESPONSE_BYTES = 1024 * 1024; // 1 MB

/**
 * HTTP Transport client for RFC 3161 Timestamp Authority
 */
export class HttpTimestampClient {
  /**
   * Make HTTP request to TSA server
   * @param {string} url - TSA server URL
   * @param {Buffer} requestBuffer - DER encoded TimeStampReq
   * @param {Object} options - Configuration options
   * @param {string} [options.username] - HTTP Basic Auth username
   * @param {string} [options.password] - HTTP Basic Auth password
   * @param {boolean} [options.allowInsecureAuth=false] - Permit Basic Auth over plain HTTP
   * @param {number} [options.timeout] - Request timeout in milliseconds
   * @param {number} [options.maxBytes] - Maximum response size in bytes
   * @param {boolean} [options.allowPrivateNetwork=false] - Allow local/private TSA URLs
   * @returns {Promise<Buffer>} - Response buffer
   */
  static async fetch(url, requestBuffer, options = {}) {
    const headers = {
      "Content-Type": "application/timestamp-query",
      Accept: "application/timestamp-reply",
    };

    if (options.username && options.password) {
      let parsed;
      try {
        parsed = new URL(url);
      } catch {
        throw new ValidationError("Invalid TSA URL");
      }
      if (parsed.protocol !== "https:" && !options.allowInsecureAuth) {
        throw new ValidationError(
          "Refusing to send TSA Basic Auth credentials over unencrypted HTTP. Use an https:// TSA URL or set allowInsecureAuth: true.",
        );
      }
      HttpTimestampClient._setAuthHeader(headers, options);
    }

    const { response, buffer } = await fetchBufferWithLimits(
      url,
      {
        method: "POST",
        headers,
        body: requestBuffer,
      },
      {
        timeout: Number.isFinite(options.timeout) && options.timeout > 0 ? options.timeout : 15000,
        maxBytes: options.maxBytes || DEFAULT_MAX_TSA_RESPONSE_BYTES,
        allowPrivateNetwork: options.allowPrivateNetwork === true,
      },
    );

    if (!response) {
      throw new CryptoError("No response received from TSA server", "tsa_transport");
    }

    if (!response.ok) {
      throw new CryptoError(
        `HTTP ${response.status}: ${response.statusText || "(no status text)"}`,
        "tsa_transport",
      );
    }

    return buffer;
  }

  /**
   * Set HTTP Basic Authentication header
   * @param {Object} headers - Headers object to modify
   * @param {Object} options - Options with username and password
   */
  static _setAuthHeader(headers, options) {
    if (options.username && options.password) {
      const credentials = Buffer.from(`${options.username}:${options.password}`).toString("base64");
      headers["Authorization"] = `Basic ${credentials}`;
    }
  }
}
