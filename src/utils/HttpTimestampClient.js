import { fetchWithTimeout } from "./HttpUtils.js";
import { CryptoError } from "./Errors.js";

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
   * @param {number} [options.timeout] - Request timeout in milliseconds
   * @returns {Promise<Buffer>} - Response buffer
   */
  static async fetch(url, requestBuffer, options = {}) {
    const headers = {
      "Content-Type": "application/timestamp-query",
      Accept: "application/timestamp-reply",
    };

    if (options.username && options.password) {
      HttpTimestampClient._setAuthHeader(headers, options);
    }

    const response = await fetchWithTimeout(
      url,
      {
        method: "POST",
        headers,
        body: requestBuffer,
      },
      options.timeout || 15000,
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

    const arrayBuffer = await response.arrayBuffer();
    return Buffer.from(arrayBuffer);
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
