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

        const controller = new AbortController();
        const timeoutId = setTimeout(
            () => controller.abort(),
            options.timeout || 15000,
        );

        try {
            const response = await fetch(url, {
                method: "POST",
                headers,
                body: requestBuffer,
                signal: controller.signal,
            });

            clearTimeout(timeoutId);

            if (!response) {
                throw new Error("No response received from TSA server");
            }

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            const arrayBuffer = await response.arrayBuffer();
            return Buffer.from(arrayBuffer);
        } catch (error) {
            clearTimeout(timeoutId);
            throw error;
        }
    }

    /**
     * Set HTTP Basic Authentication header
     * @param {Object} headers - Headers object to modify
     * @param {Object} options - Options with username and password
     */
    static _setAuthHeader(headers, options) {
        if (options.username && options.password) {
            const credentials = Buffer.from(
                `${options.username}:${options.password}`,
            ).toString("base64");
            headers["Authorization"] = `Basic ${credentials}`;
        }
    }
}
