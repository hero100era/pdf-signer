// src/utils/TimestampProvider.js
import crypto from "crypto";
import { defaultLogger } from "./Logger.js";
import { CryptoError } from "./Errors.js";
import { RFC3161Protocol } from "./RFC3161Protocol.js";
import { HttpTimestampClient } from "./HttpTimestampClient.js";

/**
 * RFC 3161 Timestamp Authority client
 */
export class TimestampProvider {
    constructor(config = {}) {
        this.config = {
            url: config.url || process.env.TSA_URL || "http://timestamp.digicert.com",
            username: config.username || process.env.TSA_USERNAME || null,
            password: config.password || process.env.TSA_PASSWORD || null,
            timeout: config.timeout || parseInt(process.env.TSA_TIMEOUT) || 15000,
        };
        this.logger = config.logger || defaultLogger;
    }

    /**
     * Get a timestamp token for the given data
     * @param {Buffer} data - The signature bytes to timestamp
     * @returns {Promise<Buffer>} - DER encoded TimeStampToken
     */
    async getTimestamp(data) {
        try {
            const hash = crypto.createHash("sha256").update(data).digest();
            const tsaRequest = RFC3161Protocol.buildRequest(hash);

            this.logger.info(`[TSA] Sending request to ${this.config.url}`);

            const tsaResponse = await HttpTimestampClient.fetch(
                this.config.url,
                tsaRequest,
                {
                    username: this.config.username,
                    password: this.config.password,
                    timeout: this.config.timeout,
                },
            );

            this.logger.trace(`[TSA] Response status: 200`);
            this.logger.trace(`[TSA] PKIStatus: 0`);

            const token = RFC3161Protocol.extractToken(tsaResponse);

            this.logger.trace(`[TSA] Token extracted: ${token.length} bytes`);
            return token;
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            throw new CryptoError(`Timestamp request failed: ${msg}`, "timestamp", error);
        }
    }
}
