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
     * @param {Buffer} data - Data to timestamp (usually the signature field)
     * @param {string} [algorithm="SHA-256"] - Hash algorithm to use for the request
     * @returns {Promise<Buffer>} TimeStampToken
     */
    async getTimestamp(data, algorithm = "SHA-256") {
        try {
            const hashAlg = algorithm.toLowerCase().replace("-", "");
            const hash = crypto.createHash(hashAlg).update(data).digest();
            const { der: tsaRequest, nonce } = RFC3161Protocol.buildRequest(hash, null, algorithm);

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

            const token = RFC3161Protocol.extractToken(tsaResponse);

            // eIDAS Mandatory Validation: Verify hash and nonce
            this.logger.trace(`[TSA] Validating token for integrity...`);
            await RFC3161Protocol.validateToken(token, hash, nonce);

            this.logger.trace(`[TSA] Token extracted and validated: ${token.length} bytes`);
            return token;
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            throw new CryptoError(`Timestamp request failed: ${msg}`, "timestamp", error);
        }
    }
}
