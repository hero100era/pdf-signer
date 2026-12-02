// src/utils/TimestampProvider.js
import crypto from "crypto";
import { defaultLogger } from "./Logger.js";
import { CryptoError } from "./Errors.js";
import { RFC3161Protocol } from "./RFC3161Protocol.js";
import { HttpTimestampClient } from "./HttpTimestampClient.js";
import { sanitizeUrlForLog } from "./HttpUtils.js";
import { normalizeHashName } from "../core/algorithms.js";

function resolvePositiveTimeout(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  const parsed = Number.parseInt(String(value), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

/**
 * RFC 3161 Timestamp Authority client
 */
export class TimestampProvider {
  constructor(config = {}) {
    const envTimeout = resolvePositiveTimeout(process.env.TSA_TIMEOUT, undefined);
    const optTimeout = resolvePositiveTimeout(config.timeout, undefined);
    this.config = {
      url: config.url || "http://timestamp.digicert.com",
      username: config.username || process.env.TSA_USERNAME || null,
      password: config.password || process.env.TSA_PASSWORD || null,
      allowInsecureAuth: config.allowInsecureAuth === true,
      allowPrivateNetwork: config.allowPrivateNetwork === true,
      timeout: optTimeout ?? envTimeout ?? 15000,
    };
    this.logger = config.logger || defaultLogger;
  }

  /**
   * Get a timestamp token for the given data
   * @param {Buffer} data - Data to timestamp (usually the signature field)
   * @param {string} [algorithm="SHA-256"] - Hash algorithm to use for the request
   * @param {Object} [options] - Validation options
   * @param {boolean} [options.verifySignature] - Verify TSA signature (defaults to true only if trustedCerts provided)
   * @param {pkijs.Certificate[]} [options.trustedCerts=[]] - Trusted TSA certificates
   * @returns {Promise<Buffer>} TimeStampToken
   */
  async getTimestamp(data, algorithm = "SHA-256", options = {}) {
    try {
      const hash = crypto.createHash(normalizeHashName(algorithm)).update(data).digest();
      // Generate cryptographic nonce for replay protection (eIDAS requirement)
      const nonce = crypto.randomBytes(16);
      const { der: tsaRequest } = RFC3161Protocol.buildRequest(hash, nonce, algorithm);

      this.logger.info(`[TSA] Sending request to ${sanitizeUrlForLog(this.config.url)}`);

      const tsaResponse = await HttpTimestampClient.fetch(this.config.url, tsaRequest, {
        username: this.config.username,
        password: this.config.password,
        allowInsecureAuth: this.config.allowInsecureAuth,
        allowPrivateNetwork: this.config.allowPrivateNetwork,
        timeout: this.config.timeout,
      });

      const token = RFC3161Protocol.extractToken(tsaResponse);

      // eIDAS Mandatory Validation: Verify hash, hash algorithm, and nonce
      // Signature verification is enabled automatically when trustedCerts are provided
      const hasTrustedCerts = options.trustedCerts && options.trustedCerts.length > 0;
      const verifySignature =
        options.verifySignature !== undefined ? options.verifySignature : hasTrustedCerts;

      this.logger.trace(`[TSA] Validating token (verifySignature: ${verifySignature})...`);
      await RFC3161Protocol.validateToken(token, hash, nonce, {
        verifySignature,
        trustedCerts: options.trustedCerts || [],
        signedContent: data,
        expectedHashAlgorithm: algorithm,
      });

      this.logger.trace(`[TSA] Token extracted and validated: ${token.length} bytes`);
      return token;
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      throw new CryptoError(`Timestamp request failed: ${msg}`, "timestamp", error);
    }
  }
}
