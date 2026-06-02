/**
 * RevocationChecker - Abstract base for OCSP and CRL revocation checks.
 *
 * Subclasses: OCSPChecker, CRLChecker.
 * Each implements: _name, _noUrlReason, _getUrl(cert), _checkWithUrl(url, cert, issuerCert).
 *
 * `_getUrl` MUST return a string URL or null — never an asn1js/Buffer value.
 */
import { defaultLogger } from "./Logger.js";
import { fetchWithTimeout } from "./HttpUtils.js";
import { ProviderError } from "./Errors.js";

/**
 * @param {string|number|undefined} value
 * @param {number} fallback
 * @returns {number}
 */
function readEnvInt(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  const parsed = Number.parseInt(String(value), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export class RevocationChecker {
  /**
   * @param {object} [options]
   * @param {number} [options.timeout] - Per-instance timeout override
   * @param {string} [options.envTimeoutVar] - Name of env var to read at construction time
   * @param {number} [options.defaultTimeout] - Fallback timeout when neither override nor env var is set
   * @param {object} [options.logger]
   */
  constructor(options = {}) {
    const envTimeout = readEnvInt(process.env[options.envTimeoutVar], undefined);
    this.timeout = options.timeout || envTimeout || options.defaultTimeout || 10000;
    this.logger = options.logger || defaultLogger;
  }

  /**
   * Template method — subclasses should NOT override this.
   * Implements the try/catch/status-mapping shell used by both OCSP and CRL.
   */
  async check(cert, issuerCert) {
    try {
      const url = this._getUrl(cert);
      if (!url) return { status: "unknown", reason: this._noUrlReason };

      this.logger.info(`Checking ${this._name}: ${url}`);
      return await this._checkWithUrl(url, cert, issuerCert);
    } catch (error) {
      this.logger.error(`${this._name} failed: ${error.message}`);
      return { status: "unknown", reason: error.message };
    }
  }

  // ── Subclass contract ─────────────────────────────────────────────────────

  /** @returns {string} Human-readable protocol name for logging ("OCSP", "CRL") */
  get _name() {
    throw new ProviderError(
      "RevocationChecker._name must be implemented by subclass",
      "RevocationChecker",
    );
  }

  /** @returns {string} Reason message when no URL is found */
  get _noUrlReason() {
    throw new ProviderError(
      "RevocationChecker._noUrlReason must be implemented by subclass",
      "RevocationChecker",
    );
  }

  /**
   * Extract the revocation URL from the certificate.
   * @param {pkijs.Certificate} cert
   * @returns {string|null} String URL or null if the certificate has no revocation endpoint
   */
  _getUrl(_cert) {
    throw new ProviderError(
      "RevocationChecker._getUrl must be implemented by subclass",
      "RevocationChecker",
    );
  }

  /** @param {string} url @param {pkijs.Certificate} cert @param {pkijs.Certificate} issuerCert @returns {Promise<{status: string, responseBytes?: Buffer}>} */
  async _checkWithUrl(_url, _cert, _issuerCert) {
    throw new ProviderError(
      "RevocationChecker._checkWithUrl must be implemented by subclass",
      "RevocationChecker",
    );
  }

  // ── Shared helpers ────────────────────────────────────────────────────────

  /**
   * Fetch a URL and return the response as a Buffer.
   * Handles HTTP error status and timeout via fetchWithTimeout.
   */
  async _fetchBuffer(url, fetchOptions, timeout) {
    const response = await fetchWithTimeout(url, fetchOptions, timeout);
    if (!response.ok) {
      throw new ProviderError(
        `HTTP ${response.status}: ${response.statusText || "(no status text)"}`,
        this._name,
      );
    }
    const arrayBuffer = await response.arrayBuffer();
    return { buffer: Buffer.from(arrayBuffer), response };
  }

  static STATUS = {
    GOOD: "good",
    REVOKED: "revoked",
    UNKNOWN: "unknown",
  };

  /** OCSP numeric status → string */
  static STATUS_MAP = {
    0: "good",
    1: "revoked",
    2: "unknown",
  };
}
