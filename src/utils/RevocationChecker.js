/**
 * RevocationChecker - Abstract base for OCSP and CRL revocation checks.
 *
 * Subclasses: OCSPChecker, CRLChecker.
 * Each implements: _name, _noUrlReason, _getUrl(cert), _checkWithUrl(url, cert, issuerCert).
 */
import { defaultLogger } from "./Logger.js";
import { fetchWithTimeout } from "./HttpUtils.js";

export class RevocationChecker {
  constructor(options = {}) {
    this.timeout = options.timeout || this.constructor.defaultTimeout;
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
    throw new Error("Not implemented");
  }

  /** @returns {string} Reason message when no URL is found */
  get _noUrlReason() {
    throw new Error("Not implemented");
  }

  /** @param {pkijs.Certificate} cert @returns {string|null} */
  _getUrl(_cert) {
    throw new Error("Not implemented");
  }

  /** @param {string} url @param {pkijs.Certificate} cert @param {pkijs.Certificate} issuerCert @returns {Promise<{status: string, responseBytes?: Buffer}>} */
  async _checkWithUrl(_url, _cert, _issuerCert) {
    throw new Error("Not implemented");
  }

  // ── Shared helpers ────────────────────────────────────────────────────────

  /**
   * Fetch a URL and return the response as a Buffer.
   * Handles HTTP error status and timeout via fetchWithTimeout.
   */
  async _fetchBuffer(url, fetchOptions, timeout) {
    const response = await fetchWithTimeout(url, fetchOptions, timeout);
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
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
