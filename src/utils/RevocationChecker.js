/**
 * RevocationChecker - Abstract base for OCSP and CRL revocation checks.
 *
 * Subclasses: OCSPChecker, CRLChecker.
 * Each implements: _name, _noUrlReason, _getUrl(cert), _checkWithUrl(url, cert, issuerCert).
 *
 * `_getUrl` MUST return a string URL or null — never an asn1js/Buffer value.
 */
import { defaultLogger } from "./Logger.js";
import { fetchBufferWithLimits, sanitizeUrlForLog } from "./HttpUtils.js";
import { ProviderError } from "./Errors.js";

const CLOCK_SKEW_MS = 5 * 60 * 1000; // 5 minutes

/**
 * @param {string|number|undefined} value
 * @param {number|undefined} fallback
 * @returns {number|undefined}
 */
export function readPositiveInt(value, fallback) {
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
   * @param {number} [options.maxBytes] - Maximum HTTP response size in bytes
   * @param {boolean} [options.allowPrivateNetwork=false] - Allow private/loopback URLs
   * @param {object} [options.logger]
   */
  constructor(options = {}) {
    const envRaw = options.envTimeoutVar ? process.env[options.envTimeoutVar] : undefined;
    const envTimeout = readPositiveInt(envRaw, undefined);
    const optionTimeout = readPositiveInt(options.timeout, undefined);
    const defaultTimeout = readPositiveInt(options.defaultTimeout, 10000);
    this.timeout = optionTimeout ?? envTimeout ?? defaultTimeout;
    this.maxBytes = readPositiveInt(options.maxBytes, 10 * 1024 * 1024);
    this.allowPrivateNetwork = options.allowPrivateNetwork === true;
    this.logger = options.logger || defaultLogger;
  }

  /**
   * Template method — subclasses should NOT override this.
   * Implements the try/catch/status-mapping shell used by both OCSP and CRL.
   */
  async check(cert, issuerCert) {
    // Validate abstract subclass contract outside the network catch block
    const protocolName = this._name;
    const noUrlReason = this._noUrlReason;

    try {
      const url = this._getUrl(cert);
      if (!url) return { status: "unknown", reason: noUrlReason };

      this.logger.info(`Checking ${protocolName}: ${sanitizeUrlForLog(url)}`);
      return await this._checkWithUrl(url, cert, issuerCert);
    } catch (error) {
      if (error instanceof ProviderError && error.provider === "RevocationChecker") {
        throw error;
      }
      this.logger.error(`${protocolName} failed: ${error.message}`);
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
   * Enforces SSRF protection, body-read timeout, and maxBytes cap.
   */
  async _fetchBuffer(url, fetchOptions, timeout) {
    const { response, buffer } = await fetchBufferWithLimits(url, fetchOptions, {
      timeout: timeout ?? this.timeout,
      maxBytes: this.maxBytes,
      allowPrivateNetwork: this.allowPrivateNetwork,
    });
    if (!response.ok) {
      throw new ProviderError(
        `HTTP ${response.status}: ${response.statusText || "(no status text)"}`,
        this._name,
      );
    }
    return { buffer, response };
  }

  /**
   * Validate thisUpdate / nextUpdate timestamps with clock-skew tolerance.
   * Returns a failure result object if stale or future-dated, or null when fresh.
   */
  static checkFreshness(thisUpdate, nextUpdate, label) {
    const now = Date.now();
    if (thisUpdate && thisUpdate.getTime() > now + CLOCK_SKEW_MS) {
      return {
        status: RevocationChecker.STATUS.UNKNOWN,
        reason: `${label} thisUpdate is in the future`,
      };
    }
    if (nextUpdate && nextUpdate.getTime() < now - CLOCK_SKEW_MS) {
      return {
        status: RevocationChecker.STATUS.UNKNOWN,
        reason: `${label} is expired (past nextUpdate)`,
      };
    }
    return null;
  }

  /**
   * Extract an http(s) URI from an ASN.1 GeneralName [6] uniformResourceIdentifier.
   */
  static extractHttpUri(generalName) {
    if (generalName?.idBlock?.tagNumber !== 6) return null;
    const uri =
      typeof generalName.valueBlock.value === "string"
        ? generalName.valueBlock.value
        : Buffer.from(generalName.valueBlock.valueHex).toString("utf-8");
    return /^https?:\/\//i.test(uri) ? uri : null;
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
