import { CertificateUtils } from "../utils/CertificateUtils.js";
import { ValidationError, ProviderError } from "../utils/Errors.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { CRLChecker } from "../utils/CRLChecker.js";
import { defaultLogger } from "../utils/Logger.js";

/**
 * Manages Long-Term Validation (LTV) data and Document Security Store (DSS).
 */
export class LtvManager {
  constructor(deps = {}) {
    this.logger = deps.logger || defaultLogger;
    this.ocspChecker = deps.ocspChecker || new OCSPChecker({ logger: this.logger });
    this.crlChecker = deps.crlChecker || new CRLChecker({ logger: this.logger });
  }

  /**
   * Fetch revocation data for a certificate chain.
   *
   * Uses Promise.allSettled so one failing check never discards the results
   * of successful checks. When `options.strictLTV` is true and at least one
   * check fails, throws a ProviderError aggregating every failure. Otherwise
   * returns the partial data with `incomplete: true` and a string summary of
   * the failed certs so the caller can log a single warning.
   *
   * @param {string[]} certChainPems
   * @param {object} [options]
   * @param {boolean} [options.strictLTV=false] - Surface failures as errors
   * @returns {Promise<{certs: Buffer[], ocsps: Buffer[], crls: Buffer[], incomplete: boolean, summary: string}>}
   */
  async fetchLtvData(certChainPems, options = {}) {
    const pkijsChain = certChainPems.map((pem) => CertificateUtils.fromPem(pem));
    const certs = pkijsChain.map((cert) => CertificateUtils.toDer(cert));

    // No revocation checking needed for the root cert (nothing to revoke against).
    const targets = pkijsChain.slice(0, -1);

    const settled = await Promise.allSettled(
      targets.map((cert, i) => this._checkRevocation(cert, pkijsChain[i + 1], i)),
    );

    const certResults = Array.from({ length: targets.length }, () => null);
    const failureMessages = [];

    settled.forEach((result, i) => {
      if (result.status === "fulfilled") {
        certResults[i] = result.value;
        return;
      }
      const error =
        result.reason instanceof Error ? result.reason : new Error(String(result.reason));
      // A REVOKED cert or other ValidationError must propagate immediately.
      if (error instanceof ValidationError) throw error;
      const cn = CertificateUtils.getSubjectCN(targets[i]);
      const msg = `cert ${i} (${cn}): ${error.message}`;
      failureMessages.push(msg);
      this.logger.warn(`[LtvManager] Revocation check failed for ${msg}`);
    });

    const ocsps = [];
    const crls = [];
    for (const res of certResults) {
      if (!res) continue;
      if (res.ocsps) ocsps.push(...res.ocsps);
      if (res.crls) crls.push(...res.crls);
    }

    if (failureMessages.length > 0) {
      const summary = failureMessages.join("; ");
      if (options.strictLTV) {
        throw new ProviderError(
          `Strict LTV: ${failureMessages.length} revocation check(s) failed: ${summary}`,
          "RevocationCheck",
        );
      }
      this.logger.warn(
        `[LtvManager] LTV data incomplete: ${failureMessages.length} certificate(s) failed revocation check.`,
      );
      return { certs, ocsps, crls, incomplete: true, summary };
    }

    return { certs, ocsps, crls, incomplete: false, summary: "" };
  }

  async _checkRevocation(cert, issuer, index) {
    const res = await this.ocspChecker.check(cert, issuer);

    if (res && res.status === "good" && res.responseBytes) {
      return { ocsps: [res.responseBytes] };
    }

    if (res && res.status === "revoked") {
      throw new ValidationError(
        `Certificate ${index} (${CertificateUtils.getSubjectCN(cert)}) is REVOKED`,
      );
    }

    const ocspReason = res ? res.reason : "no response";
    this.logger.info(
      `OCSP not available or failed for cert ${index} (${ocspReason}), trying CRL...`,
    );
    const crlRes = await this.crlChecker.check(cert, issuer);

    if (crlRes && crlRes.status === "good" && crlRes.responseBytes) {
      return { crls: [crlRes.responseBytes] };
    }

    if (crlRes && crlRes.status === "revoked") {
      throw new ValidationError(
        `Certificate ${index} (${CertificateUtils.getSubjectCN(cert)}) is REVOKED (CRL)`,
      );
    }

    const crlReason = crlRes ? crlRes.reason : "no response";
    throw new ProviderError(
      `Revocation data unavailable for cert ${index} (${CertificateUtils.getSubjectCN(cert)}): OCSP=${ocspReason}, CRL=${crlReason}. ` +
        `Ensure the certificate's AIA/CRL endpoints are reachable, or supply pre-collected responses.`,
      "RevocationCheck",
    );
  }
}
