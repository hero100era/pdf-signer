import { PDFName, PDFRef } from "pdf-lib";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { ValidationError, ProviderError } from "../utils/Errors.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { CRLChecker } from "../utils/CRLChecker.js";
import { defaultLogger } from "../utils/Logger.js";
import { computeVriHash } from "./algorithms.js";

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
   * Collects immutable per-certificate results in chain order, then merges.
   * This preserves deterministic ordering of certs/OCSPs/CRLs.
   */
  async fetchLtvData(certChainPems, options = {}) {
    const pkijsChain = certChainPems.map((pem) => CertificateUtils.fromPem(pem));
    const certs = pkijsChain.map((cert) => CertificateUtils.toDer(cert));

    // Collect per-cert results as an array (index-preserved order)
    const certResults = Array.from({ length: pkijsChain.length - 1 }, () => null);
    const failedChecks = [];

    const revocationPromises = pkijsChain.slice(0, -1).map((cert, i) => {
      const issuer = pkijsChain[i + 1];
      return this._checkRevocation(cert, issuer, i, options)
        .then((res) => {
          certResults[i] = res;
        })
        .catch((e) => {
          if (e instanceof ValidationError) throw e;
          const cn = CertificateUtils.getSubjectCN(cert);
          const msg = `Revocation check failed for cert ${i} (${cn}): ${e.message}`;
          failedChecks.push({ certIndex: i, cn, reason: msg });
          this.logger.warn(msg);
          if (options.strictLTV) {
            throw new ProviderError(msg, "RevocationCheck", e);
          }
        });
    });

    await Promise.all(revocationPromises);

    if (failedChecks.length > 0 && !options.strictLTV) {
      this.logger.warn(
        `[LtvManager] LTV data incomplete: ${failedChecks.length} certificate(s) failed revocation check.`,
      );
    }

    // Merge results in chain order for deterministic output
    const ocsps = [];
    const crls = [];
    for (const res of certResults) {
      if (!res) continue;
      if (res.ocsps) ocsps.push(...res.ocsps);
      if (res.crls) crls.push(...res.crls);
    }

    return { certs, ocsps, crls };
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
    throw new Error(`OCSP=${ocspReason}, CRL=${crlReason}`);
  }

  /**
   * Add VRI entry to DSS.
   * @param {PDFDocument} pdfDoc
   * @param {Buffer} cmsSignature
   * @param {object} ltvData
   * @param {import("./DssRepository.js").DssRepository} dssRepository
   */
  addVriEntry(pdfDoc, cmsSignature, ltvData, dssRepository) {
    if (!ltvData) return;

    const sigHash = computeVriHash(cmsSignature);
    dssRepository.addVRI(pdfDoc, sigHash, ltvData);

    const dssRef = pdfDoc.catalog.get(PDFName.of("DSS"));
    const modifiedRefs = [pdfDoc.catalog.ref];
    if (dssRef instanceof PDFRef) modifiedRefs.push(dssRef);

    return modifiedRefs;
  }
}
