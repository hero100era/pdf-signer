import crypto from "crypto";
import { PDFName, PDFRef } from "pdf-lib";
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
        this.ocspChecker =
            deps.ocspChecker || new OCSPChecker({ logger: this.logger });
        this.crlChecker =
            deps.crlChecker || new CRLChecker({ logger: this.logger });
    }

    /**
     * Fetch revocation data for a certificate chain.
     */
    async fetchLtvData(certChainPems, options = {}) {
        const pkijsChain = certChainPems.map((pem) =>
            CertificateUtils.fromPem(pem),
        );
        const certs = pkijsChain.map((cert) => CertificateUtils.toDer(cert));

        const ocsps = [];
        const crls = [];
        const failedChecks = [];

        const revocationPromises = [];
        for (let i = 0; i < pkijsChain.length - 1; i++) {
            const cert = pkijsChain[i];
            const issuer = pkijsChain[i + 1];

            revocationPromises.push(
                this._checkRevocation(cert, issuer, i, options)
                    .then((res) => {
                        if (res.ocsps) ocsps.push(...res.ocsps);
                        if (res.crls) crls.push(...res.crls);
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
                    }),
            );
        }

        await Promise.all(revocationPromises);

        if (failedChecks.length > 0 && !options.strictLTV) {
            this.logger.warn(
                `[LtvManager] LTV data incomplete: ${failedChecks.length} certificate(s) failed revocation check.`,
            );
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

        this.logger.info(
            `OCSP not available or failed for cert ${index}, trying CRL...`,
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

        throw new Error(
            `OCSP=${res?.reason || "failed"}, CRL=${crlRes?.reason || "failed"}`,
        );
    }

    /**
     * Add VRI entry to DSS.
     */
    addVriEntry(pdfDoc, cmsSignature, ltvData, formHandler) {
        if (!ltvData) return;

        const sigHash = crypto
            .createHash("sha1")
            .update(cmsSignature)
            .digest("hex");

        formHandler.addVRI(pdfDoc, sigHash, ltvData);

        const dssRef = pdfDoc.catalog.get(PDFName.of("DSS"));
        const modifiedRefs = [pdfDoc.catalog.ref];
        if (dssRef instanceof PDFRef) modifiedRefs.push(dssRef);

        return modifiedRefs;
    }
}
