// src/utils/CRLChecker.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { BufferUtils } from "./BufferUtils.js";
import { RevocationChecker } from "./RevocationChecker.js";
import { CERTIFICATE_EXTENSIONS } from "../core/oids.js";

export class CRLChecker extends RevocationChecker {
  constructor(options = {}) {
    super({
      envTimeoutVar: "CRL_TIMEOUT",
      defaultTimeout: 20000,
      ...options,
    });
  }

  get _name() {
    return "CRL";
  }
  get _noUrlReason() {
    return "No CRL Distribution Point";
  }

  async _checkWithUrl(url, cert, issuerCert) {
    const { buffer: crlBuffer } = await this._fetchBuffer(
      url,
      {
        method: "GET",
      },
      this.timeout,
    );

    const crl = pkijs.CertificateRevocationList.fromBER(BufferUtils.toArrayBuffer(crlBuffer));

    const isValid = await crl.verify({ issuerCertificate: issuerCert });
    if (!isValid) {
      this.logger.warn("CRL signature verification failed");
      return { status: RevocationChecker.STATUS.UNKNOWN, reason: "CRL signature invalid" };
    }

    let isRevoked = false;
    if (crl.revokedCertificates) {
      const serialHex = cert.serialNumber.valueBlock.toHexString();
      isRevoked = crl.revokedCertificates.some(
        (rc) => rc.userCertificate.valueBlock.toHexString() === serialHex,
      );
    }

    return {
      status: isRevoked ? RevocationChecker.STATUS.REVOKED : RevocationChecker.STATUS.GOOD,
      responseBytes: crlBuffer,
    };
  }

  _getUrl(cert) {
    const cdp = cert.extensions?.find(
      (ext) => ext.extnID === CERTIFICATE_EXTENSIONS.CRL_DISTRIBUTION_POINTS,
    );
    if (!cdp) return null;

    try {
      const asn1 = asn1js.fromBER(cdp.extnValue.valueBlock.valueHex).result;
      for (const dp of asn1.valueBlock.value) {
        const distPoint = dp.valueBlock.value.find((v) => v.idBlock.tagNumber === 0);
        if (!distPoint) continue;

        const fullName = distPoint.valueBlock.value[0];
        if (!fullName || fullName.idBlock.tagNumber !== 0) continue;

        for (const gn of fullName.valueBlock.value) {
          // GeneralName choice [6] uniformResourceIdentifier
          if (gn.idBlock.tagNumber === 6) {
            // IA5String — prefer parsed value, fall back to hex-decoded string.
            if (typeof gn.valueBlock.value === "string") return gn.valueBlock.value;
            return Buffer.from(gn.valueBlock.valueHex).toString("utf-8");
          }
        }
      }
    } catch (e) {
      this.logger.trace(`[CRLChecker] Failed to parse CRL Distribution Points: ${e.message}`);
    }
    return null;
  }
}
