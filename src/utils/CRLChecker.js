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
      maxBytes: 20 * 1024 * 1024, // 20 MB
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

    // 1. Check CRL freshness (thisUpdate / nextUpdate)
    const freshnessFailure = RevocationChecker.checkFreshness(
      crl.thisUpdate?.value,
      crl.nextUpdate?.value,
      "CRL",
    );
    if (freshnessFailure) return freshnessFailure;

    // 2. Reject delta CRLs (incomplete revocation lists)
    const hasDeltaIndicator = crl.crlExtensions?.extensions?.some(
      (ext) => ext.extnID === CERTIFICATE_EXTENSIONS.DELTA_CRL_INDICATOR,
    );
    if (hasDeltaIndicator) {
      return { status: RevocationChecker.STATUS.UNKNOWN, reason: "Delta CRL is not supported" };
    }

    // 3. Compare normalized serial numbers (strips DER sign-padding 0x00 and normalizes case)
    let isRevoked = false;
    if (crl.revokedCertificates) {
      const serialHex = BufferUtils.stripAsn1LeadingZeros(
        Buffer.from(cert.serialNumber.valueBlock.valueHex),
      )
        .toString("hex")
        .toLowerCase();
      isRevoked = crl.revokedCertificates.some((rc) => {
        const revokedSerialHex = BufferUtils.stripAsn1LeadingZeros(
          Buffer.from(rc.userCertificate.valueBlock.valueHex),
        )
          .toString("hex")
          .toLowerCase();
        return revokedSerialHex === serialHex;
      });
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
      const parsed = asn1js.fromBER(cdp.extnValue.valueBlock.valueHex);
      if (parsed.offset === -1) return null;
      const asn1 = parsed.result;
      for (const dp of asn1.valueBlock.value) {
        const distPoint = dp.valueBlock.value.find((v) => v.idBlock.tagNumber === 0);
        if (!distPoint) continue;

        const fullName = distPoint.valueBlock.value[0];
        if (!fullName || fullName.idBlock.tagNumber !== 0) continue;

        for (const gn of fullName.valueBlock.value) {
          const uri = RevocationChecker.extractHttpUri(gn);
          if (uri) return uri;
        }
      }
    } catch (e) {
      this.logger.trace(`[CRLChecker] Failed to parse CRL Distribution Points: ${e.message}`);
    }
    return null;
  }
}
