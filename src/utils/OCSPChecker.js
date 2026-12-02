// src/utils/OCSPChecker.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { BufferUtils } from "./BufferUtils.js";
import { RevocationChecker } from "./RevocationChecker.js";
import {
  CERTIFICATE_EXTENSIONS,
  SIGNATURE_ALGORITHMS,
  PUBLIC_KEY_ALGORITHMS,
  OCSP_OIDS,
  DEPRECATED_ALGORITHMS,
} from "../core/oids.js";

const CLOCK_SKEW_MS = 5 * 60 * 1000; // 5 minutes

export class OCSPChecker extends RevocationChecker {
  constructor(options = {}) {
    super({
      envTimeoutVar: "OCSP_TIMEOUT",
      defaultTimeout: 10000,
      maxBytes: 256 * 1024, // 256 KB
      ...options,
    });
    this.trustedRoots = options.trustedRoots || [];
  }

  get _name() {
    return "OCSP";
  }
  get _noUrlReason() {
    return "No OCSP URL";
  }

  async _checkWithUrl(url, cert, issuerCert) {
    const hashAlgo = this._selectOCSPHashAlgorithm(issuerCert);
    this.logger.trace(`Using ${hashAlgo} for OCSP request`);

    const ocspReq = new pkijs.OCSPRequest();
    await ocspReq.createForCertificate(cert, {
      hashAlgorithm: hashAlgo,
      issuerCertificate: issuerCert,
    });

    const ocspRequestBuffer = Buffer.from(ocspReq.toSchema().toBER(false));

    const { buffer: responseBuffer } = await this._fetchBuffer(
      url,
      {
        method: "POST",
        headers: { "Content-Type": "application/ocsp-request" },
        body: ocspRequestBuffer,
      },
      this.timeout,
    );

    const ocspRes = pkijs.OCSPResponse.fromBER(BufferUtils.toArrayBuffer(responseBuffer));

    // 1. Ensure OCSPResponseStatus is successful (0)
    const statusDec = ocspRes.responseStatus?.valueBlock?.valueDec;
    if (statusDec !== 0) {
      this.logger.warn(`OCSP responder returned non-successful status: ${statusDec}`);
      return {
        status: RevocationChecker.STATUS.UNKNOWN,
        reason: `OCSP responder status ${statusDec}`,
      };
    }

    // 2. Cryptographically verify OCSP response signature against issuer/trusted roots
    if (!ocspRes.responseBytes?.response) {
      return { status: RevocationChecker.STATUS.UNKNOWN, reason: "Missing OCSP responseBytes" };
    }

    const basicRes = pkijs.BasicOCSPResponse.fromBER(
      ocspRes.responseBytes.response.valueBlock.valueHex,
    );
    const trustedCerts = issuerCert ? [issuerCert, ...this.trustedRoots] : [...this.trustedRoots];
    const sigValid = await basicRes.verify({ trustedCerts });
    if (!sigValid) {
      this.logger.warn("OCSP response signature verification failed");
      return {
        status: RevocationChecker.STATUS.UNKNOWN,
        reason: "OCSP response signature invalid",
      };
    }

    // 3. Check response freshness (thisUpdate / nextUpdate) on matching SingleResponse
    const now = Date.now();
    const responses = basicRes.tbsResponseData?.responses || [];
    if (responses.length > 0) {
      const targetSerial = BufferUtils.stripAsn1LeadingZeros(
        Buffer.from(cert.serialNumber.valueBlock.valueHex),
      ).toString("hex");
      const matchingSingle = responses.find(
        (r) =>
          BufferUtils.stripAsn1LeadingZeros(
            Buffer.from(r.certID.serialNumber.valueBlock.valueHex),
          ).toString("hex") === targetSerial,
      );
      if (matchingSingle) {
        if (
          matchingSingle.thisUpdate &&
          matchingSingle.thisUpdate.getTime() > now + CLOCK_SKEW_MS
        ) {
          return {
            status: RevocationChecker.STATUS.UNKNOWN,
            reason: "OCSP response thisUpdate is in the future",
          };
        }
        if (
          matchingSingle.nextUpdate &&
          matchingSingle.nextUpdate.getTime() < now - CLOCK_SKEW_MS
        ) {
          return {
            status: RevocationChecker.STATUS.UNKNOWN,
            reason: "OCSP response is expired (past nextUpdate)",
          };
        }
      }
    }

    const result = await ocspRes.getCertificateStatus(cert, issuerCert);
    this.logger.trace(`OCSP status result: ${JSON.stringify(result)}`);

    return {
      status: RevocationChecker.STATUS_MAP[result.status] || RevocationChecker.STATUS.UNKNOWN,
      responseBytes: responseBuffer,
    };
  }

  _getUrl(cert) {
    const aia = cert.extensions?.find(
      (ext) => ext.extnID === CERTIFICATE_EXTENSIONS.AUTHORITY_INFO_ACCESS,
    );
    if (!aia) return null;

    try {
      const parsed = asn1js.fromBER(aia.extnValue.valueBlock.valueHex);
      if (parsed.offset === -1) return null;
      const aiaAsn1 = parsed.result;
      for (const desc of aiaAsn1.valueBlock.value) {
        const method = desc.valueBlock.value[0].valueBlock.toString();
        if (method === OCSP_OIDS.ACCESS_METHOD) {
          const location = desc.valueBlock.value[1];
          if (location.idBlock.tagNumber === 6) {
            const uri =
              typeof location.valueBlock.value === "string"
                ? location.valueBlock.value
                : Buffer.from(location.valueBlock.valueHex).toString("utf-8");
            if (/^https?:\/\//i.test(uri)) {
              return uri;
            }
          }
        }
      }
    } catch (e) {
      this.logger.trace(`[OCSPChecker] Failed to parse AIA extension: ${e.message}`);
    }
    return null;
  }

  /**
   * Select appropriate hash algorithm for OCSP request.
   * Defaults to SHA-256 for modern algorithms; only uses SHA-1 for legacy SHA-1 issuers.
   * @private
   */
  _selectOCSPHashAlgorithm(issuerCert) {
    const OID_ALGORITHM_MAP = {
      [SIGNATURE_ALGORITHMS.SHA256_WITH_RSA]: "SHA-256",
      [SIGNATURE_ALGORITHMS.SHA384_WITH_RSA]: "SHA-256",
      [SIGNATURE_ALGORITHMS.SHA512_WITH_RSA]: "SHA-256",
      [SIGNATURE_ALGORITHMS.RSASSA_PSS]: "SHA-256",
      [SIGNATURE_ALGORITHMS.SHA256_WITH_ECDSA]: "SHA-256",
      [SIGNATURE_ALGORITHMS.SHA384_WITH_ECDSA]: "SHA-256",
      [SIGNATURE_ALGORITHMS.SHA512_WITH_ECDSA]: "SHA-256",
      [PUBLIC_KEY_ALGORITHMS.ED25519]: "SHA-256",
      [DEPRECATED_ALGORITHMS.SHA1_WITH_RSA_PKCS1]: "SHA-1",
      [DEPRECATED_ALGORITHMS.SHA1_WITH_RSA]: "SHA-1",
    };

    try {
      if (!issuerCert?.signatureAlgorithm) return "SHA-256";
      const algId = issuerCert.signatureAlgorithm.algorithmId;
      if (!OID_ALGORITHM_MAP[algId]) {
        this.logger.warn(
          `Unknown issuer signature algorithm OID ${algId}, falling back to SHA-1 for OCSP`,
        );
      }
      return OID_ALGORITHM_MAP[algId] || "SHA-1";
    } catch (error) {
      this.logger.trace(`Error detecting hash algorithm, defaulting to SHA-256: ${error.message}`);
      return "SHA-256";
    }
  }
}
