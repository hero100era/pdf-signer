// src/utils/CertificateUtils.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { BufferUtils } from "./BufferUtils.js";
import { defaultLogger } from "./Logger.js";
import { ValidationError } from "./Errors.js";
import {
  CERTIFICATE_ATTRIBUTES,
  CERTIFICATE_EXTENSIONS,
  QC_STATEMENT_OIDS,
  PUBLIC_KEY_ALGORITHMS,
  EC_CURVE_INFO,
} from "../core/oids.js";

/**
 * Unified certificate utilities.
 * Consolidates formatting, attributes, and chain operations.
 */
export class CertificateUtils {
  // ─────────────────────────────────────────────────────────────────────────
  // Format Conversion (from CertificateFormatter)
  // ─────────────────────────────────────────────────────────────────────────

  static fromPem(pem) {
    if (typeof pem !== "string" || !pem.trim()) {
      throw new ValidationError("Certificate PEM must be a non-empty string");
    }
    const firstMatch = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/);
    const block = firstMatch ? firstMatch[0] : pem;
    const b64 = block.replace(/(-----(BEGIN|END) CERTIFICATE-----|[\s\r\n])/g, "");
    const der = Buffer.from(b64, "base64");
    return pkijs.Certificate.fromBER(BufferUtils.toArrayBuffer(der));
  }

  static toPem(cert) {
    const der = cert.toSchema().toBER(false);
    const b64 = Buffer.from(der).toString("base64");
    const matches = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN CERTIFICATE-----\n${matches.join("\n")}\n-----END CERTIFICATE-----`;
  }

  static fromDer(der) {
    return pkijs.Certificate.fromBER(BufferUtils.toArrayBuffer(der));
  }

  static toDer(cert) {
    return Buffer.from(cert.toSchema().toBER(false));
  }

  static parsePemChain(pemChain) {
    if (typeof pemChain !== "string" || !pemChain.trim()) return [];
    const pemRegex = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
    const matches = pemChain.match(pemRegex) || [];
    return matches.map((pem) => this.fromPem(pem));
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Attribute Access (from CertificateAttributes)
  // ─────────────────────────────────────────────────────────────────────────

  static getAttribute(cert, oid) {
    const attribute = cert.subject.typesAndValues.find((tv) => tv.type === oid);
    return attribute?.value.valueBlock.value || "";
  }

  static getSubjectCN(cert) {
    return this.getAttribute(cert, CERTIFICATE_ATTRIBUTES.COMMON_NAME) || "Unknown";
  }

  static getSubjectHex(cert) {
    return Buffer.from(cert.subject.toSchema().toBER(false)).toString("hex");
  }

  static getIssuerHex(cert) {
    return Buffer.from(cert.issuer.toSchema().toBER(false)).toString("hex");
  }

  static isCA(cert) {
    const ext = cert.extensions?.find((e) => e.extnID === CERTIFICATE_EXTENSIONS.BASIC_CONSTRAINTS);
    if (!ext) return false;
    try {
      const asn1 = asn1js.fromBER(ext.extnValue.valueBlock.valueHex);
      if (asn1.offset === -1) {
        defaultLogger.trace(`[CertificateUtils] Malformed BasicConstraints: ASN.1 parsing failed`);
        return false;
      }
      const bc = asn1.result;
      return bc.valueBlock.value.length > 0 && bc.valueBlock.value[0].valueBlock.value === true;
    } catch (e) {
      defaultLogger.trace(`[CertificateUtils] Failed to parse BasicConstraints: ${e.message}`);
      return false;
    }
  }

  static isExpired(cert, referenceDate = new Date()) {
    return referenceDate > cert.notAfter.value;
  }

  static isNotYetValid(cert, referenceDate = new Date()) {
    return referenceDate < cert.notBefore.value;
  }

  static getQCStatements(cert) {
    const ext = cert.extensions?.find((e) => e.extnID === CERTIFICATE_EXTENSIONS.QC_STATEMENTS);
    const result = {
      isQualified: false,
      onQSCD: false,
      pdsUrls: [],
      types: [],
    };

    if (!ext) return result;

    try {
      const asn1 = asn1js.fromBER(ext.extnValue.valueBlock.valueHex);
      if (asn1.offset === -1) return result;

      // qcStatements ::= SEQUENCE OF QC-STATEMENT
      const statements = asn1.result.valueBlock.value;
      for (const statement of statements) {
        const oid = statement.valueBlock.value[0].valueBlock.toString();

        if (oid === QC_STATEMENT_OIDS.QC_COMPLIANCE) {
          result.isQualified = true;
        } else if (oid === QC_STATEMENT_OIDS.QC_SSCD) {
          result.onQSCD = true;
        } else if (oid === QC_STATEMENT_OIDS.QC_PDS) {
          // Parse PDS URLs
          try {
            const pdsSeq = statement.valueBlock.value[1].valueBlock.value;
            for (const pdsEntry of pdsSeq) {
              const url = pdsEntry.valueBlock.value[0].valueBlock.value;
              result.pdsUrls.push(url);
            }
          } catch (e) {
            defaultLogger.trace(`[CertificateUtils] Failed to parse PDS URLs: ${e.message}`);
          }
        } else if (oid === QC_STATEMENT_OIDS.QC_TYPE) {
          // Parse QC Types
          try {
            const typeSeq = statement.valueBlock.value[1].valueBlock.value;
            for (const typeItem of typeSeq) {
              result.types.push(typeItem.valueBlock.toString());
            }
          } catch (e) {
            defaultLogger.trace(`[CertificateUtils] Failed to parse QC Types: ${e.message}`);
          }
        }
      }
    } catch (e) {
      defaultLogger.trace(
        `[CertificateUtils] Failed to parse QC Statements extension: ${e.message}`,
      );
    }

    return result;
  }

  /**
   * Get public key information (algorithm and bit length)
   * @param {pkijs.Certificate} cert
   * @returns {Object} { algorithm, bitLength, curve }
   */
  static getPublicKeyInfo(cert) {
    const spki = cert.subjectPublicKeyInfo;
    const algOid = spki.algorithm.algorithmId;

    let algorithm = "unknown";
    let bitLength = 0;
    let curve = null;

    if (algOid === PUBLIC_KEY_ALGORITHMS.RSA || algOid === PUBLIC_KEY_ALGORITHMS.RSASSA_PSS) {
      algorithm = "RSA";
      try {
        const rsaKey = asn1js.fromBER(spki.subjectPublicKey.valueBlock.valueHex);
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        const modulus = rsaKey.result.valueBlock.value[0];
        const rawBytes = new Uint8Array(modulus.valueBlock.valueHex);
        let firstNonZero = 0;
        while (firstNonZero < rawBytes.length && rawBytes[firstNonZero] === 0) {
          firstNonZero++;
        }
        if (firstNonZero < rawBytes.length) {
          const remaining = rawBytes.length - firstNonZero;
          bitLength = (remaining - 1) * 8 + (32 - Math.clz32(rawBytes[firstNonZero]));
        }
      } catch (e) {
        defaultLogger.trace(`[CertificateUtils] Failed to parse RSA public key: ${e.message}`);
        bitLength = 0;
      }
    } else if (algOid === PUBLIC_KEY_ALGORITHMS.ECDSA) {
      algorithm = "ECDSA";
      const params = spki.algorithm.algorithmParams;
      if (params instanceof asn1js.ObjectIdentifier) {
        const curveOid = params.valueBlock.toString();
        if (EC_CURVE_INFO[curveOid]) {
          bitLength = EC_CURVE_INFO[curveOid].length;
          curve = EC_CURVE_INFO[curveOid].name;
        } else {
          curve = curveOid;
        }
      }
    } else if (algOid === PUBLIC_KEY_ALGORITHMS.ED25519) {
      algorithm = "ECDSA";
      bitLength = 256;
      curve = "Ed25519";
    }

    return { algorithm, bitLength, curve };
  }

  // ─────────────────────────────────────────────────────────────────────────
  // Chain Operations (from CertificateChain)
  // ─────────────────────────────────────────────────────────────────────────

  /**
   * Initialize provider certificates from a sorted chain.
   *
   * @param {import("../providers/BaseProvider.js").BaseProvider} provider
   * @param {pkijs.Certificate|pkijs.Certificate[]|string|string[]} certs
   * @returns {pkijs.Certificate[]}
   */
  static normalizeCertificates(certs) {
    if (!certs) return [];
    if (typeof certs === "string") return this.parsePemChain(certs);
    if (Array.isArray(certs)) {
      return certs.flatMap((entry) =>
        typeof entry === "string" ? this.parsePemChain(entry) : [entry],
      );
    }
    return [certs];
  }

  /**
   * Deduplicate certificates by DER bytes and sort leaf-first.
   * @param {pkijs.Certificate[]} certs
   * @returns {pkijs.Certificate[]}
   */
  static deduplicateAndSortChain(certs) {
    const seenDer = new Set();
    const uniqueCerts = [];
    for (const cert of certs) {
      const derHex = this.toDer(cert).toString("hex");
      if (!seenDer.has(derHex)) {
        seenDer.add(derHex);
        uniqueCerts.push(cert);
      }
    }
    return this.sortChain(uniqueCerts);
  }

  /**
   * Extract Extended Key Usage OIDs from a certificate.
   * @param {pkijs.Certificate} cert
   * @returns {string[]}
   */
  static getExtendedKeyUsages(cert) {
    const ekuExt = cert?.extensions?.find(
      (e) => e.extnID === CERTIFICATE_EXTENSIONS.EXTENDED_KEY_USAGE,
    );
    if (!ekuExt) return [];
    try {
      const parsed = asn1js.fromBER(ekuExt.extnValue.valueBlock.valueHex);
      if (parsed.offset === -1) return [];
      return parsed.result.valueBlock.value.map((v) => v.valueBlock.toString());
    } catch {
      return [];
    }
  }

  static sortChain(certs) {
    if (certs.length <= 1) return certs;

    const subjectHexMap = new Map(certs.map((c) => [c, this.getSubjectHex(c)]));
    const issuerHexMap = new Map(certs.map((c) => [c, this.getIssuerHex(c)]));

    const sorted = [];
    const remaining = [...certs];

    let leaf = remaining.find((cert) => !this.isCA(cert));
    if (!leaf) {
      leaf = remaining.find((cert) => {
        const sHex = subjectHexMap.get(cert);
        return !remaining.some((other) => other !== cert && issuerHexMap.get(other) === sHex);
      });
    }
    if (!leaf) leaf = remaining[0];

    sorted.push(leaf);
    remaining.splice(remaining.indexOf(leaf), 1);

    while (remaining.length > 0) {
      const current = sorted[sorted.length - 1];
      const iHex = issuerHexMap.get(current);
      const nextIndex = remaining.findIndex((c) => subjectHexMap.get(c) === iHex);
      if (nextIndex === -1) break;

      const next = remaining[nextIndex];
      sorted.push(next);
      remaining.splice(nextIndex, 1);

      const nextSubjectHex = subjectHexMap.get(next);
      const nextIssuerHex = issuerHexMap.get(next);
      if (nextSubjectHex === nextIssuerHex) break;
    }

    sorted.push(...remaining);
    return sorted;
  }

  /**
   * Validate a certificate chain
   * @param {pkijs.Certificate[]} chain
   * @param {Object} [options]
   * @param {boolean} [options.verifySignatures=true] - Perform cryptographic signature checks
   * @param {pkijs.Certificate[]} [options.trustedRoots=[]] - Trusted root certificates
   * @param {Date} [options.checkDate] - Reference date for validity checks
   * @returns {Promise<Object>} { valid, reason }
   */
  static async validateChain(
    chain,
    { verifySignatures = true, trustedRoots = [], checkDate = new Date() } = {},
  ) {
    if (!chain || chain.length === 0) {
      return { valid: false, reason: "Empty certificate chain" };
    }

    // Basic sanity checks
    for (const cert of chain) {
      if (this.isExpired(cert, checkDate)) {
        return {
          valid: false,
          reason: `Certificate expired: ${this.getSubjectCN(cert)}`,
        };
      }
      if (this.isNotYetValid(cert, checkDate)) {
        return {
          valid: false,
          reason: `Certificate not yet valid: ${this.getSubjectCN(cert)}`,
        };
      }
    }

    for (let i = 0; i < chain.length - 1; i++) {
      if (this.getIssuerHex(chain[i]) !== this.getSubjectHex(chain[i + 1])) {
        return {
          valid: false,
          reason: `Chain broken between ${this.getSubjectCN(chain[i])} and ${this.getSubjectCN(chain[i + 1])}`,
        };
      }
    }

    // Cryptographic verification
    if (verifySignatures) {
      try {
        const engine = new pkijs.CertificateChainValidationEngine({
          checkDate,
          certs: chain,
          trustedCerts: trustedRoots,
        });

        const result = await engine.verify();
        if (!result.result) {
          return {
            valid: false,
            reason: `Chain signature verification failed: ${result.resultMessage}`,
          };
        }

        // Manual Path Length Constraint Check
        for (let i = 1; i < chain.length; i++) {
          const cert = chain[i];
          const bcExt = cert.extensions?.find(
            (e) => e.extnID === CERTIFICATE_EXTENSIONS.BASIC_CONSTRAINTS,
          );
          if (bcExt) {
            const parsed = asn1js.fromBER(bcExt.extnValue.valueBlock.valueHex);
            if (parsed.offset === -1) {
              return {
                valid: false,
                reason: `Malformed BasicConstraints extension on ${this.getSubjectCN(cert)}`,
              };
            }
            const bc = parsed.result;
            // pathLenConstraint INTEGER OPTIONAL
            const pathLenNode = bc.valueBlock?.value?.find((v) => v instanceof asn1js.Integer);
            if (pathLenNode) {
              const pathLen = pathLenNode.valueBlock.valueDec;
              const distanceToLeaf = i - 1;
              if (distanceToLeaf > pathLen) {
                return {
                  valid: false,
                  reason:
                    `Path length constraint exceeded at ${this.getSubjectCN(cert)}. ` +
                    `Limit: ${pathLen}, Current: ${distanceToLeaf}`,
                };
              }
            }
          }
        }
      } catch (e) {
        return {
          valid: false,
          reason: `Verification engine error: ${e.message}`,
        };
      }
    }

    return { valid: true };
  }
}
