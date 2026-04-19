// src/utils/CertificateUtils.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { BufferUtils } from "./BufferUtils.js";
import {
  CERTIFICATE_ATTRIBUTES,
  CERTIFICATE_EXTENSIONS,
  EXTENDED_KEY_USAGES,
  EIDAS_POLICY_OIDS,
  QC_STATEMENT_OIDS as CORE_QC_STATEMENT_OIDS,
} from "../core/oids.js";

// Re-export under original names for backward compatibility
export const ATTRIBUTE_OIDS = CERTIFICATE_ATTRIBUTES;
export const EXTENSION_OIDS = CERTIFICATE_EXTENSIONS;
export const EKU_OIDS = EXTENDED_KEY_USAGES;
export const POLICY_OIDS = EIDAS_POLICY_OIDS;
export const QC_STATEMENT_OIDS = CORE_QC_STATEMENT_OIDS;

/**
 * Unified certificate utilities.
 * Consolidates formatting, attributes, and chain operations.
 */
export class CertificateUtils {
    // ─────────────────────────────────────────────────────────────────────────
    // Format Conversion (from CertificateFormatter)
    // ─────────────────────────────────────────────────────────────────────────

    static fromPem(pem) {
        const b64 = pem.replace(/(-----(BEGIN|END) CERTIFICATE-----|[\s\r\n])/g, "");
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
        const pemRegex = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
        const matches = pemChain.match(pemRegex) || [];
        return matches.map(pem => this.fromPem(pem));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Attribute Access (from CertificateAttributes)
    // ─────────────────────────────────────────────────────────────────────────

    static getAttribute(cert, oid) {
        const attribute = cert.subject.typesAndValues.find(tv => tv.type === oid);
        return attribute?.value.valueBlock.value || "";
    }

    static getSubjectCN(cert) {
        return this.getAttribute(cert, ATTRIBUTE_OIDS.COMMON_NAME) || "Unknown";
    }

    static getIssuerCN(cert) {
        const attribute = cert.issuer.typesAndValues.find(tv => tv.type === ATTRIBUTE_OIDS.COMMON_NAME);
        return attribute?.value.valueBlock.value || "Unknown";
    }

    static getSubjectHex(cert) {
        return Buffer.from(cert.subject.toSchema().toBER(false)).toString("hex");
    }

    static getIssuerHex(cert) {
        return Buffer.from(cert.issuer.toSchema().toBER(false)).toString("hex");
    }

    static isCA(cert) {
        const ext = cert.extensions?.find(e => e.extnID === EXTENSION_OIDS.BASIC_CONSTRAINTS);
        if (!ext) return false;
        try {
            const bc = asn1js.fromBER(ext.extnValue.valueBlock.valueHex).result;
            return bc.valueBlock.value.length > 0 && bc.valueBlock.value[0].valueBlock.value === true;
        } catch {
            return false;
        }
    }

    static isExpired(cert) {
    const now = new Date();
    return now > cert.notAfter.value;
  }

  static isNotYetValid(cert) {
    return new Date() < cert.notBefore.value;
  }


    static isQualified(cert) {
        const stats = this.getQCStatements(cert);
        return stats.isQualified;
    }

    static getQCStatements(cert) {
        const ext = cert.extensions?.find(e => e.extnID === EXTENSION_OIDS.QC_STATEMENTS);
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
                    } catch {}
                } else if (oid === QC_STATEMENT_OIDS.QC_TYPE) {
                    // Parse QC Types
                    try {
                        const typeSeq = statement.valueBlock.value[1].valueBlock.value;
                        for (const typeItem of typeSeq) {
                            result.types.push(typeItem.valueBlock.toString());
                        }
                    } catch {}
                }
            }
        } catch (e) {
            // Silently fail if parsing fails for non-critical info
        }

        return result;
    }

    static isSelfSigned(cert) {
        return this.getSubjectHex(cert) === this.getIssuerHex(cert);
    }

    static getSerialNumber(cert) {
        return cert.serialNumber.valueBlock.toHexString();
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

        if (algOid === "1.2.840.113549.1.1.1") { // rsaEncryption
            algorithm = "RSA";
            try {
                const rsaKey = asn1js.fromBER(spki.subjectPublicKey.valueBlock.valueHex);
                // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
                const modulus = rsaKey.result.valueBlock.value[0];
                bitLength = (modulus.valueBlock.valueHex.byteLength * 8);
                // Handle cases where the first byte is 0x00 (leading zero for twos complement positive)
                if (new Uint8Array(modulus.valueBlock.valueHex)[0] === 0) {
                    bitLength -= 8;
                }
            } catch {
                bitLength = 0;
            }
        } else if (algOid === "1.2.840.10045.2.1") { // id-ecPublicKey
            algorithm = "ECDSA";
            const params = spki.algorithm.algorithmParams;
            if (params instanceof asn1js.ObjectIdentifier) {
                const curveOid = params.valueBlock.toString();
                // Map OID to curve name/length
                const curves = {
                    "1.2.840.10045.3.1.7": { name: "P-256", length: 256 },
                    "1.3.132.0.34": { name: "P-384", length: 384 },
                    "1.3.132.0.35": { name: "P-521", length: 521 },
                    "1.3.101.112": { name: "Ed25519", length: 256 },
                };
                if (curves[curveOid]) {
                    bitLength = curves[curveOid].length;
                    curve = curves[curveOid].name;
                } else {
                    curve = curveOid;
                }
            }
        }

        return { algorithm, bitLength, curve };
    }

    static getInfo(cert) {
        const qc = this.getQCStatements(cert);
        return {
            subject: {
                CN: this.getAttribute(cert, ATTRIBUTE_OIDS.COMMON_NAME),
                O: this.getAttribute(cert, ATTRIBUTE_OIDS.ORGANIZATION),
                OU: this.getAttribute(cert, ATTRIBUTE_OIDS.ORGANIZATIONAL_UNIT),
                C: this.getAttribute(cert, ATTRIBUTE_OIDS.COUNTRY),
                E: this.getAttribute(cert, ATTRIBUTE_OIDS.EMAIL),
            },
            issuer: {
                CN: this.getIssuerCN(cert),
                O: cert.issuer.typesAndValues.find(tv => tv.type === ATTRIBUTE_OIDS.ORGANIZATION)?.value.valueBlock.value || "",
                C: cert.issuer.typesAndValues.find(tv => tv.type === ATTRIBUTE_OIDS.COUNTRY)?.value.valueBlock.value || "",
            },
            serialNumber: this.getSerialNumber(cert),
            validity: {
                notBefore: cert.notBefore.value,
                notAfter: cert.notAfter.value,
            },
            isCA: this.isCA(cert),
            isSelfSigned: this.isSelfSigned(cert),
            isExpired: this.isExpired(cert),
            eidas: {
                isQualified: qc.isQualified,
                onQSCD: qc.onQSCD,
                pdsUrls: qc.pdsUrls,
                types: qc.types,
            }
        };
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Chain Operations (from CertificateChain)
    // ─────────────────────────────────────────────────────────────────────────

    static sortChain(certs) {
        if (certs.length <= 1) return certs;

        const sorted = [];
        const remaining = [...certs];

        // Find leaf certificate
        let leaf = remaining.find(cert => !this.isCA(cert));
        if (!leaf) {
            leaf = remaining.find(cert => {
                const sHex = this.getSubjectHex(cert);
                return !remaining.some(other => other !== cert && this.getIssuerHex(other) === sHex);
            });
        }
        if (!leaf) leaf = remaining[0];

        sorted.push(leaf);
        remaining.splice(remaining.indexOf(leaf), 1);

        while (remaining.length > 0) {
            const current = sorted[sorted.length - 1];
            const iHex = this.getIssuerHex(current);
            const nextIndex = remaining.findIndex(c => this.getSubjectHex(c) === iHex);
            if (nextIndex === -1) break;

            const next = remaining[nextIndex];
            sorted.push(next);
            remaining.splice(nextIndex, 1);

            if (this.isSelfSigned(next)) break;
        }

        sorted.push(...remaining);
        return sorted;
    }

    /**
     * Validate a certificate chain
     * @param {pkijs.Certificate[]} chain 
     * @param {Object} options 
     * @param {boolean} [options.verifySignatures=true] - Perform cryptographic signature checks
     * @param {pkijs.Certificate[]} [options.trustedRoots=[]] - Trusted root certificates
     * @returns {Promise<Object>} { valid, reason }
     */
    static async validateChain(chain, options = { verifySignatures: true, trustedRoots: [] }) {
        if (!chain || chain.length === 0) {
            return { valid: false, reason: "Empty certificate chain" };
        }

        // Basic sanity checks
        for (const cert of chain) {
            if (this.isExpired(cert)) {
                return { valid: false, reason: `Certificate expired: ${this.getSubjectCN(cert)}` };
            }
        }

        for (let i = 0; i < chain.length - 1; i++) {
            if (this.getIssuerHex(chain[i]) !== this.getSubjectHex(chain[i + 1])) {
                return {
                    valid: false,
                    reason: `Chain broken between ${this.getSubjectCN(chain[i])} and ${this.getSubjectCN(chain[i + 1])}`
                };
            }
        }

        // Cryptographic verification
        if (options.verifySignatures) {
            try {
                const engine = new pkijs.CertificateChainValidationEngine({
                    checkDate: new Date(),
                    certs: chain,
                    trustedCerts: options.trustedRoots || [],
                });

                // PKI.js engine naturally handles basic constraints and path length 
                // when a trust anchor is present. For internal chain validation 
                // without a trust anchor, we manually check path length here 
                // while pkijs validates the signatures.
                const result = await engine.verify();
                if (!result.result) {
                    return { 
                        valid: false, 
                        reason: `Chain signature verification failed: ${result.resultMessage}` 
                    };
                }

                // Manual Path Length Constraint Check (High Priority Gap)
                for (let i = 1; i < chain.length; i++) {
                    const cert = chain[i];
                    const bcExt = cert.extensions?.find(e => e.extnID === EXTENSION_OIDS.BASIC_CONSTRAINTS);
                    if (bcExt) {
                        try {
                            const bc = asn1js.fromBER(bcExt.extnValue.valueBlock.valueHex).result;
                            // pathLenConstraint INTEGER OPTIONAL
                            if (bc.valueBlock.value.length > 1) {
                                const pathLen = bc.valueBlock.value[1].valueBlock.valueDec;
                                const distanceToLeaf = i - 1;
                                if (distanceToLeaf > pathLen) {
                                    return {
                                        valid: false,
                                        reason: `Path length constraint exceeded at ${this.getSubjectCN(cert)}. ` +
                                                `Limit: ${pathLen}, Current: ${distanceToLeaf}`
                                    };
                                }
                            }
                        } catch {}
                    }
                }
            } catch (e) {
                return { valid: false, reason: `Verification engine error: ${e.message}` };
            }
        }

        return { valid: true };
    }
}
