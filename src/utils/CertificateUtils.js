// src/utils/CertificateUtils.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { BufferUtils } from "./BufferUtils.js";

// Attribute OIDs
export const ATTRIBUTE_OIDS = {
    COMMON_NAME: "2.5.4.3",
    ORGANIZATION: "2.5.4.10",
    ORGANIZATIONAL_UNIT: "2.5.4.11",
    COUNTRY: "2.5.4.6",
    EMAIL: "1.2.840.113549.1.9.1",
};

// Extension OIDs
export const EXTENSION_OIDS = {
    BASIC_CONSTRAINTS: "2.5.29.19",
    KEY_USAGE: "2.5.29.15",
    AUTHORITY_INFO_ACCESS: "1.3.6.1.5.5.7.1.1",
};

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
        return now < cert.notBefore.value || now > cert.notAfter.value;
    }

    static isSelfSigned(cert) {
        return this.getSubjectHex(cert) === this.getIssuerHex(cert);
    }

    static getSerialNumber(cert) {
        return cert.serialNumber.valueBlock.toHexString();
    }

    static getInfo(cert) {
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

    static validateChain(chain) {
        if (!chain || chain.length === 0) {
            return { valid: false, reason: "Empty certificate chain" };
        }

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

        return { valid: true };
    }
}
