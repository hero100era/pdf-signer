// src/utils/CertificateUtils.js
import * as pkijs from "pkijs";
import * as asn1js from "asn1js";

export class CertificateUtils {
    /**
     * Parse PEM certificate to PKI.js Certificate
     * @param {string} pem
     * @returns {pkijs.Certificate}
     */
    static fromPem(pem) {
        const b64 = pem.replace(/(-----(BEGIN|END) CERTIFICATE-----|[\s\r\n])/g, "");
        const der = Buffer.from(b64, "base64");
        return pkijs.Certificate.fromBER(der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength));
    }

    /**
     * Convert PKI.js Certificate to PEM
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static toPem(cert) {
        const der = cert.toSchema().toBER(false);
        const b64 = Buffer.from(der).toString("base64");
        const matches = b64.match(/.{1,64}/g) || [];
        return `-----BEGIN CERTIFICATE-----\n${matches.join("\n")}\n-----END CERTIFICATE-----`;
    }

    /**
     * Parse DER buffer to PKI.js Certificate
     * @param {Buffer} der
     * @returns {pkijs.Certificate}
     */
    static fromDer(der) {
        return pkijs.Certificate.fromBER(der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength));
    }

    /**
     * Convert PKI.js Certificate to DER buffer
     * @param {pkijs.Certificate} cert
     * @returns {Buffer}
     */
    static toDer(cert) {
        return Buffer.from(cert.toSchema().toBER(false));
    }

    /**
     * Get certificate attribute by OID
     * @private
     */
    static _getAttribute(cert, oid) {
        const attribute = cert.subject.typesAndValues.find(tv => tv.type === oid);
        return attribute?.value.valueBlock.value || "";
    }

    /**
     * Get certificate subject common name
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static getSubjectCN(cert) {
        return this._getAttribute(cert, "2.5.4.3") || "Unknown";
    }

    /**
     * Get certificate issuer common name
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static getIssuerCN(cert) {
        const attribute = cert.issuer.typesAndValues.find(tv => tv.type === "2.5.4.3");
        return attribute?.value.valueBlock.value || "Unknown";
    }

    /**
     * Check if certificate is a CA
     * @param {pkijs.Certificate} cert
     * @returns {boolean}
     */
    static isCA(cert) {
        const ext = cert.extensions?.find(e => e.extnID === "2.5.29.19"); // Basic Constraints
        if (!ext) return false;
        try {
            const bc = asn1js.fromBER(ext.extnValue.valueBlock.valueHex).result;
            // The first element in the sequence is cA (Boolean)
            if (bc.valueBlock.value.length > 0 && bc.valueBlock.value[0].valueBlock.value === true) {
                return true;
            }
        } catch (e) {
            return false;
        }
        return false;
    }

    /**
     * Check if certificate is expired
     * @param {pkijs.Certificate} cert
     * @returns {boolean}
     */
    static isExpired(cert) {
        const now = new Date();
        return now < cert.notBefore.value || now > cert.notAfter.value;
    }

    /**
     * Check if certificate is self-signed
     * @param {pkijs.Certificate} cert
     * @returns {boolean}
     */
    static isSelfSigned(cert) {
        const issuer = Buffer.from(cert.issuer.toSchema().toBER(false)).toString("hex");
        const subject = Buffer.from(cert.subject.toSchema().toBER(false)).toString("hex");
        return issuer === subject;
    }

    /**
     * Get certificate serial number as hex string
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static getSerialNumber(cert) {
        return cert.serialNumber.valueBlock.toHexString();
    }

    /**
     * Sort certificate chain: leaf first, root last
     * @param {pkijs.Certificate[]} certs
     * @returns {pkijs.Certificate[]}
     */
    static sortChain(certs) {
        if (certs.length <= 1) return certs;

        const sorted = [];
        const remaining = [...certs];

        // Map BER encodings for fast comparison
        const getSubjectHex = (c) => Buffer.from(c.subject.toSchema().toBER(false)).toString("hex");
        const getIssuerHex = (c) => Buffer.from(c.issuer.toSchema().toBER(false)).toString("hex");

        // Find leaf
        let leaf = remaining.find(cert => !this.isCA(cert));
        if (!leaf) {
            leaf = remaining.find(cert => {
                const sHex = getSubjectHex(cert);
                return !remaining.some(other => other !== cert && getIssuerHex(other) === sHex);
            });
        }
        if (!leaf) leaf = remaining[0];

        sorted.push(leaf);
        remaining.splice(remaining.indexOf(leaf), 1);

        while (remaining.length > 0) {
            const current = sorted[sorted.length - 1];
            const iHex = getIssuerHex(current);
            const nextIndex = remaining.findIndex(c => getSubjectHex(c) === iHex);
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
     */
    static validateChain(chain) {
        if (!chain || chain.length === 0) {
            return { valid: false, reason: "Empty certificate chain" };
        }

        for (const cert of chain) {
            if (this.isExpired(cert)) {
                return { valid: false, reason: `Certificate expired: ${this.getSubjectCN(cert)}` };
            }
        }

        const getSubjectHex = (c) => Buffer.from(c.subject.toSchema().toBER(false)).toString("hex");
        const getIssuerHex = (c) => Buffer.from(c.issuer.toSchema().toBER(false)).toString("hex");

        for (let i = 0; i < chain.length - 1; i++) {
            if (getIssuerHex(chain[i]) !== getSubjectHex(chain[i + 1])) {
                return { 
                    valid: false, 
                    reason: `Chain broken between ${this.getSubjectCN(chain[i])} and ${this.getSubjectCN(chain[i+1])}` 
                };
            }
        }

        return { valid: true };
    }

    /**
     * Extract certificate info as plain object
     */
    static getInfo(cert) {
        const getAttr = (oid) => this._getAttribute(cert, oid);
        return {
            subject: {
                CN: getAttr("2.5.4.3"),
                O: getAttr("2.5.4.10"),
                OU: getAttr("2.5.4.11"),
                C: getAttr("2.5.4.6"),
                E: getAttr("1.2.840.113549.1.9.1"),
            },
            issuer: {
                CN: this.getIssuerCN(cert),
                O: cert.issuer.typesAndValues.find(tv => tv.type === "2.5.4.10")?.value.valueBlock.value || "",
                C: cert.issuer.typesAndValues.find(tv => tv.type === "2.5.4.6")?.value.valueBlock.value || "",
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

    /**
     * Convert PEM chain string to array of PKI.js certs
     */
    static parsePemChain(pemChain) {
        const pemRegex = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
        const matches = pemChain.match(pemRegex) || [];
        return matches.map(pem => this.fromPem(pem));
    }
}
