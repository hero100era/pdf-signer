// src/utils/CertificateAttributes.js
import * as asn1js from "asn1js";

/**
 * Handles certificate attribute extraction and inspection
 */
export class CertificateAttributes {
    /**
     * Get certificate attribute by OID
     * @private
     */
    static _getAttribute(cert, oid) {
        const attribute = cert.subject.typesAndValues.find(tv => tv.type === oid);
        return attribute?.value.valueBlock.value || "";
    }

    /**
     * Get certificate attribute by OID
     * Public wrapper for _getAttribute
     */
    static getAttribute(subject, oid) {
        return this._getAttribute(subject, oid);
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
}
