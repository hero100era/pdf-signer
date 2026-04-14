// src/utils/CertificateAttributes.js
import * as asn1js from "asn1js";

/**
 * Certificate attribute OIDs
 */
export const ATTRIBUTE_OIDS = {
    COMMON_NAME: "2.5.4.3",
    ORGANIZATION: "2.5.4.10",
    ORGANIZATIONAL_UNIT: "2.5.4.11",
    COUNTRY: "2.5.4.6",
    EMAIL: "1.2.840.113549.1.9.1",
};

/**
 * Extension OIDs
 */
export const EXTENSION_OIDS = {
    BASIC_CONSTRAINTS: "2.5.29.19",
    KEY_USAGE: "2.5.29.15",
    AUTHORITY_INFO_ACCESS: "1.3.6.1.5.5.7.1.1",
};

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
        return this._getAttribute(cert, ATTRIBUTE_OIDS.COMMON_NAME) || "Unknown";
    }

    /**
     * Get certificate issuer common name
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static getIssuerCN(cert) {
        const attribute = cert.issuer.typesAndValues.find(tv => tv.type === ATTRIBUTE_OIDS.COMMON_NAME);
        return attribute?.value.valueBlock.value || "Unknown";
    }

    /**
     * Get subject DN as hex string (for chain comparison)
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static getSubjectHex(cert) {
        return Buffer.from(cert.subject.toSchema().toBER(false)).toString("hex");
    }

    /**
     * Get issuer DN as hex string (for chain comparison)
     * @param {pkijs.Certificate} cert
     * @returns {string}
     */
    static getIssuerHex(cert) {
        return Buffer.from(cert.issuer.toSchema().toBER(false)).toString("hex");
    }

    /**
     * Check if certificate is a CA
     * @param {pkijs.Certificate} cert
     * @returns {boolean}
     */
    static isCA(cert) {
        const ext = cert.extensions?.find(e => e.extnID === EXTENSION_OIDS.BASIC_CONSTRAINTS);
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
        return this.getSubjectHex(cert) === this.getIssuerHex(cert);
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
                CN: getAttr(ATTRIBUTE_OIDS.COMMON_NAME),
                O: getAttr(ATTRIBUTE_OIDS.ORGANIZATION),
                OU: getAttr(ATTRIBUTE_OIDS.ORGANIZATIONAL_UNIT),
                C: getAttr(ATTRIBUTE_OIDS.COUNTRY),
                E: getAttr(ATTRIBUTE_OIDS.EMAIL),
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
}
