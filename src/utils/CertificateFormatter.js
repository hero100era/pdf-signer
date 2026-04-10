// src/utils/CertificateFormatter.js
import * as pkijs from "pkijs";

/**
 * Handles PEM/DER certificate format conversions
 */
export class CertificateFormatter {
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
     * Convert PEM chain string to array of PKI.js certs
     */
    static parsePemChain(pemChain) {
        const pemRegex = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
        const matches = pemChain.match(pemRegex) || [];
        return matches.map(pem => this.fromPem(pem));
    }
}
