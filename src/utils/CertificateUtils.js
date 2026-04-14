/**
 * Facade for certificate utilities.
 * 
 * Provides a unified interface for certificate operations while delegating
 * to specialized classes:
 * - CertificateFormatter: PEM/DER format conversions
 * - CertificateAttributes: Attribute extraction and inspection
 * - CertificateChain: Chain validation and sorting
 * 
 * @example
 * // Parse a PEM certificate
 * const cert = CertificateUtils.fromPem(pemString);
 * 
 * // Get certificate info
 * const cn = CertificateUtils.getSubjectCN(cert);
 * const isExpired = CertificateUtils.isExpired(cert);
 * 
 * // Convert back to PEM
 * const pem = CertificateUtils.toPem(cert);
 */
import { CertificateFormatter } from "./CertificateFormatter.js";
import { CertificateAttributes, ATTRIBUTE_OIDS, EXTENSION_OIDS } from "./CertificateAttributes.js";
import { CertificateChain } from "./CertificateChain.js";

export class CertificateUtils {
    // CertificateFormatter methods
    static fromPem(pem) {
        return CertificateFormatter.fromPem(pem);
    }

    static toPem(cert) {
        return CertificateFormatter.toPem(cert);
    }

    static fromDer(der) {
        return CertificateFormatter.fromDer(der);
    }

    static toDer(cert) {
        return CertificateFormatter.toDer(cert);
    }

    static parsePemChain(pemChain) {
        return CertificateFormatter.parsePemChain(pemChain);
    }

    // CertificateAttributes methods
    static getAttribute(subject, oid) {
        return CertificateAttributes.getAttribute(subject, oid);
    }

    static getSubjectCN(cert) {
        return CertificateAttributes.getSubjectCN(cert);
    }

    static getIssuerCN(cert) {
        return CertificateAttributes.getIssuerCN(cert);
    }

    static isCA(cert) {
        return CertificateAttributes.isCA(cert);
    }

    static isExpired(cert) {
        return CertificateAttributes.isExpired(cert);
    }

    static isSelfSigned(cert) {
        return CertificateAttributes.isSelfSigned(cert);
    }

    static getSerialNumber(cert) {
        return CertificateAttributes.getSerialNumber(cert);
    }

    static getInfo(cert) {
        return CertificateAttributes.getInfo(cert);
    }

    static getSubjectHex(cert) {
        return CertificateAttributes.getSubjectHex(cert);
    }

    static getIssuerHex(cert) {
        return CertificateAttributes.getIssuerHex(cert);
    }

    // CertificateChain methods
    static sortChain(certs) {
        return CertificateChain.sortChain(certs);
    }

    static validateChain(chain) {
        return CertificateChain.validateChain(chain);
    }
}

// Re-export specialized classes for direct use
export { CertificateFormatter };
export { CertificateAttributes };
export { CertificateChain };
