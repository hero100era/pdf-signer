// src/utils/CertificateUtils.js
import forge from "node-forge";

export class CertificateUtils {
    /**
     * Parse PEM certificate
     * @param {string} pem
     * @returns {object} forge certificate
     */
    static fromPem(pem) {
        return forge.pki.certificateFromPem(pem);
    }

    /**
     * Convert forge certificate to PEM
     * @param {object} cert - forge certificate
     * @returns {string} PEM string
     */
    static toPem(cert) {
        return forge.pki.certificateToPem(cert);
    }

    /**
     * Parse DER buffer to forge certificate
     * @param {Buffer} der
     * @returns {object} forge certificate
     */
    static fromDer(der) {
        const derBinary = der.toString("binary");
        const asn1 = forge.asn1.fromDer(forge.util.createBuffer(derBinary));
        return forge.pki.certificateFromAsn1(asn1);
    }

    /**
     * Convert forge certificate to DER buffer
     * @param {object} cert
     * @returns {Buffer}
     */
    static toDer(cert) {
        const asn1 = forge.pki.certificateToAsn1(cert);
        const der = forge.asn1.toDer(asn1);
        return Buffer.from(der.toHex(), "hex");
    }

    /**
     * Get certificate subject common name
     * @param {object} cert - forge certificate
     * @returns {string}
     */
    static getSubjectCN(cert) {
        return cert.subject.getField("CN")?.value || "Unknown";
    }

    /**
     * Get certificate issuer common name
     * @param {object} cert
     * @returns {string}
     */
    static getIssuerCN(cert) {
        return cert.issuer.getField("CN")?.value || "Unknown";
    }

    /**
     * Check if certificate is a CA
     * @param {object} cert
     * @returns {boolean}
     */
    static isCA(cert) {
        const bc = cert.getExtension("basicConstraints");
        return bc?.cA === true;
    }

    /**
     * Check if certificate is expired
     * @param {object} cert
     * @returns {boolean}
     */
    static isExpired(cert) {
        const now = new Date();
        return now < cert.validity.notBefore || now > cert.validity.notAfter;
    }

    /**
     * Check if certificate is self-signed
     * @param {object} cert
     * @returns {boolean}
     */
    static isSelfSigned(cert) {
        return cert.issuer.hash === cert.subject.hash;
    }

    /**
     * Get certificate serial number as hex string
     * @param {object} cert
     * @returns {string}
     */
    static getSerialNumber(cert) {
        return cert.serialNumber;
    }

    /**
     * Get certificate validity period
     * @param {object} cert
     * @returns {{ notBefore: Date, notAfter: Date }}
     */
    static getValidity(cert) {
        return {
            notBefore: cert.validity.notBefore,
            notAfter: cert.validity.notAfter,
        };
    }

    /**
     * Sort certificate chain: leaf first, root last
     * @param {object[]} certs - array of forge certificates
     * @returns {object[]} sorted certificates
     */
    static sortChain(certs) {
        if (certs.length <= 1) return certs;

        const sorted = [];
        const remaining = [...certs];

        // Find leaf (not a CA or has no children in set)
        let leaf = remaining.find((cert) => !CertificateUtils.isCA(cert));

        // Fallback: find cert whose subject is not anyone else's issuer
        if (!leaf) {
            leaf = remaining.find((cert) => {
                return !remaining.some(
                    (other) =>
                        other !== cert &&
                        other.issuer.hash === cert.subject.hash,
                );
            });
        }

        if (!leaf) leaf = remaining[0];

        sorted.push(leaf);
        remaining.splice(remaining.indexOf(leaf), 1);

        // Walk up the chain
        while (remaining.length > 0) {
            const current = sorted[sorted.length - 1];
            const next = remaining.find(
                (c) => c.subject.hash === current.issuer.hash,
            );
            if (!next) break;
            sorted.push(next);
            remaining.splice(remaining.indexOf(next), 1);
        }

        // Append any remaining (e.g., extra roots)
        sorted.push(...remaining);
        return sorted;
    }

    /**
     * Validate a certificate chain
     * @param {object[]} chain - sorted forge certificates (leaf first)
     * @returns {{ valid: boolean, reason?: string }}
     */
    static validateChain(chain) {
        if (!chain || chain.length === 0) {
            return { valid: false, reason: "Empty certificate chain" };
        }

        // Check each cert
        for (const cert of chain) {
            if (CertificateUtils.isExpired(cert)) {
                return {
                    valid: false,
                    reason: `Certificate expired: ${CertificateUtils.getSubjectCN(cert)}`,
                };
            }
        }

        // Check chain links
        for (let i = 0; i < chain.length - 1; i++) {
            const subject = chain[i];
            const issuer = chain[i + 1];

            if (subject.issuer.hash !== issuer.subject.hash) {
                return {
                    valid: false,
                    reason: `Chain broken between ${CertificateUtils.getSubjectCN(subject)} and ${CertificateUtils.getSubjectCN(issuer)}`,
                };
            }
        }

        return { valid: true };
    }

    /**
     * Extract certificate info as plain object
     * @param {object} cert - forge certificate
     * @returns {object}
     */
    static getInfo(cert) {
        return {
            subject: {
                CN: cert.subject.getField("CN")?.value,
                O: cert.subject.getField("O")?.value,
                OU: cert.subject.getField("OU")?.value,
                C: cert.subject.getField("C")?.value,
                E: cert.subject.getField("E")?.value,
            },
            issuer: {
                CN: cert.issuer.getField("CN")?.value,
                O: cert.issuer.getField("O")?.value,
                C: cert.issuer.getField("C")?.value,
            },
            serialNumber: cert.serialNumber,
            validity: {
                notBefore: cert.validity.notBefore,
                notAfter: cert.validity.notAfter,
            },
            isCA: CertificateUtils.isCA(cert),
            isSelfSigned: CertificateUtils.isSelfSigned(cert),
            isExpired: CertificateUtils.isExpired(cert),
        };
    }

    /**
     * Convert PEM chain string (multiple certs) to array of forge certs
     * @param {string} pemChain
     * @returns {object[]}
     */
    static parsePemChain(pemChain) {
        const pemRegex =
            /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
        const matches = pemChain.match(pemRegex) || [];
        return matches.map((pem) => forge.pki.certificateFromPem(pem));
    }

    /**
     * Join multiple PEM certificates into a single chain string
     * @param {string[]} pems
     * @returns {string}
     */
    static joinPemChain(pems) {
        return pems.join("\n");
    }
}
