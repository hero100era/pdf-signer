// src/utils/CertificateChain.js
import { CertificateAttributes } from "./CertificateAttributes.js";

/**
 * Handles certificate chain validation and sorting
 */
export class CertificateChain {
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
        let leaf = remaining.find(cert => !CertificateAttributes.isCA(cert));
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
            
            if (CertificateAttributes.isSelfSigned(next)) break;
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
            if (CertificateAttributes.isExpired(cert)) {
                return { valid: false, reason: `Certificate expired: ${CertificateAttributes.getSubjectCN(cert)}` };
            }
        }

        const getSubjectHex = (c) => Buffer.from(c.subject.toSchema().toBER(false)).toString("hex");
        const getIssuerHex = (c) => Buffer.from(c.issuer.toSchema().toBER(false)).toString("hex");

        for (let i = 0; i < chain.length - 1; i++) {
            if (getIssuerHex(chain[i]) !== getSubjectHex(chain[i + 1])) {
                return { 
                    valid: false, 
                    reason: `Chain broken between ${CertificateAttributes.getSubjectCN(chain[i])} and ${CertificateAttributes.getSubjectCN(chain[i+1])}` 
                };
            }
        }

        return { valid: true };
    }
}
