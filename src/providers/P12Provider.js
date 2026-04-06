// src/providers/P12Provider.js
import forge from "node-forge";
import { readFile } from "fs/promises";
import { BaseProvider } from "./BaseProvider.js";
import { ProviderError, ValidationError } from "../utils/Errors.js";
import {
    assertSupportedSignatureAlgorithm,
    getNodeHashName,
} from "../core/algorithms.js";

export class P12Provider extends BaseProvider {
    constructor(config) {
        super(config);
        /**
         * config = {
         *   p12Path: string,       // Path to .p12/.pfx file
         *   p12Buffer: Buffer,     // OR Buffer of p12 data
         *   password: string,      // P12 password
         * }
         */
        this.privateKey = null;
        this.certificate = null;
        this.certificateChain = [];
    }

    async initialize() {
        try {
            let p12Buffer;

            if (this.config.p12Buffer) {
                p12Buffer = this.config.p12Buffer;
            } else if (this.config.p12Path) {
                p12Buffer = await readFile(this.config.p12Path);
            } else {
                throw new ValidationError(
                    "P12Provider requires either p12Path or p12Buffer",
                );
            }

            const p12Der = forge.util.createBuffer(
                p12Buffer.toString("binary"),
            );
            const p12Asn1 = forge.asn1.fromDer(p12Der);
            const p12 = forge.pkcs12.pkcs12FromAsn1(
                p12Asn1,
                this.config.password || "",
            );

            // Extract private key
            const keyBags = p12.getBags({
                bagType: forge.pki.oids.pkcs8ShroudedKeyBag,
            });
            const keyBag = keyBags[forge.pki.oids.pkcs8ShroudedKeyBag]?.[0];

            if (!keyBag) {
                throw new ProviderError("No private key found in P12 file", "P12Provider");
            }
            this.privateKey = keyBag.key;

            // Extract certificates
            const certBags = p12.getBags({ bagType: forge.pki.oids.certBag });
            const certs = certBags[forge.pki.oids.certBag] || [];

            if (certs.length === 0) {
                throw new ProviderError("No certificates found in P12 file", "P12Provider");
            }

            // Sort: leaf certificate first, then intermediates, then root
            this.certificateChain = this._sortCertificateChain(
                certs.map((bag) => bag.cert),
            );
            this.certificate = this.certificateChain[0];
            this._validateSigningCertificate(this.certificate);

            this.initialized = true;
            console.log(
                `P12Provider initialized with cert: ${this.certificate.subject.getField("CN")?.value}`,
            );
        } catch (error) {
            if (error instanceof ValidationError || error instanceof ProviderError) {
                throw error;
            }
            throw new ProviderError(
                `P12Provider initialization failed: ${error.message}`,
                "P12Provider",
                error,
            );
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const hashAlgorithm = getNodeHashName(algorithm);
            const md = forge.md[hashAlgorithm].create();
            md.update(dataToSign.toString("binary"));

            const signature = this.privateKey.sign(md);
            return Buffer.from(signature, "binary");
        } catch (error) {
            throw new ProviderError(`P12 signing failed: ${error.message}`, "P12Provider", error);
        }
    }

    async getCertificate() {
        this.ensureInitialized();
        return forge.pki.certificateToPem(this.certificate);
    }

    async getCertificateChain() {
        this.ensureInitialized();
        return this.certificateChain.map((cert) =>
            forge.pki.certificateToPem(cert),
        );
    }

    async destroy() {
        // Clear sensitive data from memory
        this.privateKey = null;
        this.certificate = null;
        this.certificateChain = [];
        await super.destroy();
    }
    _sortCertificateChain(certs) {
        if (certs.length <= 1) return certs;

        const sorted = [];
        const remaining = [...certs];

        // Find leaf certificate (not a CA or lowest in chain)
        let leaf =
            remaining.find((cert) => {
                const isCA = cert.getExtension("basicConstraints")?.cA;
                return !isCA;
            }) || remaining[0];

        sorted.push(leaf);
        remaining.splice(remaining.indexOf(leaf), 1);

        // Build chain by following issuer -> subject relationships
        while (remaining.length > 0) {
            const current = sorted[sorted.length - 1];
            const issuerDN = current.issuer.hash;

            const next = remaining.find(
                (cert) => cert.subject.hash === issuerDN,
            );
            if (!next) break;

            sorted.push(next);
            remaining.splice(remaining.indexOf(next), 1);
        }

        // Add any remaining certs
        sorted.push(...remaining);
        return sorted;
    }

    _validateSigningCertificate(cert) {
        const basicConstraints = cert.getExtension("basicConstraints");
        if (basicConstraints?.cA) {
            throw new Error(
                "The leaf certificate is marked as a CA certificate. " +
                    "PDF signing requires an end-entity certificate.",
            );
        }

        const keyUsage = cert.getExtension("keyUsage");
        if (
            keyUsage &&
            !keyUsage.digitalSignature &&
            !keyUsage.nonRepudiation &&
            !keyUsage.contentCommitment
        ) {
            throw new Error(
                "The certificate key usage does not allow digital signatures. " +
                    "Expected digitalSignature or nonRepudiation/contentCommitment.",
            );
        }
    }
}
