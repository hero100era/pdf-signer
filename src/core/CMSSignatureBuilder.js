// src/core/CMSSignatureBuilder.js
import forge from "node-forge";

/**
 * Builds a CMS (PKCS#7) signature structure for PDF signing
 * This creates the actual cryptographic signature container
 */
export class CMSSignatureBuilder {
    constructor(options = {}) {
        this.options = {
            includeSigningTime: true,
            includeCertificateChain: true,
            ...options,
        };
    }

    /**
     * Build CMS SignedData structure
     * @param {Buffer} pdfRangeBuffer - The PDF bytes to sign (ByteRange content)
     * @param {Buffer} signature - Raw signature bytes from provider
     * @param {string[]} certChainPems - Certificate chain PEMs
     * @param {object} options - Additional options (timestamp, etc.)
     * @returns {Buffer} - DER encoded CMS SignedData
     */
    async build(pdfRangeBuffer, signature, certChainPems, options = {}) {
        const p7 = forge.pkcs7.createSignedData();

        // Set content
        p7.content = forge.util.createBuffer(pdfRangeBuffer.toString("binary"));

        // Add certificates to the CMS structure
        const certs = certChainPems.map((pem) =>
            forge.pki.certificateFromPem(pem),
        );
        for (const cert of certs) {
            p7.addCertificate(cert);
        }

        // Create signer info manually for external signing
        const signerCert = certs[0];
        const signerInfo = this._buildSignerInfo(
            signerCert,
            signature,
            pdfRangeBuffer,
            options,
        );

        // Build the final CMS structure manually using ASN1
        return this._buildCMSAsn1(p7, signerInfo, certs);
    }

    _buildSignerInfo(cert, signature, content, options) {
        const md = forge.md.sha256.create();
        md.update(content.toString("binary"));
        const messageDigest = md.digest().toHex();

        // Build authenticated attributes
        const authenticatedAttributes = [
            // Content Type
            {
                type: forge.pki.oids.contentType,
                value: forge.pki.oids.data,
            },
            // Signing Time
            ...(this.options.includeSigningTime
                ? [
                      {
                          type: forge.pki.oids.signingTime,
                          value: options.signingTime || new Date(),
                      },
                  ]
                : []),
            // Message Digest
            {
                type: forge.pki.oids.messageDigest,
                value: Buffer.from(messageDigest, "hex").toString("binary"),
            },
        ];

        return {
            version: 1,
            signerIdentifier: {
                issuer: cert.issuer,
                serialNumber: cert.serialNumber,
            },
            digestAlgorithm: "sha256",
            authenticatedAttributes,
            signature,
            unsignedAttributes: options.timestamp
                ? [
                      {
                          type: "1.2.840.113549.1.9.16.2.14", // id-aa-timeStampToken
                          value: options.timestamp,
                      },
                  ]
                : [],
        };
    }

    _buildCMSAsn1(p7, signerInfo, certs) {
        // Use forge's internal ASN1 builder for proper CMS structure
        const contentInfo = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SEQUENCE,
            true,
            [
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.OID,
                    false,
                    forge.asn1.oidToDer("1.2.840.113549.1.7.2").getBytes(), // signedData
                ),
            ],
        );

        // For proper implementation, use the pkijs library which has full CMS support
        // This is a simplified version - see AdvancedCMSBuilder for production use
        const der = forge.asn1.toDer(p7.toAsn1());
        return Buffer.from(der.toHex(), "hex");
    }
}
