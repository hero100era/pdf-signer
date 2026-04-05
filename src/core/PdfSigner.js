// src/core/PdfSigner.js
import forge from "node-forge";
import crypto from "crypto";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";

export class PdfSigner {
    constructor(options = {}) {
        this.options = {
            algorithm: "SHA256withRSA",
            includeTimestamp: false,
            signaturePlaceholderSize: 32768,
            tsaUrl: null,
            tsaUsername: null,
            tsaPassword: null,
            ...options,
        };

        this.signatureHandler = new SignatureHandler({
            signaturePlaceholderSize: this.options.signaturePlaceholderSize,
        });

        this.cmsBuilder = new AdvancedCMSBuilder();

        if (this.options.includeTimestamp && this.options.tsaUrl) {
            this.timestampProvider = new TimestampProvider({
                url: this.options.tsaUrl,
                username: this.options.tsaUsername,
                password: this.options.tsaPassword,
            });
        }
    }

    async sign(pdfBuffer, provider, signatureMetadata = {}) {
        if (!provider.isReady()) {
            throw new Error(
                "Provider not initialized. Call provider.initialize() first.",
            );
        }

        const signingTime = signatureMetadata.signingTime || new Date();
        console.log("[PdfSigner] Preparing PDF...");
        const { pdfBytes, byteRange, signatureOffset, signatureLength } =
            await this.signatureHandler.preparePDF(pdfBuffer, {
                ...signatureMetadata,
                includeTimestamp: this.options.includeTimestamp,
                signingTime,
                signerName: await this._getSignerName(provider),
            });

        console.log(`[PdfSigner] ByteRange: [${byteRange.join(", ")}]`);

        const bytesToSign = this.signatureHandler.extractBytesToSign(
            pdfBytes,
            byteRange,
        );
        console.log(`[PdfSigner] Bytes to sign: ${bytesToSign.length}`);

        const certChainPems = await provider.getCertificateChain();
        const hashAlgorithm = this._getHashAlgorithm(this.options.algorithm);
        const authenticatedAttributesBytes =
            this.cmsBuilder.buildAuthenticatedAttributesBytes({
                contentBuffer: bytesToSign,
                hashAlgorithm,
                signingTime,
            });

        console.log("[PdfSigner] Signing with provider...");
        const rawSignature = await provider.sign(
            authenticatedAttributesBytes,
            this.options.algorithm,
        );
        console.log(`[PdfSigner] Raw signature: ${rawSignature.length} bytes`);

        let tsaToken = null;
        if (this.timestampProvider) {
            console.log("[PdfSigner] Requesting timestamp...");
            tsaToken = await this.timestampProvider.getTimestamp(rawSignature);
        }

        console.log("[PdfSigner] Building CMS structure...");
        const cmsSignature = await this.cmsBuilder.buildSignedData({
            contentBuffer: bytesToSign,
            signature: rawSignature,
            certChainPems,
            hashAlgorithm,
            signingTime,
            authenticatedAttributes:
                this.cmsBuilder.buildAuthenticatedAttributes({
                    contentBuffer: bytesToSign,
                    hashAlgorithm,
                    signingTime,
                }),
            tsaResponse: tsaToken,
        });

        console.log(`[PdfSigner] CMS size: ${cmsSignature.length} bytes`);

        if (cmsSignature.length * 2 > signatureLength) {
            throw new Error(
                `CMS signature (${cmsSignature.length * 2} hex chars) exceeds ` +
                `placeholder (${signatureLength} hex chars). ` +
                `Increase signaturePlaceholderSize to at least ${cmsSignature.length * 2 + 1024}.`,
            );
        }

        const signedPdf = this.signatureHandler.insertSignature(
            pdfBytes,
            cmsSignature,
            signatureOffset,
            signatureLength,
        );

        console.log("[PdfSigner] Done!");
        return signedPdf;
    }

    async verify(pdfBuffer) {
        const sigInfo = this._extractSignatureInfo(pdfBuffer);
        if (!sigInfo) {
            return { valid: false, reason: "No signature found in PDF" };
        }

        try {
            const bytesToVerify = this.signatureHandler.extractBytesToSign(
                pdfBuffer,
                sigInfo.byteRange,
            );

            const p7 = forge.pkcs7.messageFromAsn1(
                forge.asn1.fromDer(
                    forge.util.createBuffer(
                        sigInfo.signature.toString("binary"),
                    ),
                ),
            );
            const verified = this._verifyDetachedSignature(p7, bytesToVerify);

            return {
                valid: verified,
                signerInfo: {
                    reason: sigInfo.reason,
                    location: sigInfo.location,
                    signingTime: sigInfo.signingTime,
                },
                certificates: (p7.certificates || []).map((cert) => ({
                    subject: cert.subject.getField("CN")?.value,
                    issuer: cert.issuer.getField("CN")?.value,
                    validFrom: cert.validity.notBefore,
                    validTo: cert.validity.notAfter,
                    serialNumber: cert.serialNumber,
                })),
            };
        } catch (error) {
            return { valid: false, reason: error.message };
        }
    }

    _buildSortedAuthenticatedAttributes(contentBuffer, hashAlgorithm, signingTime, includeTimestamp) {
        const md = forge.md[hashAlgorithm].create();
        md.update(contentBuffer.toString("binary"));
        const contentDigest = Buffer.from(md.digest().getBytes(), "binary");

        const attributes = [
            // 1. Content Type
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer("1.2.840.113549.1.9.3").getBytes()),
                    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
                        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer("1.2.840.113549.1.7.1").getBytes()),
                    ]),
                ],
            ),
            // 2. Message Digest
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer("1.2.840.113549.1.9.4").getBytes()),
                    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
                        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OCTETSTRING, false, contentDigest.toString("binary")),
                    ]),
                ],
            ),
            // 3. Signing Time
            forge.asn1.create(
                forge.asn1.Class.UNIVERSAL,
                forge.asn1.Type.SEQUENCE,
                true,
                [
                    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer("1.2.840.113549.1.9.5").getBytes()),
                    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
                        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.UTCTIME, false, this._formatUTCTime(signingTime)),
                    ]),
                ],
            ),
        ];

        if (includeTimestamp) {
            attributes.push(
                forge.asn1.create(
                    forge.asn1.Class.UNIVERSAL,
                    forge.asn1.Type.SEQUENCE,
                    true,
                    [
                        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer("1.2.840.113549.1.9.16.2.47").getBytes()),
                        forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SET, true, [
                            forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer("0.4.0.1733.2.1").getBytes()),
                        ]),
                    ],
                ),
            );
        }

        return attributes.sort((a, b) => {
            const oidA = forge.asn1.derToOid(a.value[0].value);
            const oidB = forge.asn1.derToOid(b.value[0].value);
            return oidA.localeCompare(oidB);
        });
    }

    _formatUTCTime(date) {
        return date.toISOString().replace(/[-T:Z]/g, "").substring(2, 12) + "Z";
    }

    async _getSignerName(provider) {
        try {
            const pem = await provider.getCertificate();
            const cert = forge.pki.certificateFromPem(pem);
            return cert.subject.getField("CN")?.value || "Unknown";
        } catch {
            return "Unknown";
        }
    }

    _getHashAlgorithm(algorithm) {
        return (
            {
                SHA256withRSA: "SHA-256",
                SHA384withRSA: "SHA-384",
                SHA512withRSA: "SHA-512",
                SHA256withECDSA: "SHA-256",
                SHA384withECDSA: "SHA-384",
            }[algorithm] || "SHA-256"
        );
    }

    _extractSignatureInfo(pdfBuffer) {
        const pdfStr = pdfBuffer.toString("latin1");

        const byteRangeMatch = pdfStr.match(
            /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/,
        );
        if (!byteRangeMatch) return null;

        const byteRange = [
            parseInt(byteRangeMatch[1]),
            parseInt(byteRangeMatch[2]),
            parseInt(byteRangeMatch[3]),
            parseInt(byteRangeMatch[4]),
        ];

        const contentsMatch = pdfStr.match(/\/Contents\s*<([0-9a-fA-F]+)>/);
        if (!contentsMatch) return null;

        const signature = this._trimSignaturePadding(
            Buffer.from(contentsMatch[1], "hex"),
        );

        const reasonMatch = pdfStr.match(/\/Reason\s*(?:\/([^\r\n>]+)|\(([^\)]+)\))/);
        const locationMatch = pdfStr.match(/\/Location\s*(?:\/([^\r\n>]+)|\(([^\)]+)\))/);
        const mMatch = pdfStr.match(/\/M\s*(?:\/([^\r\n>]+)|\(([^\)]+)\))/);

        return {
            byteRange,
            signature,
            reason: reasonMatch ? (reasonMatch[1] || reasonMatch[2]) : null,
            location: locationMatch ? (locationMatch[1] || locationMatch[2]) : null,
            signingTime: mMatch ? (mMatch[1] || mMatch[2]) : null,
        };
    }

    _trimSignaturePadding(signatureBuffer) {
        let end = signatureBuffer.length;
        while (end > 0 && signatureBuffer[end - 1] === 0x00) {
            end -= 1;
        }
        return signatureBuffer.subarray(0, end);
    }

    _verifyDetachedSignature(p7, contentBuffer) {
        const signerCert = p7.certificates?.[0];
        if (!signerCert) {
            throw new Error("No signer certificate found in CMS");
        }

        const authenticatedAttributes = p7.rawCapture?.authenticatedAttributes;
        if (!Array.isArray(authenticatedAttributes) || !authenticatedAttributes.length) {
            throw new Error("CMS signed attributes are missing");
        }

        const digestOid = p7.rawCapture?.digestAlgorithm
            ? forge.asn1.derToOid(p7.rawCapture.digestAlgorithm)
            : null;
        const hashAlgorithm = this._getForgeDigestNameFromOid(digestOid);
        if (!hashAlgorithm) {
            throw new Error(`Unsupported digest algorithm OID: ${digestOid}`);
        }

        const expectedDigest = crypto
            .createHash(hashAlgorithm)
            .update(contentBuffer)
            .digest();
        const actualDigest = this._extractMessageDigestAttribute(
            authenticatedAttributes,
        );

        if (!actualDigest || !expectedDigest.equals(actualDigest)) {
            return false;
        }

        const signedAttributesSet = forge.asn1.create(
            forge.asn1.Class.UNIVERSAL,
            forge.asn1.Type.SET,
            true,
            authenticatedAttributes,
        );
        const signedAttributesDer = forge.asn1.toDer(signedAttributesSet);

        const md = forge.md[hashAlgorithm].create();
        md.update(signedAttributesDer.getBytes());

        return signerCert.publicKey.verify(
            md.digest().getBytes(),
            p7.rawCapture.signature,
        );
    }

    _extractMessageDigestAttribute(authenticatedAttributes) {
        for (const attribute of authenticatedAttributes) {
            const [oidNode, valueSet] = attribute.value || [];
            if (!oidNode || !valueSet) continue;

            const oid = forge.asn1.derToOid(oidNode.value);
            if (oid !== forge.pki.oids.messageDigest) continue;

            const digestValue = valueSet.value?.[0]?.value;
            if (!digestValue) return null;

            return Buffer.from(digestValue, "binary");
        }

        return null;
    }

    _getForgeDigestNameFromOid(oid) {
        return {
            "2.16.840.1.101.3.4.2.1": "sha256",
            "2.16.840.1.101.3.4.2.2": "sha384",
            "2.16.840.1.101.3.4.2.3": "sha512",
            "1.3.14.3.2.26": "sha1",
        }[oid];
    }
}
