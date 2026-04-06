// src/core/PdfSigner.js
import forge from "node-forge";
import crypto from "crypto";
import { SignatureHandler } from "./SignatureHandler.js";
import { AdvancedCMSBuilder } from "./AdvancedCMSBuilder.js";
import { TimestampProvider } from "../utils/TimestampProvider.js";
import { OCSPChecker } from "../utils/OCSPChecker.js";
import { Logger, defaultLogger } from "../utils/Logger.js";
import { ValidationError, SignatureError } from "../utils/Errors.js";
import {
    assertSupportedSignatureAlgorithm,
    getHashAlgorithm,
    getSignatureScheme,
} from "./algorithms.js";

export class PdfSigner {
    constructor(options = {}) {
        const includeTimestamp = options.includeTimestamp ?? !!(options.tsaUrl || process.env.TSA_URL);
        const tsaUrl = options.tsaUrl || process.env.TSA_URL || null;

        this.logger = options.logger instanceof Logger ? options.logger : defaultLogger;

        this.options = {
            algorithm: "SHA256withRSA",
            includeTimestamp,
            tsaUrl,
            tsaUsername: options.tsaUsername || process.env.TSA_USERNAME || null,
            tsaPassword: options.tsaPassword || process.env.TSA_PASSWORD || null,
            signaturePlaceholderSize: options.signaturePlaceholderSize || (includeTimestamp ? 65536 : 32768),
            includeLTV: options.includeLTV || false,
            ...options,
        };
        assertSupportedSignatureAlgorithm(this.options.algorithm);

        this.signatureHandler = new SignatureHandler({
            signaturePlaceholderSize: this.options.signaturePlaceholderSize,
            logger: this.logger,
        });

        this.cmsBuilder = new AdvancedCMSBuilder();

        if (this.options.includeTimestamp && this.options.tsaUrl) {
            this.timestampProvider = new TimestampProvider({
                url: this.options.tsaUrl,
                username: this.options.tsaUsername,
                password: this.options.tsaPassword,
                logger: this.logger,
            });
        }

        if (this.options.includeLTV) {
            this.ocspChecker = new OCSPChecker({ logger: this.logger });
        }
    }

    async sign(pdfBuffer, provider, signatureMetadata = {}) {
        if (!provider.isReady()) {
            throw new ValidationError(
                "Provider not initialized. Call provider.initialize() first.",
            );
        }

        const certChainPems = await provider.getCertificateChain();
        const forgeChain = certChainPems.map(pem => forge.pki.certificateFromPem(pem));
        const signingTime = signatureMetadata.signingTime || new Date();

        let ltvData = null;
        if (this.options.includeLTV) {
            this.logger.info("[PdfSigner] Fetching LTV data (OCSP)...");
            ltvData = await this._fetchLTVData(forgeChain);
        }

        this.logger.info("[PdfSigner] Preparing PDF...");
        const { pdfBytes, byteRange, signatureOffset, signatureLength } =
            await this.signatureHandler.preparePDF(pdfBuffer, {
                ...signatureMetadata,
                includeTimestamp: this.options.includeTimestamp,
                signingTime,
                signerName: await this._getSignerName(provider),
                ltvData,
            });

        this.logger.trace(`[PdfSigner] ByteRange: [${byteRange.join(", ")}]`);

        const bytesToSign = this.signatureHandler.extractBytesToSign(
            pdfBytes,
            byteRange,
        );
        this.logger.trace(`[PdfSigner] Bytes to sign: ${bytesToSign.length}`);

        const signerCert = forgeChain[0];
        const hashAlgorithm = getHashAlgorithm(this.options.algorithm);
        const authenticatedAttributesBytes =
            this.cmsBuilder.buildAuthenticatedAttributesBytes({
                contentBuffer: bytesToSign,
                hashAlgorithm,
                signingTime,
                signerCert,
            });

        this.logger.info("[PdfSigner] Signing with provider...");
        const rawSignature = await provider.sign(
            authenticatedAttributesBytes,
            this.options.algorithm,
        );
        this.logger.trace(`[PdfSigner] Raw signature: ${rawSignature.length} bytes`);

        let tsaToken = null;
        if (this.timestampProvider) {
            this.logger.info("[PdfSigner] Requesting timestamp...");
            tsaToken = await this.timestampProvider.getTimestamp(rawSignature);
        }

        this.logger.info("[PdfSigner] Building CMS structure...");
        const cmsSignature = await this.cmsBuilder.buildSignedData({
            contentBuffer: bytesToSign,
            signature: rawSignature,
            certChainPems,
            signatureAlgorithm: this.options.algorithm,
            hashAlgorithm,
            signingTime,
            authenticatedAttributes:
                this.cmsBuilder.buildAuthenticatedAttributes({
                    contentBuffer: bytesToSign,
                    hashAlgorithm,
                    signingTime,
                    signerCert,
                }),
            tsaResponse: tsaToken,
        });

        this.logger.trace(`[PdfSigner] CMS size: ${cmsSignature.length} bytes`);

        if (cmsSignature.length * 2 > signatureLength) {
            throw new SignatureError(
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

        this.logger.info("[PdfSigner] Done!");
        return signedPdf;
    }

    async _fetchLTVData(chain) {
        const ocsps = [];
        const certs = [];

        // For each cert in the chain (except the root if self-signed)
        for (let i = 0; i < chain.length - 1; i++) {
            const cert = chain[i];
            const issuer = chain[i + 1];

            try {
                const ocspRes = await this.ocspChecker.check(cert, issuer);
                if (ocspRes && ocspRes.responseBytes) {
                    ocsps.push(ocspRes.responseBytes);
                }
            } catch (e) {
                this.logger.warn(`Failed to fetch OCSP for cert ${i}: ${e.message}`);
            }

            // Also include cert DER in DSS Certs
            const certDer = Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes(), "binary");
            certs.push(certDer);
        }

        // Include last cert (root)
        const rootCert = chain[chain.length - 1];
        const rootDer = Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(rootCert)).getBytes(), "binary");
        certs.push(rootDer);

        return { certs, ocsps };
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

    async _getSignerName(provider) {
        try {
            const pem = await provider.getCertificate();
            const cert = forge.pki.certificateFromPem(pem);
            return cert.subject.getField("CN")?.value || "Unknown";
        } catch {
            return "Unknown";
        }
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
        const derLength = this._getDerObjectLength(signatureBuffer);
        if (derLength !== null) {
            return signatureBuffer.subarray(0, derLength);
        }

        let end = signatureBuffer.length;
        while (end > 0 && signatureBuffer[end - 1] === 0x00) {
            end -= 1;
        }
        return signatureBuffer.subarray(0, end);
    }

    _verifyDetachedSignature(p7, contentBuffer) {
        const signerCert = p7.certificates?.[0];
        if (!signerCert) {
            throw new SignatureError("No signer certificate found in CMS");
        }

        const authenticatedAttributes = p7.rawCapture?.authenticatedAttributes;
        if (!Array.isArray(authenticatedAttributes) || !authenticatedAttributes.length) {
            throw new SignatureError("CMS signed attributes are missing");
        }

        const digestOid = p7.rawCapture?.digestAlgorithm
            ? forge.asn1.derToOid(p7.rawCapture.digestAlgorithm)
            : null;
        const hashAlgorithm = this._getForgeDigestNameFromOid(digestOid);
        if (!hashAlgorithm) {
            throw new SignatureError(`Unsupported digest algorithm OID: ${digestOid}`);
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
        const digestBytes = md.digest().getBytes();

        const signatureAlgorithmOid = p7.rawCapture?.signatureAlgorithm;
        const scheme = this._getSignatureSchemeFromOid(signatureAlgorithmOid);
        if (!scheme) {
            throw new SignatureError(
                `Unsupported signature algorithm OID: ${signatureAlgorithmOid}`,
            );
        }

        if (scheme === "ecdsa") {
            return signerCert.publicKey.verify(
                digestBytes,
                p7.rawCapture.signature,
            );
        }

        return signerCert.publicKey.verify(digestBytes, p7.rawCapture.signature);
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

    _getSignatureSchemeFromOid(oid) {
        if (!oid) return null;
        if (Array.isArray(oid)) {
            oid = oid[0]?.value ? forge.asn1.derToOid(oid[0].value) : null;
        } else if (typeof oid === "object" && oid.value) {
            oid = forge.asn1.derToOid(oid.value);
        }
        if (!oid) return null;

        const ecdsaOids = new Set([
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.4.3.3",
            "1.2.840.10045.4.3.4",
        ]);

        if (ecdsaOids.has(oid)) {
            return "ecdsa";
        }

        const algorithm = {
            "1.2.840.113549.1.1.11": "SHA256withRSA",
            "1.2.840.113549.1.1.12": "SHA384withRSA",
            "1.2.840.113549.1.1.13": "SHA512withRSA",
        }[oid];

        return algorithm ? getSignatureScheme(algorithm) : null;
    }

    _getDerObjectLength(buffer) {
        if (buffer.length < 2 || buffer[0] !== 0x30) {
            return null;
        }

        const lengthByte = buffer[1];
        if ((lengthByte & 0x80) === 0) {
            const totalLength = 2 + lengthByte;
            return totalLength <= buffer.length ? totalLength : null;
        }

        const lengthBytes = lengthByte & 0x7f;
        if (
            lengthBytes === 0 ||
            lengthBytes > 4 ||
            buffer.length < 2 + lengthBytes
        ) {
            return null;
        }

        let contentLength = 0;
        for (let i = 0; i < lengthBytes; i += 1) {
            contentLength = (contentLength << 8) | buffer[2 + i];
        }

        const totalLength = 2 + lengthBytes + contentLength;
        return totalLength <= buffer.length ? totalLength : null;
    }
}
