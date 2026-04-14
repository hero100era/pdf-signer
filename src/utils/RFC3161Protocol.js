import crypto from "crypto";
import { CryptoError } from "./Errors.js";

/**
 * RFC 3161 Timestamp Authority protocol handler
 * Handles building TimeStampReq and parsing TimeStampResp
 */
export class RFC3161Protocol {
    /**
     * Build RFC 3161 TimeStampReq DER buffer
     * @param {Buffer} hash - SHA-256 hash of the data to timestamp
     * @returns {Buffer} DER encoded TimeStampReq
     */
    static buildRequest(hash) {
        /*
      TimeStampReq ::= SEQUENCE {
        version                      INTEGER  { v1(1) },
        messageImprint               MessageImprint,
        reqPolicy             TSAPolicyId              OPTIONAL,
        nonce                 INTEGER                  OPTIONAL,
        certReq               BOOLEAN                  DEFAULT FALSE,
        extensions            [0] IMPLICIT Extensions  OPTIONAL
      }

      MessageImprint ::= SEQUENCE {
        hashAlgorithm                AlgorithmIdentifier,
        hashedMessage                OCTET STRING
      }
    */

        // SHA-256 OID: 2.16.840.1.101.3.4.2.1
        const sha256OidDer = RFC3161Protocol._encodeOID("2.16.840.1.101.3.4.2.1");

        // AlgorithmIdentifier SEQUENCE { OID, NULL }
        const algorithmIdentifier = RFC3161Protocol._encodeSequence(
            Buffer.concat([sha256OidDer, RFC3161Protocol._encodeNull()]),
        );

        // MessageImprint SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        const messageImprint = RFC3161Protocol._encodeSequence(
            Buffer.concat([algorithmIdentifier, RFC3161Protocol._encodeOctetString(hash)]),
        );

        // version INTEGER v1(1)
        const version = RFC3161Protocol._encodeInteger(1);

        // certReq BOOLEAN TRUE  (tag 0x01, length 0x01, value 0xff)
        const certReq = Buffer.from([0x01, 0x01, 0xff]);

        // nonce INTEGER (random 8 bytes for uniqueness)
        const nonceBytes = crypto.randomBytes(8);
        const nonce = RFC3161Protocol._encodeIntegerBytes(nonceBytes);

        // TimeStampReq SEQUENCE
        const tsaReq = RFC3161Protocol._encodeSequence(
            Buffer.concat([version, messageImprint, nonce, certReq]),
        );

        return tsaReq;
    }

    /**
     * Parse RFC 3161 TimeStampResp response
     * Alias for extractToken for API consistency
     * @param {Buffer} responseBuffer
     * @returns {Buffer} DER encoded TimeStampToken (ContentInfo)
     */
    static parseResponse(responseBuffer) {
        return RFC3161Protocol.extractToken(responseBuffer);
    }

    /**
     * Extract TimeStampToken from TimeStampResp
     * @param {Buffer} responseBuffer
     * @returns {Buffer} DER encoded TimeStampToken (ContentInfo)
     */
    static extractToken(responseBuffer) {
        /*
      TimeStampResp ::= SEQUENCE {
        status          PKIStatusInfo,
        timeStampToken  TimeStampToken OPTIONAL
      }

      PKIStatusInfo ::= SEQUENCE {
        status        PKIStatus,       -- INTEGER
        statusString  PKIFreeText      OPTIONAL,
        failInfo      PKIFailureInfo   OPTIONAL
      }

      PKIStatus ::= INTEGER {
        granted                (0),  -- OK
        grantedWithMods        (1),  -- OK with modifications
        rejection              (2),
        waiting                (3),
        revocationWarning      (4),
        revocationNotification (5)
      }
    */
        try {
            let offset = 0;

            // Parse outer SEQUENCE (TimeStampResp)
            const outer = RFC3161Protocol._parseTag(responseBuffer, offset);
            if (outer.tag !== 0x30) {
                throw new Error(
                    `Expected SEQUENCE (0x30), got 0x${outer.tag.toString(16)}`,
                );
            }
            offset = outer.contentStart;

            // Parse PKIStatusInfo SEQUENCE
            const statusInfo = RFC3161Protocol._parseTag(responseBuffer, offset);
            if (statusInfo.tag !== 0x30) {
                throw new Error("Expected PKIStatusInfo SEQUENCE");
            }

            // Parse PKIStatus INTEGER (first element of PKIStatusInfo)
            const statusInt = RFC3161Protocol._parseTag(
                responseBuffer,
                statusInfo.contentStart,
            );
            const statusValue = RFC3161Protocol._readInteger(
                responseBuffer,
                statusInt.contentStart,
                statusInt.length,
            );

            if (statusValue !== 0 && statusValue !== 1) {
                const statusNames = {
                    2: "rejection",
                    3: "waiting",
                    4: "revocationWarning",
                    5: "revocationNotification",
                };
                throw new Error(
                    `TSA rejected request with status: ${statusNames[statusValue] || statusValue}`,
                );
            }

            // Move past PKIStatusInfo
            const tokenOffset = statusInfo.contentStart + statusInfo.length;

            if (tokenOffset >= responseBuffer.length) {
                throw new Error("No TimeStampToken in TSA response");
            }

            // The rest is TimeStampToken (ContentInfo) - extract it as-is
            const tokenTag = RFC3161Protocol._parseTag(responseBuffer, tokenOffset);
            if (tokenTag.tag !== 0x30) {
                throw new Error(
                    "Expected ContentInfo SEQUENCE for TimeStampToken",
                );
            }

            // Return the raw DER of the TimeStampToken
            const tokenEnd = tokenOffset + tokenTag.totalLength;
            const token = responseBuffer.slice(tokenOffset, tokenEnd);

            return token;
        } catch (error) {
            throw new CryptoError(`Failed to parse TSA response: ${error.message}`, "tsa_parse", error);
        }
    }

    /**
     * Create DigestInfo structure (MessageImprint)
     * @param {Buffer} data - Data to hash
     * @param {string} [algo='sha256'] - Hash algorithm
     * @returns {Buffer} DER encoded MessageImprint
     */
    static createDigestInfo(data, algo = 'sha256') {
        let hash;
        if (algo === 'sha256') {
            hash = crypto.createHash('sha256').update(data).digest();
        } else {
            throw new CryptoError(`Unsupported algorithm: ${algo}`, "digest");
        }

        // SHA-256 OID: 2.16.840.1.101.3.4.2.1
        const sha256OidDer = RFC3161Protocol._encodeOID("2.16.840.1.101.3.4.2.1");

        // AlgorithmIdentifier SEQUENCE { OID, NULL }
        const algorithmIdentifier = RFC3161Protocol._encodeSequence(
            Buffer.concat([sha256OidDer, RFC3161Protocol._encodeNull()]),
        );

        // MessageImprint SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        const messageImprint = RFC3161Protocol._encodeSequence(
            Buffer.concat([algorithmIdentifier, RFC3161Protocol._encodeOctetString(hash)]),
        );

        return messageImprint;
    }

    // ─── Minimal ASN.1 DER Encoding Helpers ──────────────────────────────────

    /**
     * Encode ASN.1 length in DER format
     */
    static _encodeLength(length) {
        if (length < 0x80) {
            return Buffer.from([length]);
        } else if (length < 0x100) {
            return Buffer.from([0x81, length]);
        } else if (length < 0x10000) {
            return Buffer.from([0x82, (length >> 8) & 0xff, length & 0xff]);
        } else {
            return Buffer.from([
                0x83,
                (length >> 16) & 0xff,
                (length >> 8) & 0xff,
                length & 0xff,
            ]);
        }
    }

    /**
     * Encode a TLV (Tag-Length-Value)
     */
    static _encodeTLV(tag, value) {
        return Buffer.concat([
            Buffer.from([tag]),
            RFC3161Protocol._encodeLength(value.length),
            value,
        ]);
    }

    /**
     * Encode SEQUENCE (0x30)
     */
    static _encodeSequence(content) {
        return RFC3161Protocol._encodeTLV(0x30, content);
    }

    /**
     * Encode INTEGER (0x02) from a JS number
     */
    static _encodeInteger(value) {
        // Simple positive integer encoding
        let hex = value.toString(16);
        if (hex.length % 2 !== 0) hex = "0" + hex;
        let bytes = Buffer.from(hex, "hex");

        // Prepend 0x00 if high bit is set (to keep positive)
        if (bytes[0] & 0x80) {
            bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
        }

        return RFC3161Protocol._encodeTLV(0x02, bytes);
    }

    /**
     * Encode INTEGER (0x02) from raw bytes (e.g., nonce)
     */
    static _encodeIntegerBytes(bytes) {
        let value = bytes;
        // Ensure positive by prepending 0x00 if high bit set
        if (value[0] & 0x80) {
            value = Buffer.concat([Buffer.from([0x00]), value]);
        }
        return RFC3161Protocol._encodeTLV(0x02, value);
    }

    /**
     * Encode OCTET STRING (0x04)
     */
    static _encodeOctetString(bytes) {
        return RFC3161Protocol._encodeTLV(0x04, bytes);
    }

    /**
     * Encode NULL (0x05)
     */
    static _encodeNull() {
        return Buffer.from([0x05, 0x00]);
    }

    /**
     * Encode OID (0x06) from dotted string notation
     */
    static _encodeOID(oidStr) {
        const parts = oidStr.split(".").map(Number);
        const bytes = [];

        // First two components are encoded as 40 * first + second
        bytes.push(40 * parts[0] + parts[1]);

        for (let i = 2; i < parts.length; i++) {
            let value = parts[i];
            const encodedParts = [];

            encodedParts.push(value & 0x7f);
            value >>= 7;

            while (value > 0) {
                encodedParts.push((value & 0x7f) | 0x80);
                value >>= 7;
            }

            bytes.push(...encodedParts.reverse());
        }

        return RFC3161Protocol._encodeTLV(0x06, Buffer.from(bytes));
    }

    // ─── Minimal ASN.1 DER Parsing Helpers ───────────────────────────────────

    /**
     * Parse a TLV at given offset
     * @returns {{ tag, length, contentStart, totalLength }}
     */
    static _parseTag(buffer, offset) {
        const tag = buffer[offset];
        let lengthByte = buffer[offset + 1];
        let contentStart = offset + 2;
        let length;

        if (lengthByte < 0x80) {
            length = lengthByte;
        } else {
            const numBytes = lengthByte & 0x7f;
            length = 0;
            for (let i = 0; i < numBytes; i++) {
                length = (length << 8) | buffer[contentStart++];
            }
        }

        return {
            tag,
            length,
            contentStart,
            totalLength: contentStart - offset + length,
        };
    }

    /**
     * Read an INTEGER value from buffer
     */
    static _readInteger(buffer, offset, length) {
        let value = 0;
        for (let i = 0; i < length; i++) {
            value = (value << 8) | buffer[offset + i];
        }
        return value;
    }
}
