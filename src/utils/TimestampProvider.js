// src/utils/TimestampProvider.js
import forge from "node-forge";
import crypto from "crypto";
import { defaultLogger } from "./Logger.js";

/**
 * RFC 3161 Timestamp Authority client
 */
export class TimestampProvider {
    constructor(config = {}) {
        this.config = {
            url: config.url || process.env.TSA_URL || "http://timestamp.digicert.com",
            username: config.username || process.env.TSA_USERNAME || null,
            password: config.password || process.env.TSA_PASSWORD || null,
            timeout: config.timeout || parseInt(process.env.TSA_TIMEOUT) || 15000,
        };
        this.logger = config.logger || defaultLogger;
    }

    /**
     * Get a timestamp token for the given data
     * @param {Buffer} data - The signature bytes to timestamp
     * @returns {Promise<Buffer>} - DER encoded TimeStampToken
     */
    async getTimestamp(data) {
        try {
            const hash = crypto.createHash("sha256").update(data).digest();
            const tsaRequest = this._buildTSARequest(hash);

            this.logger.info(`[TSA] Sending request to ${this.config.url}`);

            const headers = {
                "Content-Type": "application/timestamp-query",
                Accept: "application/timestamp-reply",
            };

            if (this.config.username && this.config.password) {
                const credentials = Buffer.from(
                    `${this.config.username}:${this.config.password}`,
                ).toString("base64");
                headers["Authorization"] = `Basic ${credentials}`;
            }

            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), this.config.timeout);

            try {
                const response = await fetch(this.config.url, {
                    method: "POST",
                    headers,
                    body: tsaRequest,
                    signal: controller.signal,
                });

                clearTimeout(timeoutId);

                if (!response.ok) {
                    throw new Error(`HTTP ${response.status}: ${response.statusText}`);
                }

                this.logger.trace(`[TSA] Response status: ${response.status}`);

                const arrayBuffer = await response.arrayBuffer();
                const tsaResponse = Buffer.from(arrayBuffer);
                return this._extractTimestampToken(tsaResponse);
            } catch (error) {
                clearTimeout(timeoutId);
                throw error;
            }
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            throw new Error(`Timestamp request failed: ${msg}`);
        }
    }

    /**
     * Build RFC 3161 TimeStampReq DER buffer
     * @param {Buffer} hash - SHA-256 hash of the data to timestamp
     * @returns {Buffer} DER encoded TimeStampReq
     */
    _buildTSARequest(hash) {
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
        const sha256OidDer = this._encodeOID("2.16.840.1.101.3.4.2.1");

        // AlgorithmIdentifier SEQUENCE { OID, NULL }
        const algorithmIdentifier = this._encodeSequence(
            Buffer.concat([sha256OidDer, this._encodeNull()]),
        );

        // MessageImprint SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        const messageImprint = this._encodeSequence(
            Buffer.concat([algorithmIdentifier, this._encodeOctetString(hash)]),
        );

        // version INTEGER v1(1)
        const version = this._encodeInteger(1);

        // certReq BOOLEAN TRUE  (tag 0x01, length 0x01, value 0xff)
        const certReq = Buffer.from([0x01, 0x01, 0xff]);

        // nonce INTEGER (random 8 bytes for uniqueness)
        const nonceBytes = crypto.randomBytes(8);
        const nonce = this._encodeIntegerBytes(nonceBytes);

        // TimeStampReq SEQUENCE
        const tsaReq = this._encodeSequence(
            Buffer.concat([version, messageImprint, nonce, certReq]),
        );

        return tsaReq;
    }

    /**
     * Extract TimeStampToken from TimeStampResp
     * @param {Buffer} responseBuffer
     * @returns {Buffer} DER encoded TimeStampToken (ContentInfo)
     */
    _extractTimestampToken(responseBuffer) {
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
            const outer = this._parseTag(responseBuffer, offset);
            if (outer.tag !== 0x30) {
                throw new Error(
                    `Expected SEQUENCE (0x30), got 0x${outer.tag.toString(16)}`,
                );
            }
            offset = outer.contentStart;

            // Parse PKIStatusInfo SEQUENCE
            const statusInfo = this._parseTag(responseBuffer, offset);
            if (statusInfo.tag !== 0x30) {
                throw new Error("Expected PKIStatusInfo SEQUENCE");
            }

            // Parse PKIStatus INTEGER (first element of PKIStatusInfo)
            const statusInt = this._parseTag(
                responseBuffer,
                statusInfo.contentStart,
            );
            const statusValue = this._readInteger(
                responseBuffer,
                statusInt.contentStart,
                statusInt.length,
            );

            this.logger.trace(`[TSA] PKIStatus: ${statusValue}`);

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
            const tokenTag = this._parseTag(responseBuffer, tokenOffset);
            if (tokenTag.tag !== 0x30) {
                throw new Error(
                    "Expected ContentInfo SEQUENCE for TimeStampToken",
                );
            }

            // Return the raw DER of the TimeStampToken
            const tokenEnd = tokenOffset + tokenTag.totalLength;
            const token = responseBuffer.slice(tokenOffset, tokenEnd);

            this.logger.trace(`[TSA] Token extracted: ${token.length} bytes`);
            return token;
        } catch (error) {
            throw new Error(`Failed to parse TSA response: ${error.message}`);
        }
    }

    // ─── Minimal ASN.1 DER Encoding Helpers ──────────────────────────────────

    /**
     * Encode ASN.1 length in DER format
     */
    _encodeLength(length) {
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
    _encodeTLV(tag, value) {
        return Buffer.concat([
            Buffer.from([tag]),
            this._encodeLength(value.length),
            value,
        ]);
    }

    /**
     * Encode SEQUENCE (0x30)
     */
    _encodeSequence(content) {
        return this._encodeTLV(0x30, content);
    }

    /**
     * Encode INTEGER (0x02) from a JS number
     */
    _encodeInteger(value) {
        // Simple positive integer encoding
        let hex = value.toString(16);
        if (hex.length % 2 !== 0) hex = "0" + hex;
        let bytes = Buffer.from(hex, "hex");

        // Prepend 0x00 if high bit is set (to keep positive)
        if (bytes[0] & 0x80) {
            bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
        }

        return this._encodeTLV(0x02, bytes);
    }

    /**
     * Encode INTEGER (0x02) from raw bytes (e.g., nonce)
     */
    _encodeIntegerBytes(bytes) {
        let value = bytes;
        // Ensure positive by prepending 0x00 if high bit set
        if (value[0] & 0x80) {
            value = Buffer.concat([Buffer.from([0x00]), value]);
        }
        return this._encodeTLV(0x02, value);
    }

    /**
     * Encode OCTET STRING (0x04)
     */
    _encodeOctetString(bytes) {
        return this._encodeTLV(0x04, bytes);
    }

    /**
     * Encode NULL (0x05)
     */
    _encodeNull() {
        return Buffer.from([0x05, 0x00]);
    }

    /**
     * Encode OID (0x06) from dotted string notation
     */
    _encodeOID(oidStr) {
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

        return this._encodeTLV(0x06, Buffer.from(bytes));
    }

    // ─── Minimal ASN.1 DER Parsing Helpers ───────────────────────────────────

    /**
     * Parse a TLV at given offset
     * @returns {{ tag, length, contentStart, totalLength }}
     */
    _parseTag(buffer, offset) {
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
    _readInteger(buffer, offset, length) {
        let value = 0;
        for (let i = 0; i < length; i++) {
            value = (value << 8) | buffer[offset + i];
        }
        return value;
    }
}
