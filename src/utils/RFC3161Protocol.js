import { isPkijsVerificationSuccess } from "../core/algorithms.js";
import crypto from "crypto";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { CryptoError } from "./Errors.js";
import { BufferUtils } from "./BufferUtils.js";
import { getHashOID } from "../core/algorithms.js";
import { CMS_CONTENT_TYPES, TST_CONTENT_TYPES, HASH_ALGORITHMS } from "../core/oids.js";

/**
 * RFC 3161 Timestamp Authority protocol handler
 * Handles building TimeStampReq and parsing TimeStampResp
 */
export class RFC3161Protocol {
  /**
   * Build RFC 3161 TimeStampReq DER buffer
   * @param {Buffer} hash - Data hash
   * @param {Buffer} [nonce] - Optional 16-byte nonce
   * @param {string} [algorithm="SHA-256"] - Hash algorithm name
   * @returns {Object} { der: Buffer, nonce: Buffer }
   */
  static buildRequest(hash, nonce, algorithm = "SHA-256") {
    const hashOid = getHashOID(algorithm);
    const hashOidDer = RFC3161Protocol._encodeOID(hashOid);

    // AlgorithmIdentifier SEQUENCE { OID, NULL }
    const algorithmIdentifier = RFC3161Protocol._encodeSequence(
      Buffer.concat([hashOidDer, RFC3161Protocol._encodeNull()]),
    );

    // MessageImprint SEQUENCE { AlgorithmIdentifier, OCTET STRING }
    const messageImprint = RFC3161Protocol._encodeSequence(
      Buffer.concat([algorithmIdentifier, RFC3161Protocol._encodeOctetString(hash)]),
    );

    // version INTEGER v1(1)
    const version = RFC3161Protocol._encodeInteger(1);

    // certReq BOOLEAN TRUE
    const certReq = Buffer.from([0x01, 0x01, 0xff]);

    // nonce INTEGER
    const finalNonce = nonce || crypto.randomBytes(16);
    const nonceDer = RFC3161Protocol._encodeIntegerBytes(finalNonce);

    // TimeStampReq SEQUENCE
    const tsaReq = RFC3161Protocol._encodeSequence(
      Buffer.concat([version, messageImprint, nonceDer, certReq]),
    );

    return { der: tsaReq, nonce: finalNonce };
  }

  /**
   * Parse RFC 3161 TimeStampResp response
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
    try {
      let offset = 0;

      // Parse outer SEQUENCE (TimeStampResp)
      const outer = RFC3161Protocol._parseTag(responseBuffer, offset);
      if (outer.tag !== 0x30) {
        throw new Error(`Expected SEQUENCE (0x30), got 0x${outer.tag.toString(16)}`);
      }
      offset = outer.contentStart;

      // Parse PKIStatusInfo SEQUENCE
      const statusInfo = RFC3161Protocol._parseTag(responseBuffer, offset);
      if (statusInfo.tag !== 0x30) {
        throw new Error("Expected PKIStatusInfo SEQUENCE");
      }

      // Parse PKIStatus INTEGER
      const statusInt = RFC3161Protocol._parseTag(responseBuffer, statusInfo.contentStart);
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

      // The rest is TimeStampToken (ContentInfo)
      const tokenTag = RFC3161Protocol._parseTag(responseBuffer, tokenOffset);
      if (tokenTag.tag !== 0x30) {
        throw new Error("Expected ContentInfo SEQUENCE for TimeStampToken");
      }

      return responseBuffer.slice(tokenOffset, tokenOffset + tokenTag.totalLength);
    } catch (error) {
      throw new CryptoError(`Failed to parse TSA response: ${error.message}`, "tsa_parse", error);
    }
  }

  /**
   * Validate a TimeStampToken (TSTInfo) against expected values
   * Per RFC 3161 and eIDAS requirements.
   *
   * @param {Buffer} token - DER encoded TimeStampToken (ContentInfo)
   * @param {Buffer} expectedHash - The original data hash (MessageImprint)
   * @param {Buffer} expectedNonce - The original request nonce
   * @param {Object} [options] - Validation options
   * @param {boolean} [options.verifySignature=false] - Verify TSA signature
   * @param {pkijs.Certificate[]} [options.trustedCerts=[]] - Trusted TSA certificates
   * @param {Buffer} [options.signedContent] - Original content that was timestamped
   * @param {string} [options.expectedPolicy] - Expected TSA policy OID
   * @param {number} [options.maxAccuracySeconds] - Maximum allowed accuracy in seconds
   */
  static async validateToken(
    token,
    expectedHash,
    expectedNonce,
    options = { verifySignature: false },
  ) {
    try {
      const asn1 = asn1js.fromBER(BufferUtils.toArrayBuffer(token));
      if (asn1.offset === -1) throw new Error("ASN.1 parsing failed");

      const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
      if (contentInfo.contentType !== CMS_CONTENT_TYPES.SIGNED_DATA) {
        // id-signedData
        throw new Error("TimeStampToken is not a SignedData structure");
      }

      const signedData = new pkijs.SignedData({
        schema: contentInfo.content,
      });

      const encap = signedData.encapContentInfo;
      if (encap.eContentType !== TST_CONTENT_TYPES.TST_INFO) {
        // id-ct-TSTInfo
        throw new Error("Encapsulated content is not TSTInfo");
      }

      // 0. Cryptographic Signature Verification (Opt-in for eIDAS compliance)
      if (options.verifySignature) {
        try {
          if (!options.signedContent) {
            throw new Error("Missing original timestamped content for verification");
          }

          const verificationResult = await signedData.verify({
            signer: 0,
            data: BufferUtils.toArrayBuffer(options.signedContent),
            trustedCerts: options.trustedCerts || [],
            checkChain: !!(options.trustedCerts && options.trustedCerts.length > 0),
          });

          const isValid =
            verificationResult === true ||
            (verificationResult != null &&
              typeof verificationResult === "object" &&
              verificationResult.result === true);

          if (!isValid) {
            throw new Error("TSA signature verification failed");
          }
        } catch (e) {
          // Fail only if we strictly requested signature verification
          throw new Error(`TSA cryptographic verification failed: ${e.message}`);
        }
      }

      if (!encap.eContent) throw new Error("Missing TSTInfo content");

      const tstInfoAsn1 = asn1js.fromBER(encap.eContent.valueBlock.valueHex);
      const tstInfo = new pkijs.TSTInfo({ schema: tstInfoAsn1.result });

      // 1. Verify MessageImprint (Hash)
      const actualHash = Buffer.from(tstInfo.messageImprint.hashedMessage.valueBlock.valueHex);
      if (!expectedHash.equals(actualHash)) {
        throw new Error("MessageImprint mismatch: timestamp does not cover the requested data");
      }

      // 2. Verify Nonce
      if (expectedNonce) {
        if (!tstInfo.nonce) {
          throw new Error("Nonce mismatch: token does not contain a nonce");
        }
        const actualNonce = Buffer.from(tstInfo.nonce.valueBlock.valueHex);
        // ASN.1 INTEGER encoding may add a leading 0x00 byte for positive numbers
        // with high bit set. Strip leading padding zeros for comparison.
        const stripLeadingZero = (buf) => {
          let start = 0;
          while (start < buf.length - 1 && buf[start] === 0 && buf[start + 1] & 0x80) {
            start++;
          }
          return start > 0 ? buf.slice(start) : buf;
        };
        const normalizedActual = stripLeadingZero(actualNonce);
        const normalizedExpected = stripLeadingZero(expectedNonce);
        if (!normalizedExpected.equals(normalizedActual)) {
          throw new Error("Nonce mismatch: possible replay or wrong response");
        }
      }

      // 3. Verify TSA Policy
      if (options.expectedPolicy && tstInfo.policy !== options.expectedPolicy) {
        throw new Error(
          `TSA policy mismatch: expected ${options.expectedPolicy}, got ${tstInfo.policy}`,
        );
      }

      // 4. Verify Accuracy
      if (options.maxAccuracySeconds !== undefined && tstInfo.accuracy) {
        const accuracySeconds = tstInfo.accuracy.seconds || 0;
        if (accuracySeconds > options.maxAccuracySeconds) {
          throw new Error(
            `TSA accuracy (${accuracySeconds}s) exceeds maximum allowed (${options.maxAccuracySeconds}s)`,
          );
        }
      }

      return true;
    } catch (error) {
      throw new CryptoError(
        `Timestamp validation failed: ${error.message}`,
        "tsa_validation",
        error,
      );
    }
  }

  static createDigestInfo(data, algo = "sha256") {
    const hash = crypto.createHash(algo).update(data).digest();
    const sha256OidDer = RFC3161Protocol._encodeOID(HASH_ALGORITHMS.SHA256);
    const algorithmIdentifier = RFC3161Protocol._encodeSequence(
      Buffer.concat([sha256OidDer, RFC3161Protocol._encodeNull()]),
    );
    return RFC3161Protocol._encodeSequence(
      Buffer.concat([algorithmIdentifier, RFC3161Protocol._encodeOctetString(hash)]),
    );
  }

  // ─── Minimal ASN.1 DER Helpers (kept for internal consistency) ───────────

  static _encodeLength(length) {
    if (length < 0x80) return Buffer.from([length]);
    if (length < 0x100) return Buffer.from([0x81, length]);
    if (length < 0x10000) return Buffer.from([0x82, (length >> 8) & 0xff, length & 0xff]);
    return Buffer.from([0x83, (length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff]);
  }

  static _encodeTLV(tag, value) {
    return Buffer.concat([Buffer.from([tag]), RFC3161Protocol._encodeLength(value.length), value]);
  }

  static _encodeSequence(content) {
    return RFC3161Protocol._encodeTLV(0x30, content);
  }

  static _encodeInteger(value) {
    let hex = value.toString(16);
    if (hex.length % 2 !== 0) hex = "0" + hex;
    let bytes = Buffer.from(hex, "hex");
    if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
    return RFC3161Protocol._encodeTLV(0x02, bytes);
  }

  static _encodeIntegerBytes(bytes) {
    let value = bytes;
    if (value[0] & 0x80) value = Buffer.concat([Buffer.from([0x00]), value]);
    return RFC3161Protocol._encodeTLV(0x02, value);
  }

  static _encodeOctetString(bytes) {
    return RFC3161Protocol._encodeTLV(0x04, bytes);
  }
  static _encodeNull() {
    return Buffer.from([0x05, 0x00]);
  }

  static _encodeOID(oidStr) {
    const parts = oidStr.split(".").map(Number);
    const bytes = [40 * parts[0] + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let val = parts[i];
      const p = [val & 0x7f];
      while ((val >>= 7) > 0) p.push((val & 0x7f) | 0x80);
      bytes.push(...p.reverse());
    }
    return RFC3161Protocol._encodeTLV(0x06, Buffer.from(bytes));
  }

  static _parseTag(buffer, offset) {
    if (offset < 0 || offset >= buffer.length) {
      throw new CryptoError(
        `ASN.1 parse error: offset ${offset} out of bounds (buffer length ${buffer.length})`,
        "tsa_parse",
      );
    }
    const tag = buffer[offset];
    if (offset + 1 >= buffer.length) {
      throw new CryptoError("ASN.1 parse error: truncated tag at end of buffer", "tsa_parse");
    }
    let lengthByte = buffer[offset + 1];
    let contentStart = offset + 2;
    let length = 0;
    if (lengthByte < 0x80) length = lengthByte;
    else {
      const num = lengthByte & 0x7f;
      if (num > 4) {
        throw new CryptoError(
          `ASN.1 parse error: length field too long (${num} bytes)`,
          "tsa_parse",
        );
      }
      if (contentStart + num > buffer.length) {
        throw new CryptoError("ASN.1 parse error: length field exceeds buffer", "tsa_parse");
      }
      for (let i = 0; i < num; i++) length = (length << 8) | buffer[contentStart++];
    }
    return {
      tag,
      length,
      contentStart,
      totalLength: contentStart - offset + length,
    };
  }

  static _readInteger(buffer, offset, length) {
    if (offset < 0 || offset + length > buffer.length) {
      throw new CryptoError("ASN.1 parse error: integer exceeds buffer bounds", "tsa_parse");
    }
    let val = 0;
    for (let i = 0; i < length; i++) val = (val << 8) | buffer[offset + i];
    return val;
  }
}
