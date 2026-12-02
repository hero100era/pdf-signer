import { getHashOID } from "../core/algorithms.js";
import crypto from "crypto";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { CryptoError, PdfSignerError } from "./Errors.js";
import { BufferUtils } from "./BufferUtils.js";
import {
  CERTIFICATE_EXTENSIONS,
  CMS_CONTENT_TYPES,
  EXTENDED_KEY_USAGES,
  TST_CONTENT_TYPES,
} from "../core/oids.js";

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
        throw new CryptoError(
          `Expected SEQUENCE (0x30), got 0x${outer.tag.toString(16)}`,
          "tsa_parse",
        );
      }
      offset = outer.contentStart;

      // Parse PKIStatusInfo SEQUENCE
      const statusInfo = RFC3161Protocol._parseTag(responseBuffer, offset);
      if (statusInfo.tag !== 0x30) {
        throw new CryptoError("Expected PKIStatusInfo SEQUENCE", "tsa_parse");
      }

      // Parse PKIStatus INTEGER
      const statusInt = RFC3161Protocol._parseTag(responseBuffer, statusInfo.contentStart);
      if (statusInt.tag !== 0x02 || statusInt.length === 0) {
        throw new CryptoError("Expected non-empty PKIStatus INTEGER", "tsa_parse");
      }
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
        throw new CryptoError(
          `TSA rejected request with status: ${statusNames[statusValue] || statusValue}`,
          "tsa_rejected",
        );
      }

      // Move past PKIStatusInfo
      const tokenOffset = statusInfo.contentStart + statusInfo.length;
      if (tokenOffset >= responseBuffer.length) {
        throw new CryptoError("No TimeStampToken in TSA response", "tsa_parse");
      }

      // The rest is TimeStampToken (ContentInfo)
      const tokenTag = RFC3161Protocol._parseTag(responseBuffer, tokenOffset);
      if (tokenTag.tag !== 0x30) {
        throw new CryptoError("Expected ContentInfo SEQUENCE for TimeStampToken", "tsa_parse");
      }
      if (tokenOffset + tokenTag.totalLength > responseBuffer.length) {
        throw new CryptoError("Truncated TimeStampToken in TSA response", "tsa_parse");
      }

      return responseBuffer.subarray(tokenOffset, tokenOffset + tokenTag.totalLength);
    } catch (error) {
      if (error instanceof PdfSignerError) throw error;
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
   * @param {string} [options.expectedHashAlgorithm] - Expected MessageImprint hash algorithm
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
      if (asn1.offset === -1) throw new CryptoError("ASN.1 parsing failed", "tsa_validation");

      const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
      if (contentInfo.contentType !== CMS_CONTENT_TYPES.SIGNED_DATA) {
        // id-signedData
        throw new CryptoError("TimeStampToken is not a SignedData structure", "tsa_validation");
      }

      const signedData = new pkijs.SignedData({
        schema: contentInfo.content,
      });

      const encap = signedData.encapContentInfo;
      if (encap.eContentType !== TST_CONTENT_TYPES.TST_INFO) {
        // id-ct-TSTInfo
        throw new CryptoError("Encapsulated content is not TSTInfo", "tsa_validation");
      }

      if (!encap.eContent) throw new CryptoError("Missing TSTInfo content", "tsa_validation");

      const tstInfoAsn1 = asn1js.fromBER(encap.eContent.valueBlock.valueHex);
      if (tstInfoAsn1.offset === -1) {
        throw new CryptoError("Failed to parse encapsulated TSTInfo ASN.1", "tsa_validation");
      }
      const tstInfo = new pkijs.TSTInfo({ schema: tstInfoAsn1.result });

      // 0. Cryptographic Signature Verification
      // Note: RFC 3161 TimeStampToken is an ENCAPSULATED SignedData (signing TSTInfo eContent).
      // Do NOT pass external signedContent as `data`, otherwise pkijs hashes the wrong payload.
      if (options.verifySignature) {
        try {
          const trustedCerts = options.trustedCerts || [];
          if (!options.signedContent) {
            throw new CryptoError(
              "Missing original timestamped content for verification",
              "tsa_validation",
            );
          }
          const verifyParams = {
            signer: 0,
            data: BufferUtils.toArrayBuffer(options.signedContent),
            trustedCerts,
            checkChain: trustedCerts.length > 0,
          };
          if (tstInfo.genTime) {
            verifyParams.checkDate = tstInfo.genTime;
          }

          const verificationResult = await signedData.verify(verifyParams);

          const isValid =
            verificationResult === true ||
            (verificationResult != null &&
              typeof verificationResult === "object" &&
              verificationResult.result === true);

          if (!isValid) {
            throw new CryptoError("TSA signature verification failed", "tsa_signature");
          }

          // RFC 3161 §2.3: If TSA certificates are embedded, ensure the TSA signer cert has id-kp-timeStamping EKU
          if (signedData.certificates?.length > 0) {
            const hasTsaEku = signedData.certificates.some((cert) =>
              RFC3161Protocol._hasTimeStampingEku(cert),
            );
            if (!hasTsaEku) {
              throw new CryptoError(
                "TSA certificate lacks required id-kp-timeStamping Extended Key Usage",
                "tsa_signature",
              );
            }
          }
        } catch (e) {
          if (e instanceof PdfSignerError) throw e;
          throw new CryptoError(
            `TSA cryptographic verification failed: ${e.message}`,
            "tsa_signature",
            e,
          );
        }
      }

      // 1. Verify MessageImprint (Hash Algorithm + Digest)
      if (options.expectedHashAlgorithm) {
        const expectedOid = getHashOID(options.expectedHashAlgorithm);
        const actualOid = tstInfo.messageImprint.hashAlgorithm.algorithmId;
        if (actualOid !== expectedOid) {
          throw new CryptoError(
            `MessageImprint hash algorithm mismatch: expected ${expectedOid}, got ${actualOid}`,
            "tsa_hash_mismatch",
          );
        }
      }

      const actualHash = Buffer.from(tstInfo.messageImprint.hashedMessage.valueBlock.valueHex);
      if (!expectedHash.equals(actualHash)) {
        throw new CryptoError(
          "MessageImprint mismatch: timestamp does not cover the requested data",
          "tsa_hash_mismatch",
        );
      }

      // 2. Verify Nonce
      if (expectedNonce) {
        if (!tstInfo.nonce) {
          throw new CryptoError(
            "Nonce mismatch: token does not contain a nonce",
            "tsa_nonce_mismatch",
          );
        }
        const actualNonce = Buffer.from(tstInfo.nonce.valueBlock.valueHex);
        const normalizedActual = BufferUtils.stripAsn1LeadingZeros(actualNonce);
        const normalizedExpected = BufferUtils.stripAsn1LeadingZeros(expectedNonce);
        if (!normalizedExpected.equals(normalizedActual)) {
          throw new CryptoError(
            "Nonce mismatch: possible replay or wrong response",
            "tsa_nonce_mismatch",
          );
        }
      }

      // 3. Verify TSA Policy
      if (options.expectedPolicy && tstInfo.policy !== options.expectedPolicy) {
        throw new CryptoError(
          `TSA policy mismatch: expected ${options.expectedPolicy}, got ${tstInfo.policy}`,
          "tsa_policy_mismatch",
        );
      }

      // 4. Verify Accuracy (including millis and micros)
      if (options.maxAccuracySeconds !== undefined && tstInfo.accuracy) {
        const accuracySeconds =
          (tstInfo.accuracy.seconds || 0) +
          (tstInfo.accuracy.millis || 0) / 1e3 +
          (tstInfo.accuracy.micros || 0) / 1e6;
        if (accuracySeconds > options.maxAccuracySeconds) {
          throw new CryptoError(
            `TSA accuracy (${accuracySeconds}s) exceeds maximum allowed (${options.maxAccuracySeconds}s)`,
            "tsa_accuracy_exceeded",
          );
        }
      }

      return true;
    } catch (error) {
      if (error instanceof PdfSignerError) throw error;
      throw new CryptoError(
        `Timestamp validation failed: ${error.message}`,
        "tsa_validation",
        error,
      );
    }
  }

  static _hasTimeStampingEku(cert) {
    const ekuExt = cert?.extensions?.find(
      (e) => e.extnID === CERTIFICATE_EXTENSIONS.EXTENDED_KEY_USAGE,
    );
    if (!ekuExt) return false;
    try {
      const parsed = asn1js.fromBER(ekuExt.extnValue.valueBlock.valueHex);
      if (parsed.offset === -1) return false;
      const ekus = parsed.result.valueBlock.value.map((v) => v.valueBlock.toString());
      return ekus.includes(EXTENDED_KEY_USAGES.TIME_STAMPING);
    } catch {
      return false;
    }
  }

  static _encodeLength(length) {
    if (length < 0x80) return Buffer.from([length]);
    if (length < 0x100) return Buffer.from([0x81, length]);
    if (length < 0x10000) return Buffer.from([0x82, (length >>> 8) & 0xff, length & 0xff]);
    return Buffer.from([
      0x83,
      (length >>> 16) & 0xff,
      (length >>> 8) & 0xff,
      length & 0xff,
    ]);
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
    // Strip redundant leading 0x00 bytes for canonical DER encoding
    let value = BufferUtils.stripAsn1LeadingZeros(Buffer.from(bytes));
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
      let val = parts[i] >>> 0;
      const p = [val & 0x7f];
      while ((val >>>= 7) > 0) p.push((val & 0x7f) | 0x80);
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
    const lengthByte = buffer[offset + 1];
    let contentStart = offset + 2;
    let length = 0;
    if (lengthByte < 0x80) {
      length = lengthByte;
    } else {
      const num = lengthByte & 0x7f;
      if (num === 0) {
        throw new CryptoError("ASN.1 parse error: indefinite length is not supported", "tsa_parse");
      }
      if (num > 4) {
        throw new CryptoError(
          `ASN.1 parse error: length field too long (${num} bytes)`,
          "tsa_parse",
        );
      }
      if (contentStart + num > buffer.length) {
        throw new CryptoError("ASN.1 parse error: length field exceeds buffer", "tsa_parse");
      }
      for (let i = 0; i < num; i++) length = length * 256 + buffer[contentStart++];
    }
    return {
      tag,
      length,
      contentStart,
      totalLength: contentStart - offset + length,
    };
  }

  static _readInteger(buffer, offset, length) {
    if (length <= 0 || offset < 0 || offset + length > buffer.length) {
      throw new CryptoError("ASN.1 parse error: integer exceeds buffer bounds", "tsa_parse");
    }
    let val = 0;
    for (let i = 0; i < length; i++) val = val * 256 + buffer[offset + i];
    return val;
  }
}
