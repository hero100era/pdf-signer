/**
 * Unified PSS (RSA-PSS) parameter construction.
 *
 * Three consumers need PSS parameters for different targets:
 *   1. Node.js crypto (BaseLocalKeyProvider) — padding + saltLength
 *   2. PKCS#11 (SoftHSMProvider)             — 24-byte mechanism buffer
 *   3. pkijs ASN.1 (AdvancedCMSBuilder)       — RSASSAPSSParams sequence
 *
 * All derive salt length from the same source of truth (PSS_SALT_LENGTHS
 * in algorithms.js) so a change in the hash→salt mapping propagates
 * consistently everywhere.
 */

import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import crypto from "crypto";
import { getHashOID, PSS_SALT_LENGTHS } from "./algorithms.js";
import { SIGNATURE_ALGORITHMS } from "./oids.js";
import { CryptoError } from "../utils/Errors.js";

// ── Shared helpers ──────────────────────────────────────────────────────────

/**
 * Resolve the PSS salt length for a given hash algorithm.
 * Throws with a descriptive message if the hash is unsupported.
 */
export function getSaltLength(hashAlgorithm) {
  const saltLength = PSS_SALT_LENGTHS[hashAlgorithm];
  if (saltLength === undefined) {
    throw new CryptoError(
      `PSS salt length unknown for hash algorithm "${hashAlgorithm}". ` +
        `Supported: ${Object.keys(PSS_SALT_LENGTHS).join(", ")}`,
      "pss_params",
    );
  }
  return saltLength;
}

// ── Node.js crypto target (BaseLocalKeyProvider) ────────────────────────────

/**
 * Build the `signOptions` object for Node's crypto.createSign when
 * the algorithm uses RSA-PSS padding.
 *
 * Usage:
 *   sign.sign(buildNodePSSOptions(hashAlgorithm, this.privateKey))
 */
export function buildNodePSSOptions(hashAlgorithm, privateKey) {
  return {
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: getSaltLength(hashAlgorithm),
  };
}

// ── PKCS#11 target (SoftHSMProvider) ────────────────────────────────────────

/**
 * Build a 24-byte buffer representing PKCS#11 PSS parameters for SoftHSM.
 *
 * Layout (three 64-bit little-endian unsigned integers):
 *   [0..7]   hashAlg    — PKCS#11 mechanism constant for the hash
 *   [8..15]  mgf        — PKCS#11 MGF constant
 *   [16..23] sLen       — salt length in bytes
 */
export function buildPKCS11PSSParams(hashAlgorithm, Pkcs11js) {
  const mgfMap = {
    "SHA-256": Pkcs11js.CKG_MGF1_SHA256,
    "SHA-384": Pkcs11js.CKG_MGF1_SHA384,
    "SHA-512": Pkcs11js.CKG_MGF1_SHA512,
  };
  const hashMap = {
    "SHA-256": Pkcs11js.CKM_SHA256,
    "SHA-384": Pkcs11js.CKM_SHA384,
    "SHA-512": Pkcs11js.CKM_SHA512,
  };

  const params = Buffer.alloc(24);
  params.writeBigUInt64LE(BigInt(hashMap[hashAlgorithm]), 0);
  params.writeBigUInt64LE(BigInt(mgfMap[hashAlgorithm]), 8);
  params.writeBigUInt64LE(BigInt(getSaltLength(hashAlgorithm)), 16);
  return params;
}

// ── pkijs ASN.1 target (AdvancedCMSBuilder) ─────────────────────────────────

/**
 * Build an ASN.1-encoded RSASSAPSSParams sequence for CMS SignedData.
 *
 * Returns a raw asn1js sequence ready to be assigned to
 * signerInfo.signatureAlgorithm.algorithmParams.
 */
export function buildCMSBuilderPSSParams(hashAlgorithm) {
  const hashOID = getHashOID(hashAlgorithm);

  const mgf1Params = new pkijs.AlgorithmIdentifier({
    algorithmId: hashOID,
    algorithmParams: new asn1js.Null(),
  });

  const params = new pkijs.RSASSAPSSParams({
    hashAlgorithm: new pkijs.AlgorithmIdentifier({
      algorithmId: hashOID,
      algorithmParams: new asn1js.Null(),
    }),
    maskGenAlgorithm: new pkijs.AlgorithmIdentifier({
      algorithmId: SIGNATURE_ALGORITHMS.MGF1,
      algorithmParams: mgf1Params.toSchema(),
    }),
    saltLength: getSaltLength(hashAlgorithm),
    trailerField: 1,
  });

  return params.toSchema();
}
