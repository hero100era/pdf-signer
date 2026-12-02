/**
 * Unified PSS (RSA-PSS) parameter construction.
 *
 * Three consumers need PSS parameters for different targets:
 *   1. Node.js crypto (BaseLocalKeyProvider) — padding + saltLength
 *   2. PKCS#11 (SoftHSMProvider)             — native CK_ULONG mechanism buffer
 *   3. pkijs ASN.1 (AdvancedCMSBuilder)      — RSASSAPSSParams sequence
 *
 * All derive salt length from the same source of truth (PSS_SALT_LENGTHS
 * in algorithms.js) so a change in the hash→salt mapping propagates
 * consistently everywhere.
 */

import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import crypto from "crypto";
import { getHashOID, normalizeHashName, PSS_SALT_LENGTHS } from "./algorithms.js";
import { SIGNATURE_ALGORITHMS } from "./oids.js";
import { CryptoError } from "../utils/Errors.js";

function resolveNormalizedHash(hashAlgorithm) {
  try {
    const normalized = normalizeHashName(hashAlgorithm);
    if (PSS_SALT_LENGTHS[normalized] !== undefined) return normalized;
  } catch {
    // Fall through to throw descriptive CryptoError below
  }
  throw new CryptoError(
    `PSS salt length unknown for hash algorithm "${hashAlgorithm}". Supported: sha256, sha384, sha512`,
    "pss_params",
  );
}

// ── Shared helpers ──────────────────────────────────────────────────────────

/**
 * Resolve the PSS salt length for a given hash algorithm.
 * Throws with a descriptive message if the hash is unsupported.
 */
export function getSaltLength(hashAlgorithm) {
  return PSS_SALT_LENGTHS[resolveNormalizedHash(hashAlgorithm)];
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
 * Build a platform-native CK_RSA_PKCS_PSS_PARAMS buffer for PKCS#11.
 *
 * CK_ULONG is C `unsigned long`:
 *   - 4 bytes on Windows (LLP64) and 32-bit architectures (12-byte struct)
 *   - 8 bytes on 64-bit Unix/macOS (LP64) (24-byte struct)
 */
export function buildPKCS11PSSParams(hashAlgorithm, Pkcs11js) {
  const normalized = resolveNormalizedHash(hashAlgorithm);
  const mgfMap = {
    sha256: Pkcs11js.CKG_MGF1_SHA256,
    sha384: Pkcs11js.CKG_MGF1_SHA384,
    sha512: Pkcs11js.CKG_MGF1_SHA512,
  };
  const hashMap = {
    sha256: Pkcs11js.CKM_SHA256,
    sha384: Pkcs11js.CKM_SHA384,
    sha512: Pkcs11js.CKM_SHA512,
  };

  const hashAlg = hashMap[normalized];
  const mgf = mgfMap[normalized];
  const sLen = PSS_SALT_LENGTHS[normalized];

  if (hashAlg === undefined || mgf === undefined) {
    throw new CryptoError(
      `PKCS#11 PSS mechanism constants unavailable for hash algorithm "${hashAlgorithm}"`,
      "pss_params",
    );
  }

  const is32BitULong =
    process.platform === "win32" || process.arch === "ia32" || process.arch === "arm";

  if (is32BitULong) {
    const params = Buffer.alloc(12);
    params.writeUInt32LE(hashAlg >>> 0, 0);
    params.writeUInt32LE(mgf >>> 0, 4);
    params.writeUInt32LE(sLen >>> 0, 8);
    return params;
  }

  const params = Buffer.alloc(24);
  params.writeBigUInt64LE(BigInt(hashAlg), 0);
  params.writeBigUInt64LE(BigInt(mgf), 8);
  params.writeBigUInt64LE(BigInt(sLen), 16);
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
  const normalized = resolveNormalizedHash(hashAlgorithm);
  const hashOID = getHashOID(normalized);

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
    saltLength: PSS_SALT_LENGTHS[normalized],
    trailerField: 1,
  });

  return params.toSchema();
}
