// src/providers/PemProvider.js

/**
 * PEM Provider for PEM-based certificates and private keys.
 *
 * This provider loads certificates and private keys from PEM files, supporting
 * both RSA and ECDSA keys. It uses Node.js built-in crypto for signing operations.
 */

import crypto from "crypto";
import { BaseLocalKeyProvider } from "./BaseLocalKeyProvider.js";
import { ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { resolveFileOrInline } from "../core/ProviderConfigSchema.js";

export class PemProvider extends BaseLocalKeyProvider {
  constructor(config) {
    super(config);
    this.privateKey = null;
  }

  async initialize() {
    await this._runInit({
      skipValidation: this.config.skipCertValidation === true,
    });
  }

  async loadKeyMaterial() {
    const certPem = await resolveFileOrInline(this.config, "certPath", "certPem", "utf-8");
    if (!certPem) {
      throw new ValidationError("PemProvider requires either certPath or certPem");
    }

    const keyPem = await resolveFileOrInline(this.config, "keyPath", "keyPem", "utf-8");
    if (!keyPem) {
      throw new ValidationError("PemProvider requires either keyPath or keyPem");
    }

    try {
      this.privateKey = crypto.createPrivateKey({
        key: keyPem,
        format: "pem",
        passphrase: this.config.keyPassphrase,
      });
    } catch (error) {
      throw new CryptoError(`Failed to load private key: ${error.message}`, "key_load", error);
    }

    // Build full chain (leaf + intermediates), deduplicating by DER bytes and sorting
    const cert = CertificateUtils.fromPem(certPem);
    const chainSource = await resolveFileOrInline(this.config, "chainPath", "chainPem", "utf-8");
    if (!chainSource) {
      return [cert];
    }

    return this._buildSortedUniqueChain(cert, chainSource);
  }

  _buildSortedUniqueChain(cert, chainSource) {
    const parsed = CertificateUtils.parsePemChain(chainSource);
    const seenDer = new Set();
    const uniqueCerts = [];

    for (const candidate of [cert, ...parsed]) {
      const derHex = CertificateUtils.toDer(candidate).toString("hex");
      if (!seenDer.has(derHex)) {
        seenDer.add(derHex);
        uniqueCerts.push(candidate);
      }
    }

    return CertificateUtils.sortChain(uniqueCerts);
  }

  clearSensitiveData() {
    if (this.config) {
      this.config.keyPassphrase = null;
      this.config.keyPem = null;
      this.config.certPem = null;
    }
  }

  async cleanupKeyMaterial() {
    this.privateKey = null;
    this.clearSensitiveData();
  }
}
