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

    // Build full chain (leaf + intermediates), deduplicating
    const cert = CertificateUtils.fromPem(certPem);
    const chainSource = await resolveFileOrInline(this.config, "chainPath", "chainPem", "utf-8");
    const chainPems = chainSource
      ? this._buildChainWithDedup(certPem, cert, chainSource)
      : [certPem];

    return chainPems.map((pem) => CertificateUtils.fromPem(pem));
  }

  _buildChainWithDedup(certPem, cert, chainSource) {
    const parsed = CertificateUtils.parsePemChain(chainSource);
    const leafSubjectHex = CertificateUtils.getSubjectHex(cert);
    const chainPems = parsed.map((c) => CertificateUtils.toPem(c));

    if (parsed.length > 0 && CertificateUtils.getSubjectHex(parsed[0]) === leafSubjectHex) {
      return chainPems;
    }
    return [certPem, ...chainPems];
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
