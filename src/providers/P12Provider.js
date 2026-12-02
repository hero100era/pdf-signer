// src/providers/P12Provider.js

/**
 * P12/PKCS#12 Provider using node-forge for key material extraction.
 */

import crypto from "crypto";
import forge from "node-forge";
import { BaseLocalKeyProvider } from "./BaseLocalKeyProvider.js";
import { ProviderError, ValidationError, CryptoError } from "../utils/Errors.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { resolveFileOrInline } from "../core/ProviderConfigSchema.js";

export class P12Provider extends BaseLocalKeyProvider {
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
    const rawBuffer = await resolveFileOrInline(this.config, "p12Path", "p12Buffer");

    if (!rawBuffer) {
      throw new ValidationError("P12Provider requires either p12Path or p12Buffer");
    }

    if (!Buffer.isBuffer(rawBuffer) && !(rawBuffer instanceof Uint8Array)) {
      throw new ValidationError("p12Buffer must be a Buffer or Uint8Array");
    }

    const p12Buffer = Buffer.isBuffer(rawBuffer) ? rawBuffer : Buffer.from(rawBuffer);

    const p12Der = forge.util.createBuffer(p12Buffer.toString("binary"));
    const p12Asn1 = forge.asn1.fromDer(p12Der);
    const p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, this.config.password || "");

    const shroudedKeyBags =
      p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[
        forge.pki.oids.pkcs8ShroudedKeyBag
      ] || [];
    const plainKeyBags =
      p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || [];
    const keyBag = shroudedKeyBags[0] || plainKeyBags[0];

    if (!keyBag) throw new ProviderError("No private key found in P12 file", "P12Provider");

    // node-forge only supports RSA. EC keys lack the RSA modulus property (n).
    if (!keyBag.key?.n) {
      throw new ValidationError(
        "P12Provider only supports RSA keys. " +
          "For ECDSA signing use PemProvider or a KMS/HSM provider.",
      );
    }

    const privateKeyPem = forge.pki.privateKeyToPem(keyBag.key);
    try {
      this.privateKey = crypto.createPrivateKey({
        key: privateKeyPem,
        format: "pem",
      });
    } catch (error) {
      throw new CryptoError(
        `Failed to load private key from P12: ${error.message}`,
        "key_load",
        error,
      );
    }

    const certs = (
      p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || []
    )
      .filter((b) => b && b.cert)
      .map((b) => {
        const der = forge.asn1.toDer(forge.pki.certificateToAsn1(b.cert)).getBytes();
        return CertificateUtils.fromDer(Buffer.from(der, "binary"));
      });

    if (certs.length === 0)
      throw new ProviderError("No certificates found in P12 file", "P12Provider");

    return CertificateUtils.sortChain(certs);
  }

  clearSensitiveData() {
    if (this.config) {
      this.config.password = null;
      this.config.p12Buffer = null;
    }
  }

  async cleanupKeyMaterial() {
    this.privateKey = null;
    this.clearSensitiveData();
  }
}
