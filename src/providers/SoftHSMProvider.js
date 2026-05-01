// src/providers/SoftHSMProvider.js
import { createRequire } from "module";
import { BaseProvider } from "./BaseProvider.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { ProviderError, CryptoError } from "../utils/Errors.js";
import {
  assertSupportedSignatureAlgorithm,
  getPKCS11Mechanism,
  getSignatureScheme,
  getHashAlgorithm,
} from "../core/algorithms.js";

const require = createRequire(import.meta.url);

export class SoftHSMProvider extends BaseProvider {
  constructor(config) {
    super(config);
    this.pkcs11 = null;
    this.session = null;
    this.privateKeyHandle = null;
    this.isQSCD = true; // HSM based
  }

  async initialize() {
    try {
      // Dynamically import pkcs11js (CommonJS module)
      const Pkcs11js = require("pkcs11js");
      this._pkcs11js = Pkcs11js;
      this.pkcs11 = new Pkcs11js.PKCS11();

      // Load PKCS#11 library
      const libraryPath =
        this.config.libraryPath || process.env.HSM_LIB || "/usr/lib/softhsm/libsofthsm2.so";
      this.pkcs11.load(libraryPath);
      this.pkcs11.C_Initialize();

      // Get slot list and find our slot
      const slots = this.pkcs11.C_GetSlotList(true);
      if (slots.length === 0) {
        throw new ProviderError("No HSM slots found. Is SoftHSM initialized?", "SoftHSMProvider");
      }

      const slotIndex = this.config.slot ?? parseInt(process.env.HSM_SLOT || "0", 10);
      if (slotIndex >= slots.length) {
        throw new ProviderError(
          `Slot ${slotIndex} not found. Available slots: ${slots.length}`,
          "SoftHSMProvider",
        );
      }

      const slot = slots[slotIndex];
      const slotInfo = this.pkcs11.C_GetSlotInfo(slot);
      this.logger.info(`[SoftHSM] Using HSM slot: ${slotInfo.slotDescription.trim()}`);

      // Open session
      this.session = this.pkcs11.C_OpenSession(
        slot,
        Pkcs11js.CKF_SERIAL_SESSION | Pkcs11js.CKF_RW_SESSION,
      );

      // Login with PIN
      const pin = this.config.pin || process.env.HSM_PIN;
      if (!pin) {
        throw new ProviderError(
          "HSM_PIN is not provided in config or environment",
          "SoftHSMProvider",
        );
      }

      this.pkcs11.C_Login(this.session, Pkcs11js.CKU_USER, pin);

      // Clear PIN from config after successful login
      this.config.pin = null;

      // Find private key by label
      this.privateKeyHandle = await this._findPrivateKey();

      // Load certificates
      await this._loadCertificate();

      this.initialized = true;
      this.logger.info("[SoftHSM] SoftHSMProvider initialized successfully");
    } catch (error) {
      await this._cleanup();
      throw this._wrapError(error, "initialization");
    }
  }

  async sign(dataToSign, algorithm = "SHA256withRSA") {
    this.ensureInitialized();
    assertSupportedSignatureAlgorithm(algorithm);

    try {
      const Pkcs11js = this._pkcs11js;
      const scheme = getSignatureScheme(algorithm);
      const mechanismName = getPKCS11Mechanism(algorithm);

      const mechanism = { mechanism: Pkcs11js[mechanismName] };

      if (scheme === "pss") {
        const hashAlg = getHashAlgorithm(algorithm);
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
        const sLenMap = { "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 };

        // CK_RSA_PKCS_PSS_PARAMS: { hashAlg, mgf, sLen }
        const params = Buffer.alloc(24);
        params.writeBigUInt64LE(BigInt(hashMap[hashAlg]), 0);
        params.writeBigUInt64LE(BigInt(mgfMap[hashAlg]), 8);
        params.writeBigUInt64LE(BigInt(sLenMap[hashAlg]), 16);

        mechanism.parameter = params;
      }

      this.pkcs11.C_SignInit(this.session, mechanism, this.privateKeyHandle);
      const signature = this.pkcs11.C_Sign(
        this.session,
        dataToSign,
        Buffer.alloc(this._getMaxSignatureSize(algorithm)),
      );

      return Buffer.from(signature);
    } catch (error) {
      if (error instanceof ProviderError || error instanceof CryptoError) throw error;
      throw new CryptoError(`SoftHSM signing failed: ${error.message}`, "sign", error);
    }
  }

  async destroy() {
    await this._cleanup();
    await super.destroy();
  }

  async _findPrivateKey() {
    const Pkcs11js = this._pkcs11js;
    const keyLabel = Buffer.from(this.config.keyLabel || "signing-key");

    const classBuf = Buffer.alloc(4);
    classBuf.writeUInt32LE(Pkcs11js.CKO_PRIVATE_KEY, 0);

    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: Pkcs11js.CKA_CLASS, value: classBuf }, // CKO_PRIVATE_KEY
      { type: Pkcs11js.CKA_LABEL, value: keyLabel },
    ]);

    const objects = this.pkcs11.C_FindObjects(this.session, 1);
    this.pkcs11.C_FindObjectsFinal(this.session);

    if (objects.length === 0) {
      throw new ProviderError(
        `Private key with label '${this.config.keyLabel}' not found in HSM`,
        "SoftHSMProvider",
      );
    }

    return objects[0];
  }

  async _loadCertificate() {
    const Pkcs11js = this._pkcs11js;
    if (this.config.certPath) {
      const { readFile } = await import("fs/promises");
      const certPem = await readFile(this.config.certPath, "utf8");
      const cert = CertificateUtils.fromPem(certPem);
      this.validateSigningCertificate(cert);

      const chainPems = this.config.chainPath
        ? CertificateUtils.parsePemChain(await readFile(this.config.chainPath, "utf8")).map((c) =>
            CertificateUtils.toPem(c),
          )
        : [certPem];
      const allPems = chainPems[0] === certPem ? chainPems : [certPem, ...chainPems];
      const certsInChain = allPems.map((pem) => CertificateUtils.fromPem(pem));
      await this._validateCertificateChain(certsInChain);

      this.setCertificates(certPem, allPems);
      return;
    }

    const certLabel = Buffer.from(this.config.certLabel || this.config.keyLabel || "signing-cert");

    const classBuf = Buffer.alloc(4);
    classBuf.writeUInt32LE(Pkcs11js.CKO_CERTIFICATE, 0);

    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: Pkcs11js.CKA_CLASS, value: classBuf },
      { type: Pkcs11js.CKA_LABEL, value: certLabel },
    ]);

    const objects = this.pkcs11.C_FindObjects(this.session, 10);
    this.pkcs11.C_FindObjectsFinal(this.session);

    if (objects.length === 0) {
      const resolvedLabel = this.config.certLabel || this.config.keyLabel || "signing-cert";
      throw new ProviderError(
        `Certificate with label '${resolvedLabel}' not found in HSM`,
        "SoftHSMProvider",
      );
    }

    const hsmCerts = [];
    for (const obj of objects) {
      const attrs = this.pkcs11.C_GetAttributeValue(this.session, obj, [
        { type: Pkcs11js.CKA_VALUE },
      ]);
      hsmCerts.push(CertificateUtils.fromDer(attrs[0].value));
    }

    const sortedChain = CertificateUtils.sortChain(hsmCerts);
    this.validateSigningCertificate(sortedChain[0]);
    const leafPem = CertificateUtils.toPem(sortedChain[0]);
    const chainPems = sortedChain.map((c) => CertificateUtils.toPem(c));
    await this._validateCertificateChain(sortedChain);
    this.setCertificates(leafPem, chainPems);
  }

  _getMaxSignatureSize(algorithm) {
    // RSA signatures: max 512 bytes (RSA-4096)
    if (algorithm && algorithm.includes("RSA")) return 512;
    // ECDSA signatures: max 132 bytes (P-521)
    if (algorithm && algorithm.includes("ECDSA")) return 132;
    // Default safe size
    return 1024;
  }

  async _cleanup() {
    if (!this.session || !this.pkcs11) {
      this.session = null;
      this.privateKeyHandle = null;
      this.pkcs11 = null;
      this._pkcs11js = null;
      return;
    }
    try {
      this.pkcs11.C_Logout(this.session);
    } catch (error) {
      this.logger.warn(`[SoftHSM] Logout warning: ${error.message}`);
    }
    try {
      this.pkcs11.C_CloseSession(this.session);
    } catch (error) {
      this.logger.warn(`[SoftHSM] CloseSession warning: ${error.message}`);
    }
    try {
      this.pkcs11.C_Finalize();
    } catch (error) {
      this.logger.warn(`[SoftHSM] Finalize warning: ${error.message}`);
    } finally {
      this.session = null;
      this.privateKeyHandle = null;
      this.pkcs11 = null;
      this._pkcs11js = null;
    }
  }
}
