// src/providers/SoftHSMProvider.js
import { createRequire } from "module";
import { BaseProvider } from "./BaseProvider.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { BufferUtils } from "../utils/BufferUtils.js";
import { ProviderError, CryptoError } from "../utils/Errors.js";
import {
  assertSupportedSignatureAlgorithm,
  getPKCS11Mechanism,
  getSignatureScheme,
  getHashAlgorithm,
} from "../core/algorithms.js";
import { buildPKCS11PSSParams } from "../core/PSSParams.js";

const require = createRequire(import.meta.url);

// Process-wide ref-counted PKCS#11 library handles keyed by libraryPath
const loadedLibraries = new Map();

function acquirePkcs11Library(Pkcs11js, libraryPath) {
  const existing = loadedLibraries.get(libraryPath);
  if (existing) {
    existing.refCount += 1;
    return existing.pkcs11;
  }
  const pkcs11 = new Pkcs11js.PKCS11();
  pkcs11.load(libraryPath);
  try {
    pkcs11.C_Initialize();
  } catch (err) {
    // Handle CKR_CRYPTOKI_ALREADY_INITIALIZED gracefully if another caller initialized the module
    if (!String(err?.message || "").includes("CKR_CRYPTOKI_ALREADY_INITIALIZED")) {
      throw err;
    }
  }
  loadedLibraries.set(libraryPath, { pkcs11, refCount: 1 });
  return pkcs11;
}

function releasePkcs11Library(libraryPath, logger) {
  if (!libraryPath) return;
  const entry = loadedLibraries.get(libraryPath);
  if (!entry) return;
  entry.refCount -= 1;
  if (entry.refCount <= 0) {
    loadedLibraries.delete(libraryPath);
    try {
      entry.pkcs11.C_Finalize();
    } catch (error) {
      logger?.warn(`[SoftHSM] Finalize warning: ${error.message}`);
    }
  }
}

export class SoftHSMProvider extends BaseProvider {
  constructor(config) {
    super(config);
    this.pkcs11 = null;
    this._libraryPath = null;
    this.session = null;
    this._loggedIn = false;
    this.privateKeyHandle = null;
    // SoftHSM is a software emulator; only mark as QSCD when explicitly configured
    this.isQSCD = this.config.isQSCD === true;
  }

  async initialize() {
    try {
      const Pkcs11js = require("pkcs11js");
      this._pkcs11js = Pkcs11js;

      const libraryPath =
        this.config.libraryPath || process.env.HSM_LIB || "/usr/lib/softhsm/libsofthsm2.so";
      this.pkcs11 = acquirePkcs11Library(Pkcs11js, libraryPath);
      this._libraryPath = libraryPath;

      const slots = this.pkcs11.C_GetSlotList(true);
      if (slots.length === 0) {
        throw new ProviderError("No HSM slots found. Is SoftHSM initialized?", "SoftHSMProvider");
      }

      const rawSlot =
        this.config.slot !== undefined
          ? Number(this.config.slot)
          : Number.parseInt(process.env.HSM_SLOT || "0", 10);
      if (!Number.isInteger(rawSlot) || rawSlot < 0 || rawSlot >= slots.length) {
        throw new ProviderError(
          `Slot ${rawSlot} not found. Available slots: ${slots.length}`,
          "SoftHSMProvider",
        );
      }

      const slot = slots[rawSlot];
      const slotInfo = this.pkcs11.C_GetSlotInfo(slot);
      this.logger.info(`[SoftHSM] Using HSM slot: ${slotInfo.slotDescription.trim()}`);

      this.session = this.pkcs11.C_OpenSession(slot, Pkcs11js.CKF_SERIAL_SESSION);

      const pin = this.config.pin || process.env.HSM_PIN;
      if (!pin) {
        throw new ProviderError(
          "HSM_PIN is not provided in config or environment",
          "SoftHSMProvider",
        );
      }

      this.pkcs11.C_Login(this.session, Pkcs11js.CKU_USER, pin);
      this._loggedIn = true;
      this.config.pin = null;

      this.privateKeyHandle = await this._findPrivateKey();
      await this._loadCertificate();

      this.markInitialized(CertificateUtils.fromPem(this.certificatePem));
    } catch (error) {
      this.clearSensitiveData();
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
        mechanism.parameter = buildPKCS11PSSParams(getHashAlgorithm(algorithm), Pkcs11js);
      }

      this.pkcs11.C_SignInit(this.session, mechanism, this.privateKeyHandle);
      const signature = this.pkcs11.C_Sign(
        this.session,
        dataToSign,
        Buffer.alloc(this._getMaxSignatureSize(algorithm)),
      );

      const sigBuffer = Buffer.from(signature);
      // PKCS#11 CKM_ECDSA_SHA* returns raw IEEE P1363 (r || s); CMS requires ASN.1 DER
      return scheme === "ecdsa" ? BufferUtils.p1363ToDer(sigBuffer) : sigBuffer;
    } catch (error) {
      if (error instanceof ProviderError || error instanceof CryptoError) throw error;
      throw new CryptoError(`SoftHSM signing failed: ${error.message}`, "sign", error);
    }
  }

  clearSensitiveData() {
    if (this.config) {
      this.config.pin = null;
    }
  }

  async destroy() {
    await this._cleanup();
    await super.destroy();
  }

  async _findPrivateKey() {
    const Pkcs11js = this._pkcs11js;
    const keyLabel = Buffer.from(this.config.keyLabel || "signing-key");

    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: Pkcs11js.CKA_CLASS, value: Pkcs11js.CKO_PRIVATE_KEY },
      { type: Pkcs11js.CKA_LABEL, value: keyLabel },
    ]);

    let objects;
    try {
      objects = this.pkcs11.C_FindObjects(this.session, 1);
    } finally {
      this.pkcs11.C_FindObjectsFinal(this.session);
    }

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
    let sortedChain;

    if (this.config.certPath) {
      const { readFile } = await import("fs/promises");
      const certPem = await readFile(this.config.certPath, "utf8");
      const cert = CertificateUtils.fromPem(certPem);

      const extraCerts = this.config.chainPath
        ? CertificateUtils.parsePemChain(await readFile(this.config.chainPath, "utf8"))
        : [];
      const seenDer = new Set();
      const uniqueCerts = [];
      for (const candidate of [cert, ...extraCerts]) {
        const derHex = CertificateUtils.toDer(candidate).toString("hex");
        if (!seenDer.has(derHex)) {
          seenDer.add(derHex);
          uniqueCerts.push(candidate);
        }
      }
      sortedChain = CertificateUtils.sortChain(uniqueCerts);
      await CertificateUtils.initProviderCertificates(this, sortedChain, {
        skipValidation: this.config.skipCertValidation,
      });
      return;
    }

    const certLabel = Buffer.from(this.config.certLabel || this.config.keyLabel || "signing-cert");

    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: Pkcs11js.CKA_CLASS, value: Pkcs11js.CKO_CERTIFICATE },
      { type: Pkcs11js.CKA_LABEL, value: certLabel },
    ]);

    let objects;
    try {
      objects = this.pkcs11.C_FindObjects(this.session, 10);
    } finally {
      this.pkcs11.C_FindObjectsFinal(this.session);
    }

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

    sortedChain = CertificateUtils.sortChain(hsmCerts);
    await CertificateUtils.initProviderCertificates(this, sortedChain, {
      skipValidation: this.config.skipCertValidation,
    });
  }

  _getMaxSignatureSize(algorithm) {
    const configuredMax = this.config.maxSignatureBytes;
    if (configuredMax) return configuredMax;
    if (algorithm && algorithm.includes("RSA")) return 1024;
    if (algorithm && algorithm.includes("ECDSA")) return 132;
    return 1024;
  }

  async _cleanup() {
    if (this.session && this.pkcs11) {
      if (this._loggedIn) {
        try {
          this.pkcs11.C_Logout(this.session);
        } catch (error) {
          this.logger.warn(`[SoftHSM] Logout warning: ${error.message}`);
        }
      }
      try {
        this.pkcs11.C_CloseSession(this.session);
      } catch (error) {
        this.logger.warn(`[SoftHSM] CloseSession warning: ${error.message}`);
      }
    }

    if (this._libraryPath) {
      releasePkcs11Library(this._libraryPath, this.logger);
    }

    this.session = null;
    this._loggedIn = false;
    this.privateKeyHandle = null;
    this.pkcs11 = null;
    this._libraryPath = null;
    this._pkcs11js = null;
  }
}
