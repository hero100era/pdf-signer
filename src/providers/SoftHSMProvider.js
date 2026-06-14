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
import { buildPKCS11PSSParams } from "../core/PSSParams.js";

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
            const Pkcs11js = require("pkcs11js");
            this._pkcs11js = Pkcs11js;
            this.pkcs11 = new Pkcs11js.PKCS11();

            const libraryPath =
                this.config.libraryPath ||
                process.env.HSM_LIB ||
                "/usr/lib/softhsm/libsofthsm2.so";
            this.pkcs11.load(libraryPath);
            this.pkcs11.C_Initialize();

            const slots = this.pkcs11.C_GetSlotList(true);
            if (slots.length === 0) {
                throw new ProviderError(
                    "No HSM slots found. Is SoftHSM initialized?",
                    "SoftHSMProvider",
                );
            }

            const slotIndex =
                this.config.slot ?? parseInt(process.env.HSM_SLOT || "0", 10);
            if (slotIndex >= slots.length) {
                throw new ProviderError(
                    `Slot ${slotIndex} not found. Available slots: ${slots.length}`,
                    "SoftHSMProvider",
                );
            }

            const slot = slots[slotIndex];
            const slotInfo = this.pkcs11.C_GetSlotInfo(slot);
            this.logger.info(
                `[SoftHSM] Using HSM slot: ${slotInfo.slotDescription.trim()}`,
            );

            this.session = this.pkcs11.C_OpenSession(
                slot,
                Pkcs11js.CKF_SERIAL_SESSION | Pkcs11js.CKF_RW_SESSION,
            );

            const pin = this.config.pin || process.env.HSM_PIN;
            if (!pin) {
                throw new ProviderError(
                    "HSM_PIN is not provided in config or environment",
                    "SoftHSMProvider",
                );
            }

            this.pkcs11.C_Login(this.session, Pkcs11js.CKU_USER, pin);
            this.config.pin = null;

            this.privateKeyHandle = await this._findPrivateKey();
            await this._loadCertificate();

            this.markInitialized(CertificateUtils.fromPem(this.certificatePem));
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
                mechanism.parameter = buildPKCS11PSSParams(
                    getHashAlgorithm(algorithm),
                    Pkcs11js,
                );
            }

            this.pkcs11.C_SignInit(
                this.session,
                mechanism,
                this.privateKeyHandle,
            );
            const signature = this.pkcs11.C_Sign(
                this.session,
                dataToSign,
                Buffer.alloc(this._getMaxSignatureSize(algorithm)),
            );

            return Buffer.from(signature);
        } catch (error) {
            if (error instanceof ProviderError || error instanceof CryptoError)
                throw error;
            throw new CryptoError(
                `SoftHSM signing failed: ${error.message}`,
                "sign",
                error,
            );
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

        const classBuf = Buffer.alloc(4);
        classBuf.writeUInt32LE(Pkcs11js.CKO_PRIVATE_KEY, 0);

        this.pkcs11.C_FindObjectsInit(this.session, [
            { type: Pkcs11js.CKA_CLASS, value: classBuf },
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
        let sortedChain;

        if (this.config.certPath) {
            const { readFile } = await import("fs/promises");
            const certPem = await readFile(this.config.certPath, "utf8");
            const cert = CertificateUtils.fromPem(certPem);

            const chain = this.config.chainPath
                ? CertificateUtils.parsePemChain(
                      await readFile(this.config.chainPath, "utf8"),
                  )
                : [cert];
            // Deduplicate: if the first chain entry doesn't match leaf, prepend leaf
            if (
                chain.length > 0 &&
                CertificateUtils.getSubjectHex(chain[0]) !==
                    CertificateUtils.getSubjectHex(cert)
            ) {
                chain.unshift(cert);
            }
            sortedChain = chain;
            await CertificateUtils.initProviderCertificates(this, sortedChain, {
                skipValidation: this.config.skipCertValidation,
            });
            return;
        }

        const certLabel = Buffer.from(
            this.config.certLabel || this.config.keyLabel || "signing-cert",
        );

        const classBuf = Buffer.alloc(4);
        classBuf.writeUInt32LE(Pkcs11js.CKO_CERTIFICATE, 0);

        this.pkcs11.C_FindObjectsInit(this.session, [
            { type: Pkcs11js.CKA_CLASS, value: classBuf },
            { type: Pkcs11js.CKA_LABEL, value: certLabel },
        ]);

        const objects = this.pkcs11.C_FindObjects(this.session, 10);
        this.pkcs11.C_FindObjectsFinal(this.session);

        if (objects.length === 0) {
            const resolvedLabel =
                this.config.certLabel || this.config.keyLabel || "signing-cert";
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
        if (algorithm && algorithm.includes("RSA")) return 512;
        if (algorithm && algorithm.includes("ECDSA")) return 132;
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
            this.logger.warn(
                `[SoftHSM] CloseSession warning: ${error.message}`,
            );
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
