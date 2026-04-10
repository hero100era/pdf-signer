// src/providers/SoftHSMProvider.js
import { createRequire } from "module";
import { BaseProvider } from "./BaseProvider.js";
import { CertificateUtils } from "../utils/CertificateUtils.js";
import { defaultLogger } from "../utils/Logger.js";
import { ProviderError } from "../utils/Errors.js";
import {
    assertSupportedSignatureAlgorithm,
    getSignatureScheme,
} from "../core/algorithms.js";

const require = createRequire(import.meta.url);

export class SoftHSMProvider extends BaseProvider {
    constructor(config) {
        super(config);
        this.pkcs11 = null;
        this.session = null;
        this.privateKeyHandle = null;
    }

    async initialize() {
        try {
            // Dynamically import pkcs11js (CommonJS module)
            const Pkcs11js = require("pkcs11js");
            this.pkcs11 = new Pkcs11js.PKCS11();

            // Load PKCS#11 library
            const libraryPath =
                this.config.libraryPath ||
                process.env.HSM_LIB ||
                "/usr/lib/softhsm/libsofthsm2.so";
            this.pkcs11.load(libraryPath);
            this.pkcs11.C_Initialize();

            // Get slot list and find our slot
            const slots = this.pkcs11.C_GetSlotList(true);
            if (slots.length === 0) {
                throw new ProviderError("No HSM slots found. Is SoftHSM initialized?", "SoftHSMProvider");
            }

            const slotIndex = this.config.slot ?? parseInt(process.env.HSM_SLOT || "0");
            if (slotIndex >= slots.length) {
                throw new ProviderError(
                    `Slot ${slotIndex} not found. Available slots: ${slots.length}`,
                    "SoftHSMProvider"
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
                throw new ProviderError("HSM_PIN is not provided in config or environment", "SoftHSMProvider");
            }

            this.pkcs11.C_Login(
                this.session,
                Pkcs11js.CKU_USER,
                pin,
            );

            // Find private key by label
            this.privateKeyHandle = await this._findPrivateKey(Pkcs11js);

            // Load certificates
            await this._loadCertificate(Pkcs11js);

            this.initialized = true;
            this.logger.info("[SoftHSM] SoftHSMProvider initialized successfully");
        } catch (error) {
            await this._cleanup();
            throw new ProviderError(
                `SoftHSMProvider initialization failed: ${error.message}`,
                "SoftHSMProvider",
                error,
            );
        }
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const Pkcs11js = require("pkcs11js");
            const mechanism = this._getMechanism(Pkcs11js, algorithm);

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
            throw new ProviderError(`HSM signing failed: ${error.message}`, "SoftHSMProvider", error);
        }
    }

    async destroy() {
        await this._cleanup();
        await super.destroy();
    }

    async _findPrivateKey(Pkcs11js) {
        const keyLabel = Buffer.from(this.config.keyLabel || "signing-key");

        const classBuf = Buffer.alloc(8);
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
                "SoftHSMProvider"
            );
        }

        return objects[0];
    }

    async _loadCertificate(Pkcs11js) {
        if (this.config.certPath) {
            // Load from file
            const { readFile } = await import("fs/promises");
            const certPem = await readFile(this.config.certPath, "utf8");
            const cert = CertificateUtils.fromPem(certPem);
            this.setCertificates(certPem, [certPem]);
            return;
        }

        // Try to load from HSM
        const certLabel = Buffer.from(
            this.config.certLabel || this.config.keyLabel || "signing-cert",
        );

        const classBuf = Buffer.alloc(8);
        classBuf.writeUInt32LE(Pkcs11js.CKO_CERTIFICATE, 0);

        this.pkcs11.C_FindObjectsInit(this.session, [
            { type: Pkcs11js.CKA_CLASS, value: classBuf }, // CKO_CERTIFICATE
            { type: Pkcs11js.CKA_LABEL, value: certLabel },
        ]);

        const objects = this.pkcs11.C_FindObjects(this.session, 10);
        this.pkcs11.C_FindObjectsFinal(this.session);

        if (objects.length === 0) {
            throw new ProviderError(
                `Certificate with label '${this.config.certLabel}' not found in HSM`,
                "SoftHSMProvider"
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
        this.setCertificates(
            CertificateUtils.toPem(sortedChain[0]),
            sortedChain.map(c => CertificateUtils.toPem(c))
        );
    }

    _getMechanism(Pkcs11js, algorithm) {
        const mechanismMap = {
            SHA256withRSA: { mechanism: Pkcs11js.CKM_SHA256_RSA_PKCS },
            SHA384withRSA: { mechanism: Pkcs11js.CKM_SHA384_RSA_PKCS },
            SHA512withRSA: { mechanism: Pkcs11js.CKM_SHA512_RSA_PKCS },
            SHA256withECDSA: { mechanism: Pkcs11js.CKM_ECDSA_SHA256 },
            SHA384withECDSA: { mechanism: Pkcs11js.CKM_ECDSA_SHA384 },
            SHA512withECDSA: { mechanism: Pkcs11js.CKM_ECDSA_SHA512 },
        };
        return mechanismMap[algorithm];
    }

    _getMaxSignatureSize(algorithm) {
        // Return safe maximum signature sizes for supported algorithms
        // RSA 4096 is 512 bytes. ECDSA is much smaller.
        return 1024;
    }

    async _cleanup() {
        try {
            if (this.session && this.pkcs11) {
                this.pkcs11.C_Logout(this.session);
                this.pkcs11.C_CloseSession(this.session);
                this.pkcs11.C_Finalize();
            }
        } catch (error) {
            this.logger.warn(`[SoftHSM] Cleanup warning: ${error.message}`);
        } finally {
            this.session = null;
            this.privateKeyHandle = null;
            this.pkcs11 = null;
        }
    }
}
