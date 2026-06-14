/**
 * Abstract base class for providers that manage local key material
 * (PEM files, PKCS#12 bundles).
 *
 * Provides shared initialization flow:
 * 1. Load key material from config
 * 2. Parse and sort certificate chain
 * 3. Validate signing certificate and chain
 * 4. Set certificates and clear sensitive data
 * 5. Mark initialized
 *
 * Subclasses must implement `loadKeyMaterial()` and may override
 * `cleanupKeyMaterial()`.
 *
 * @abstract
 * @extends {BaseProvider}
 */
import { BaseProvider } from "./BaseProvider.js";
import { PdfSignerError, CryptoError } from "../utils/Errors.js";
import crypto from "crypto";
import {
    assertSupportedSignatureAlgorithm,
    getHashAlgorithm,
    getSignatureScheme,
} from "../core/algorithms.js";
import { buildNodePSSOptions } from "../core/PSSParams.js";

export class BaseLocalKeyProvider extends BaseProvider {
    constructor(config) {
        super(config);
        if (new.target === BaseLocalKeyProvider) {
            throw new PdfSignerError(
                "BaseLocalKeyProvider is abstract and cannot be instantiated directly",
                "ABSTRACT_CLASS_ERROR",
            );
        }
    }

    /**
     * Load key material and return the sorted certificate chain.
     * Subclasses must implement this. After loadKeyMaterial() resolves,
     * the base class will validate the leaf, validate the chain, set
     * certificates, clear sensitive data, and mark the provider initialized.
     *
     * Wraps the full init flow (load → validate → finalize) in a try/catch
     * so subclass initializers can simply call `this._runInit()` after
     * loading key material.
     *
     * @param {object} [opts]
     * @param {boolean} [opts.skipValidation] - Skip cert/chain validation
     * @returns {Promise<void>}
     * @protected
     */
    async _runInit(opts = {}) {
        try {
            const sortedChain = await this.loadKeyMaterial();
            await this.finalizeCertificates(sortedChain, {
                skipValidation: opts.skipValidation,
            });
            this.markInitialized(sortedChain[0]);
        } catch (error) {
            throw this._wrapError(error, "initialization");
        }
    }

    /**
     * Load key material and return the sorted certificate chain.
     * Called by _runInit(). Subclasses must implement this.
     *
     * @abstract
     * @returns {Promise<import("pkijs").Certificate[]>} Sorted chain with leaf first
     */
    async loadKeyMaterial() {
        throw new PdfSignerError(
            "loadKeyMaterial() must be implemented by subclass",
            "NOT_IMPLEMENTED",
        );
    }

    async sign(dataToSign, algorithm = "SHA256withRSA") {
        this.ensureInitialized();
        assertSupportedSignatureAlgorithm(algorithm);

        try {
            const hashAlgorithm = getHashAlgorithm(algorithm);
            const scheme = getSignatureScheme(algorithm);

            const sign = crypto.createSign(hashAlgorithm);
            sign.update(dataToSign);

            let signOptions = this.privateKey;
            if (scheme === "pss") {
                signOptions = buildNodePSSOptions(
                    hashAlgorithm,
                    this.privateKey,
                );
            }

            return sign.sign(signOptions);
        } catch (error) {
            if (error instanceof PdfSignerError) throw error;
            throw new CryptoError(
                `${this.constructor.name} signing failed: ${error.message}`,
                "sign",
                error,
            );
        }
    }

    async destroy() {
        await this.cleanupKeyMaterial();
        await super.destroy();
    }

    /**
     * Clean up provider-specific key material.
     * Subclasses should override this.
     */
    async cleanupKeyMaterial() {
        // noop by default
    }
}
