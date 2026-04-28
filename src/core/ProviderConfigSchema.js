// src/core/ProviderConfigSchema.js

import { readFile } from "fs/promises";
import { ValidationError } from "../utils/Errors.js";

/**
 * Resolve a config value that can be either a file path or inline content.
 * If fileField is set on the config, reads that file. Otherwise returns the
 * inlineField value. Returns null when neither is provided.
 *
 * @param {object} config - Provider configuration object
 * @param {string} fileField - Key for the file path (e.g. "certPath")
 * @param {string} inlineField - Key for the inline content (e.g. "certPem")
 * @param {string} [encoding] - Encoding to pass to readFile; omit for Buffer
 * @returns {Promise<Buffer|string|null>}
 */
export async function resolveFileOrInline(config, fileField, inlineField, encoding) {
    if (config[fileField]) {
        return encoding
            ? readFile(config[fileField], encoding)
            : readFile(config[fileField]);
    }
    return config[inlineField] ?? null;
}

export const ProviderType = {
    PEM: "pem",
    P12: "p12",
    SOFTHSM: "softhsm",
    AWS_KMS: "aws-kms",
    CLOUD_KMS: "cloud-kms",
    AZURE_KV: "azure-kv",
};

function createKmsConfig(options = {}, fields = {}) {
    return {
        ...fields,
        credentials: options.credentials,
        certificatePem: options.certificatePem,
        certificateChainPems: options.certificateChainPems,
    };
}

/**
 * Normalize provider config options to a consistent format.
 */
export function createProviderConfig(type, options = {}) {
    const configs = {
        [ProviderType.PEM]: () => ({
            certPath: options.certPath || options.cert?.path,
            certPem: options.certPem || options.cert?.pem,
            keyPath: options.keyPath || options.key?.path,
            keyPem: options.keyPem || options.key?.pem,
            chainPath: options.chainPath || options.chain?.path,
            chainPem: options.chainPem || options.chain?.pem,
            keyPassphrase: options.keyPassphrase,
        }),
        [ProviderType.P12]: () => ({
            p12Path: options.p12Path || options.p12?.path,
            p12Buffer: options.p12Buffer || options.p12?.buffer,
            password: options.password,
        }),
        [ProviderType.SOFTHSM]: () => ({
            libraryPath: options.libraryPath,
            slot: options.slot,
            pin: options.pin,
            keyLabel: options.keyLabel,
            certLabel: options.certLabel,
            certPath: options.certPath,
        }),
        [ProviderType.AWS_KMS]: () => createKmsConfig(options, {
            keyId: options.keyId,
            region: options.region,
        }),
        [ProviderType.CLOUD_KMS]: () => createKmsConfig(options, {
            projectId: options.projectId,
            locationId: options.locationId,
            keyRingId: options.keyRingId,
            keyId: options.keyId,
            keyVersionId: options.keyVersionId,
        }),
        [ProviderType.AZURE_KV]: () => createKmsConfig(options, {
            vaultUrl: options.vaultUrl,
            keyName: options.keyName,
            keyVersion: options.keyVersion,
        }),
    };

    const factory = configs[type];
    if (!factory) {
        throw new ValidationError(
            `Unknown provider type: "${type}". Valid types: ${Object.values(ProviderType).join(", ")}`
        );
    }
    
    return factory();
}

/**
 * Validate provider config has required fields.
 */
export function validateProviderConfig(type, config) {
    const requiredFields = {
        [ProviderType.PEM]: [],
        [ProviderType.P12]: [],
        [ProviderType.SOFTHSM]: ["pin"],
        [ProviderType.AWS_KMS]: ["keyId", "certificatePem"],
        [ProviderType.CLOUD_KMS]: ["projectId", "locationId", "keyRingId", "keyId", "certificatePem"],
        [ProviderType.AZURE_KV]: ["vaultUrl", "keyName", "certificatePem"],
    };

    const required = requiredFields[type];
    if (required === undefined) {
        throw new ValidationError(`Unknown provider type: "${type}"`);
    }

    for (const field of required) {
        if (!config[field]) {
            throw new ValidationError(`Provider config for "${type}" requires "${field}"`);
        }
    }

    return true;
}
