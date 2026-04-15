// src/core/ProviderConfigSchema.js

import { ValidationError } from "../utils/Errors.js";

export const ProviderType = {
    PEM: "pem",
    P12: "p12",
    SOFTHSM: "softhsm",
    AWS_KMS: "aws-kms",
    CLOUD_KMS: "cloud-kms",
    AZURE_KV: "azure-kv",
};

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
        [ProviderType.AWS_KMS]: () => ({
            keyId: options.keyId,
            region: options.region,
            credentials: options.credentials,
        }),
        [ProviderType.CLOUD_KMS]: () => ({
            projectId: options.projectId,
            locationId: options.locationId,
            keyRingId: options.keyRingId,
            keyId: options.keyId,
            keyVersionId: options.keyVersionId,
            credentials: options.credentials,
            certificatePem: options.certificatePem,
            certificateChainPems: options.certificateChainPems,
        }),
        [ProviderType.AZURE_KV]: () => ({
            vaultUrl: options.vaultUrl,
            keyName: options.keyName,
            keyVersion: options.keyVersion,
            credentials: options.credentials,
            certificatePem: options.certificatePem,
            certificateChainPems: options.certificateChainPems,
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
        [ProviderType.AWS_KMS]: ["keyId"],
        [ProviderType.CLOUD_KMS]: ["projectId", "locationId", "keyRingId", "keyId"],
        [ProviderType.AZURE_KV]: ["vaultUrl", "keyName"],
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
