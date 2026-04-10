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

export const ProviderConfigSchema = {
    [ProviderType.PEM]: {
        required: ["cert", "key"],
        properties: {
            cert: {
                type: "object",
                props: ["path", "pem"],
                atLeastOne: true,
            },
            key: {
                type: "object", 
                props: ["path", "pem"],
                atLeastOne: true,
            },
            chain: {
                type: "object",
                props: ["path", "pem"],
            },
            keyPassphrase: { type: "string" },
        },
    },
    [ProviderType.P12]: {
        required: ["p12"],
        properties: {
            p12: {
                type: "object",
                props: ["path", "buffer"],
                atLeastOne: true,
            },
            password: { type: "string" },
        },
    },
    [ProviderType.SOFTHSM]: {
        required: ["pin"],
        properties: {
            libraryPath: { type: "string" },
            slot: { type: "number" },
            pin: { type: "string" },
            keyLabel: { type: "string" },
            certLabel: { type: "string" },
            certPath: { type: "string" },
        },
    },
    [ProviderType.AWS_KMS]: {
        required: ["keyId"],
        properties: {
            keyId: { type: "string" },
            region: { type: "string" },
            credentials: { type: "object" },
        },
    },
    [ProviderType.CLOUD_KMS]: {
        required: ["keyName"],
        properties: {
            keyName: { type: "string" },
            projectId: { type: "string" },
            location: { type: "string" },
            keyRing: { type: "string" },
        },
    },
    [ProviderType.AZURE_KV]: {
        required: ["keyUrl"],
        properties: {
            keyUrl: { type: "string" },
            credential: { type: "object" },
        },
    },
};

export function validateProviderConfig(type, config) {
    const schema = ProviderConfigSchema[type];
    if (!schema) {
        throw new ValidationError(`Unknown provider type: "${type}". Valid types: ${Object.keys(ProviderConfigSchema).join(", ")}`);
    }

    for (const required of schema.required) {
        if (!config[required]) {
            throw new ValidationError(`Provider config for "${type}" requires "${required}"`);
        }
    }

    for (const [key, value] of Object.entries(config)) {
        const propSchema = schema.properties[key];
        if (!propSchema) {
            continue;
        }

        if (propSchema.atLeastOne) {
            const hasAtLeastOne = propSchema.props?.some(p => value[p]);
            if (!hasAtLeastOne) {
                throw new ValidationError(`Provider config "${key}" requires at least one of: ${propSchema.props?.join(", ")}`);
            }
        }
    }

    return true;
}

export function normalizeProviderConfig(type, config) {
    const normalized = { ...config };

    switch (type) {
        case ProviderType.PEM:
            normalized.cert = normalizeCertConfig(config.cert);
            normalized.key = normalizeKeyConfig(config.key);
            if (config.chain) {
                normalized.chain = normalizeChainConfig(config.chain);
            }
            break;
        case ProviderType.P12:
            normalized.p12 = normalizeP12Config(config.p12);
            break;
    }

    return normalized;
}

function normalizeCertConfig(cert) {
    if (!cert) return null;
    if (typeof cert === "string") {
        if (cert.includes("-----BEGIN")) {
            return { pem: cert };
        }
        return { path: cert };
    }
    return cert;
}

function normalizeKeyConfig(key) {
    if (!key) return null;
    if (typeof key === "string") {
        if (key.includes("-----BEGIN")) {
            return { pem: key };
        }
        return { path: key };
    }
    return key;
}

function normalizeChainConfig(chain) {
    if (!chain) return null;
    if (typeof chain === "string") {
        return { path: chain };
    }
    if (Array.isArray(chain)) {
        return { pem: chain };
    }
    return chain;
}

function normalizeP12Config(p12) {
    if (!p12) return null;
    if (typeof p12 === "string") {
        return { path: p12 };
    }
    if (Buffer.isBuffer(p12)) {
        return { buffer: p12 };
    }
    return p12;
}

export function createProviderConfig(type, options = {}) {
    switch (type) {
        case ProviderType.PEM:
            return {
                certPath: options.certPath || options.cert?.path,
                certPem: options.certPem || options.cert?.pem,
                keyPath: options.keyPath || options.key?.path,
                keyPem: options.keyPem || options.key?.pem,
                chainPath: options.chainPath || options.chain?.path,
                chainPem: options.chainPem || options.chain?.pem,
                keyPassphrase: options.keyPassphrase,
            };
        case ProviderType.P12:
            return {
                p12Path: options.p12Path || options.p12?.path,
                p12Buffer: options.p12Buffer || options.p12?.buffer,
                password: options.password,
            };
        case ProviderType.SOFTHSM:
            return {
                libraryPath: options.libraryPath,
                slot: options.slot,
                pin: options.pin,
                keyLabel: options.keyLabel,
                certLabel: options.certLabel,
                certPath: options.certPath,
            };
        case ProviderType.AWS_KMS:
            return {
                keyId: options.keyId,
                region: options.region,
                credentials: options.credentials,
            };
        case ProviderType.CLOUD_KMS:
            return {
                keyName: options.keyName,
                projectId: options.projectId,
                location: options.location,
                keyRing: options.keyRing,
            };
        case ProviderType.AZURE_KV:
            return {
                keyUrl: options.keyUrl,
                credential: options.credential,
            };
        default:
            return options;
    }
}
