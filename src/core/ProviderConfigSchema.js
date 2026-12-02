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
  if (config[fileField] && config[inlineField]) {
    throw new ValidationError(
      `Cannot specify both '${fileField}' and '${inlineField}' — they are mutually exclusive`,
    );
  }
  if (config[fileField]) {
    return encoding ? readFile(config[fileField], encoding) : readFile(config[fileField]);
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

function pickCommonOptions(options) {
  const common = {};
  if (options.logger !== undefined) common.logger = options.logger;
  if (options.isQSCD !== undefined) common.isQSCD = options.isQSCD;
  if (options.verifyChain !== undefined) common.verifyChain = options.verifyChain;
  if (options.trustedRoots !== undefined) common.trustedRoots = options.trustedRoots;
  if (options.skipCertValidation !== undefined) {
    common.skipCertValidation = options.skipCertValidation;
  }
  return common;
}

function createKmsConfig(options = {}, fields = {}) {
  return {
    ...pickCommonOptions(options),
    ...fields,
    credentials: options.credentials,
    certificatePem: options.certificatePem,
    certificateChainPems: options.certificateChainPems,
  };
}

/**
 * Validate that file-path and inline-content options aren't both set.
 */
function validateExclusivePairs(config, pairs) {
  for (const [fileField, inlineField] of pairs) {
    if (config[fileField] && config[inlineField]) {
      throw new ValidationError(
        `Cannot specify both '${fileField}' and '${inlineField}' — they are mutually exclusive`,
      );
    }
  }
}

/**
 * Normalize provider config options to a consistent format.
 * Validates incompatible option combinations early while preserving common BaseProvider options.
 */
export function createProviderConfig(type, options = {}) {
  if (!options || typeof options !== "object") {
    throw new ValidationError("Provider config must be an object");
  }

  const configs = {
    [ProviderType.PEM]: () => {
      const config = {
        ...pickCommonOptions(options),
        certPath: options.certPath || options.cert?.path,
        certPem: options.certPem || options.cert?.pem,
        keyPath: options.keyPath || options.key?.path,
        keyPem: options.keyPem || options.key?.pem,
        chainPath: options.chainPath || options.chain?.path,
        chainPem: options.chainPem || options.chain?.pem,
        keyPassphrase: options.keyPassphrase,
      };
      validateExclusivePairs(config, [
        ["certPath", "certPem"],
        ["keyPath", "keyPem"],
        ["chainPath", "chainPem"],
      ]);
      if (!config.certPath && !config.certPem) {
        throw new ValidationError("PEM provider requires either certPath or certPem");
      }
      if (!config.keyPath && !config.keyPem) {
        throw new ValidationError("PEM provider requires either keyPath or keyPem");
      }
      return config;
    },
    [ProviderType.P12]: () => {
      const config = {
        ...pickCommonOptions(options),
        p12Path: options.p12Path || options.p12?.path,
        p12Buffer: options.p12Buffer || options.p12?.buffer,
        password: options.password,
      };
      validateExclusivePairs(config, [["p12Path", "p12Buffer"]]);
      if (!config.p12Path && !config.p12Buffer) {
        throw new ValidationError("P12 provider requires either p12Path or p12Buffer");
      }
      return config;
    },
    [ProviderType.SOFTHSM]: () => ({
      ...pickCommonOptions(options),
      libraryPath: options.libraryPath,
      slot: options.slot,
      pin: options.pin,
      keyLabel: options.keyLabel,
      certLabel: options.certLabel,
      certPath: options.certPath,
      chainPath: options.chainPath,
      maxSignatureBytes: options.maxSignatureBytes,
    }),
    [ProviderType.AWS_KMS]: () => {
      const config = createKmsConfig(options, {
        keyId: options.keyId,
        region: options.region,
      });
      if (!config.keyId) {
        throw new ValidationError("AWS KMS provider requires 'keyId'");
      }
      return config;
    },
    [ProviderType.CLOUD_KMS]: () => {
      const config = createKmsConfig(options, {
        projectId: options.projectId,
        locationId: options.locationId,
        keyRingId: options.keyRingId,
        keyId: options.keyId,
        keyVersionId: options.keyVersionId,
      });
      const missing = ["projectId", "locationId", "keyRingId", "keyId", "keyVersionId"].filter(
        (field) => !config[field],
      );
      if (missing.length > 0) {
        throw new ValidationError(
          `Cloud KMS provider requires: ${missing.map((f) => `'${f}'`).join(", ")}`,
        );
      }
      return config;
    },
    [ProviderType.AZURE_KV]: () => {
      const config = createKmsConfig(options, {
        vaultUrl: options.vaultUrl,
        keyName: options.keyName,
        keyVersion: options.keyVersion,
      });
      if (!config.vaultUrl || !config.keyName) {
        throw new ValidationError("Azure KV provider requires 'vaultUrl' and 'keyName'");
      }
      return config;
    },
  };

  if (!Object.hasOwn(configs, type)) {
    throw new ValidationError(
      `Unknown provider type: "${type}". Valid types: ${Object.values(ProviderType).join(", ")}`,
    );
  }

  return configs[type]();
}
