// src/providers/optionalDependency.js
import { ProviderError } from "../utils/Errors.js";

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Load an optional peer dependency via a dynamic import() or require() callback,
 * throwing a descriptive ProviderError when the package is not installed.
 */
export async function loadOptionalDependency(loader, packageName, providerName, label) {
  try {
    return await loader();
  } catch (error) {
    const escaped = escapeRegExp(packageName);
    const missingPattern = new RegExp(
      `(?:Cannot find (?:package|module)|Could not resolve) ['"]${escaped}['"]`,
    );
    if (
      error?.code === "ERR_MODULE_NOT_FOUND" ||
      error?.code === "MODULE_NOT_FOUND" ||
      missingPattern.test(error?.message || "")
    ) {
      throw new ProviderError(
        `${label} requires the optional '${packageName}' package. Install it with: npm install ${packageName}`,
        providerName,
        error,
      );
    }
    throw error;
  }
}
