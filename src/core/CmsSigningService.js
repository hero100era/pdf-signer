import { ValidationError } from "../utils/Errors.js";
import { getHashAlgorithm, normalizeHashName } from "./algorithms.js";
import { EIDAS_LEVELS, buildSigningCertificateV2Attribute } from "./eidas.js";

const TIMESTAMP_RECOMMENDED_LEVELS = new Set([EIDAS_LEVELS.T, EIDAS_LEVELS.LT, EIDAS_LEVELS.LTA]);

/**
 * Builds the CMS/PAdES signature structure for prepared PDF bytes.
 */
export class CmsSigningService {
  constructor({ cmsBuilder, timestampProvider = null }) {
    this.cmsBuilder = cmsBuilder;
    this.timestampProvider = timestampProvider;
  }

  async createSignature(context, provider, bytesToSign, { algorithm, eidasLevel, logger }) {
    const hashAlgorithm = getHashAlgorithm(algorithm);

    if (normalizeHashName(hashAlgorithm) === "sha1" && eidasLevel !== EIDAS_LEVELS.LEGACY) {
      throw new ValidationError(`SHA-1 is not permitted for eIDAS ${eidasLevel} signatures.`);
    }

    const isPades = eidasLevel !== EIDAS_LEVELS.LEGACY;

    const extraAttributes = [];
    if (isPades) {
      if (!context.leafCert) {
        throw new ValidationError(
          `Signing certificate is required to build signing-certificate-v2 for eIDAS ${eidasLevel} signatures.`,
        );
      }
      extraAttributes.push(buildSigningCertificateV2Attribute(context.leafCert, hashAlgorithm));
    }

    if (TIMESTAMP_RECOMMENDED_LEVELS.has(eidasLevel) && !this.timestampProvider) {
      logger.warn(
        `[CmsSigningService] No timestampProvider configured for eIDAS ${eidasLevel}; signature will lack an RFC 3161 timestamp.`,
      );
    }

    // Per ETSI EN 319 142-1 §6.3, CMS signing-time shall NOT be present in PAdES-B-Baseline
    // (the claimed signing time is stored in the PDF /M dictionary entry instead).
    const cmsSigningTime = isPades ? null : context.signingTime;

    const { bytes: authAttrBytes, attributes: prebuiltAttrs } =
      this.cmsBuilder.buildAuthenticatedAttributesWithBytes({
        contentBuffer: bytesToSign,
        hashAlgorithm,
        signingTime: cmsSigningTime,
        signerCert: context.leafCert,
        extraAttributes,
      });

    logger.info("[CmsSigningService] Signing...");
    const rawSignature = await provider.sign(authAttrBytes, algorithm);

    let tsaToken = null;
    if (this.timestampProvider) {
      logger.info("[CmsSigningService] Timestamping...");
      tsaToken = await this.timestampProvider.getTimestamp(rawSignature, hashAlgorithm);
    }

    logger.info("[CmsSigningService] Building CMS...");
    return this.cmsBuilder.buildSignedData({
      contentBuffer: bytesToSign,
      signature: rawSignature,
      certChainPems: context.certChainPems,
      signatureAlgorithm: algorithm,
      hashAlgorithm,
      signingTime: cmsSigningTime,
      tsaResponse: tsaToken,
      ltvData: context.ltvData,
      extraAttributes,
      prebuiltAttributes: prebuiltAttrs,
    });
  }
}
