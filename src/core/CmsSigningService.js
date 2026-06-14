import { ValidationError } from "../utils/Errors.js";
import { getHashAlgorithm, normalizeHashName } from "./algorithms.js";
import { EIDAS_LEVELS, buildSigningCertificateV2Attribute } from "./eidas.js";

/**
 * Builds the CMS/PAdES signature structure for prepared PDF bytes.
 */
export class CmsSigningService {
    constructor({ cmsBuilder, timestampProvider = null }) {
        this.cmsBuilder = cmsBuilder;
        this.timestampProvider = timestampProvider;
    }

    async createSignature(
        context,
        provider,
        bytesToSign,
        { algorithm, eidasLevel, logger },
    ) {
        const hashAlgorithm = getHashAlgorithm(algorithm);

        if (
            normalizeHashName(hashAlgorithm) === "sha1" &&
            eidasLevel !== EIDAS_LEVELS.LEGACY
        ) {
            throw new ValidationError(
                `SHA-1 is not permitted for eIDAS ${eidasLevel} signatures.`,
            );
        }

        const extraAttributes = [];
        if (context.leafCert && eidasLevel !== EIDAS_LEVELS.LEGACY) {
            extraAttributes.push(
                buildSigningCertificateV2Attribute(
                    context.leafCert,
                    hashAlgorithm,
                ),
            );
        }

        const { bytes: authAttrBytes, attributes: prebuiltAttrs } =
            this.cmsBuilder.buildAuthenticatedAttributesWithBytes({
                contentBuffer: bytesToSign,
                hashAlgorithm,
                signingTime: context.signingTime,
                signerCert: context.leafCert,
                extraAttributes,
            });

        logger.info("[CmsSigningService] Signing...");
        const rawSignature = await provider.sign(authAttrBytes, algorithm);

        let tsaToken = null;
        if (this.timestampProvider) {
            logger.info("[CmsSigningService] Timestamping...");
            tsaToken = await this.timestampProvider.getTimestamp(
                rawSignature,
                hashAlgorithm,
            );
        }

        logger.info("[CmsSigningService] Building CMS...");
        return this.cmsBuilder.buildSignedData({
            contentBuffer: bytesToSign,
            signature: rawSignature,
            certChainPems: context.certChainPems,
            signatureAlgorithm: algorithm,
            hashAlgorithm,
            signingTime: context.signingTime,
            tsaResponse: tsaToken,
            ltvData: context.ltvData,
            extraAttributes,
            prebuiltAttributes: prebuiltAttrs,
        });
    }
}
