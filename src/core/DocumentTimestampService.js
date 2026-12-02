import { ValidationError } from "../utils/Errors.js";
import { getHashAlgorithm } from "./algorithms.js";
import { ByteRangeManager } from "./ByteRangeManager.js";
import { SignatureContext } from "./SignatureContext.js";

/**
 * Appends PAdES document timestamps as incremental PDF revisions.
 */
export class DocumentTimestampService {
  constructor({ revisionService, timestampProvider = null }) {
    this.revisionService = revisionService;
    this.timestampProvider = timestampProvider;
  }

  async addDocumentTimestamp(pdfBuffer, opts = {}, cachedPdfDoc = null) {
    const algorithm = opts?.algorithm || "SHA256withRSA";
    if (!this.timestampProvider) {
      throw new ValidationError("LTA level requires timestampProvider");
    }

    const context = new SignatureContext(pdfBuffer);
    if (opts?.signingTime) context.signingTime = opts.signingTime;
    if (cachedPdfDoc) context.injectPdfDoc(cachedPdfDoc);

    const preparedRevision = await this.revisionService.prepare(context, opts || {}, {
      invisible: true,
      isDocumentTimestamp: true,
    });

    const bytesToSign = ByteRangeManager.extractBytesToSign(
      preparedRevision.pdfBytes,
      preparedRevision.byteRange,
    );
    const hashAlgorithm = getHashAlgorithm(algorithm);
    const timestampToken = await this.timestampProvider.getTimestamp(bytesToSign, hashAlgorithm);

    return ByteRangeManager.insertSignature(
      preparedRevision.pdfBytes,
      timestampToken,
      preparedRevision.signatureOffset,
      preparedRevision.signatureLength,
    );
  }
}
