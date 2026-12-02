import crypto from "crypto";
import { PDFName, PDFDict, PDFArray, PDFString } from "pdf-lib";
import { defaultLogger } from "../utils/Logger.js";
import { ValidationError } from "../utils/Errors.js";
import { formatPDFDate } from "./constants.js";

/**
 * Manages Document Security Store (DSS) and Validation Related Information (VRI)
 * entries for Long-Term Validation (LTV) support in PDF documents.
 */
export class DssRepository {
  constructor(options = {}) {
    this.logger = options.logger || defaultLogger;
    this._streamRefCache = new WeakMap();
  }

  _getDocCache(pdfDoc) {
    let cache = this._streamRefCache.get(pdfDoc);
    if (!cache) {
      cache = new Map();
      this._streamRefCache.set(pdfDoc, cache);
    }
    return cache;
  }

  /**
   * Register a DER buffer as a flate-compressed stream once per PDFDocument,
   * deduplicating by SHA-256 digest so DSS and VRI share the same PDFRef.
   */
  _registerStreamOnce(pdfDoc, buf) {
    const cache = this._getDocCache(pdfDoc);
    const digest = crypto.createHash("sha256").update(buf).digest("hex");
    if (cache.has(digest)) {
      return cache.get(digest);
    }
    const stream = pdfDoc.context.flateStream(buf);
    const ref = pdfDoc.context.register(stream);
    cache.set(digest, ref);
    return ref;
  }

  /**
   * Embed an array of DER buffers as flate-compressed streams under a key.
   * Appends to an existing array if present, otherwise creates a new one,
   * reusing existing PDFRefs to avoid duplicating streams across DSS and VRI.
   */
  _addDssEntries(dssDict, keyName, buffers, pdfDoc) {
    if (!buffers || buffers.length === 0) return;
    const arr = dssDict.lookupMaybe(PDFName.of(keyName), PDFArray) || pdfDoc.context.obj([]);
    const existingRefs = new Set();
    for (let i = 0; i < arr.size(); i++) {
      existingRefs.add(arr.get(i).toString());
    }
    for (const buf of buffers) {
      const ref = this._registerStreamOnce(pdfDoc, buf);
      if (!existingRefs.has(ref.toString())) {
        arr.push(ref);
        existingRefs.add(ref.toString());
      }
    }
    dssDict.set(PDFName.of(keyName), arr);
  }

  /**
   * Add Document Security Store (DSS) for LTV
   */
  addDSS(pdfDoc, ltvData) {
    if (!ltvData || typeof ltvData !== "object") {
      throw new ValidationError("ltvData must be an object with certs, ocsps, and crls arrays");
    }

    const { certs = [], ocsps = [], crls = [] } = ltvData;
    if (certs.length === 0 && ocsps.length === 0 && crls.length === 0) return;

    let dssDict = pdfDoc.catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    if (!dssDict) {
      dssDict = pdfDoc.context.obj({ Type: PDFName.of("DSS") });
      pdfDoc.catalog.set(PDFName.of("DSS"), pdfDoc.context.register(dssDict));
    }

    this._addDssEntries(dssDict, "Certs", certs, pdfDoc);
    this._addDssEntries(dssDict, "OCSPs", ocsps, pdfDoc);
    this._addDssEntries(dssDict, "CRLs", crls, pdfDoc);
  }

  /**
   * Add Validation Related Information (VRI) to DSS
   * @param {PDFDocument} pdfDoc
   * @param {string} sigHashHex - SHA-1 hash of the signature octet string
   * @param {object} ltvData - Validation data for this specific signature
   * @param {Date} [signingTime] - Timestamp for /TU entry
   */
  addVRI(pdfDoc, sigHashHex, ltvData, signingTime = new Date()) {
    if (!ltvData || typeof ltvData !== "object") {
      throw new ValidationError("ltvData must be an object with certs, ocsps, and crls arrays");
    }
    if (!sigHashHex) {
      this.logger.trace("[DssRepository] Skipping VRI entry mapping (no signature hash provided)");
      return;
    }

    const catalog = pdfDoc.catalog;
    const dssDict = catalog.lookupMaybe(PDFName.of("DSS"), PDFDict);
    if (!dssDict) return; // Should have been created by addDSS

    let vriDict = dssDict.lookupMaybe(PDFName.of("VRI"), PDFDict);
    if (!vriDict) {
      vriDict = pdfDoc.context.obj({});
      dssDict.set(PDFName.of("VRI"), vriDict);
    }

    const vriEntry = pdfDoc.context.obj({
      Type: PDFName.of("VRI"),
      TU: PDFString.of(formatPDFDate(signingTime)),
    });
    const vriEntryRef = pdfDoc.context.register(vriEntry);

    // VRI uses singular keys (Cert, OCSP, CRL) vs DSS plural (Certs, OCSPs, CRLs)
    // Reuses the exact stream PDFRefs registered in addDSS().
    this._addDssEntries(vriEntry, "Cert", ltvData.certs, pdfDoc);
    this._addDssEntries(vriEntry, "OCSP", ltvData.ocsps, pdfDoc);
    this._addDssEntries(vriEntry, "CRL", ltvData.crls, pdfDoc);

    vriDict.set(PDFName.of(sigHashHex.toUpperCase()), vriEntryRef);
  }
}
