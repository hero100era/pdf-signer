import { describe, it, expect, beforeAll } from "vitest";
import { PDFDocument, PDFName, PDFString } from "pdf-lib";
import { PdfFormHandler } from "../src/core/PdfFormHandler.js";
import { SignatureExtractor } from "../src/core/SignatureExtractor.js";

async function createNestedFieldsPdf() {
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);

    const acroForm = pdfDoc.context.obj({
        Fields: [],
        SigFlags: 3,
    });
    const acroFormRef = pdfDoc.context.register(acroForm);
    pdfDoc.catalog.set(PDFName.of("AcroForm"), acroFormRef);

    // Create a parent field (non-terminal)
    const parentField = pdfDoc.context.obj({
        T: PDFString.of("Parent"),
        Kids: [],
    });
    const parentFieldRef = pdfDoc.context.register(parentField);
    acroForm.get(PDFName.of("Fields")).push(parentFieldRef);

    // Create a nested signature field
    const sigField = pdfDoc.context.obj({
        FT: PDFName.of("Sig"),
        T: PDFString.of("NestedSig"),
        Parent: parentFieldRef,
        V: pdfDoc.context.obj({
            Type: PDFName.of("Sig"),
            Filter: PDFName.of("Adobe.PPKLite"),
            SubFilter: PDFName.of("ETSI.CAdES.detached"),
            ByteRange: [0, 100, 200, 300], // Fake ByteRange
            Contents: "0".repeat(100),
        }),
    });
    const sigFieldRef = pdfDoc.context.register(sigField);
    parentField.get(PDFName.of("Kids")).push(sigFieldRef);

    return Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
}

describe("Nested Field Support", () => {
    let nestedPdfBuffer;
    let formHandler;
    let extractor;

    beforeAll(async () => {
        nestedPdfBuffer = await createNestedFieldsPdf();
        formHandler = new PdfFormHandler();
        extractor = new SignatureExtractor();
    });

    it("should detect signature fields in nested structures", async () => {
        const pdfDoc = await PDFDocument.load(nestedPdfBuffer);
        const fields = formHandler.getFields(pdfDoc);

        // This is expected to fail currently as it only looks at the top level
        const hasNestedSig = fields.some(
            (f) => f.get(PDFName.of("T"))?.value === "NestedSig",
        );
        expect(hasNestedSig).toBe(true);
    });

    it("should extract signatures from nested structures", async () => {
        const signatures = await extractor.extractAll(nestedPdfBuffer);

        // This is also expected to fail
        expect(signatures.length).toBe(1);
        expect(signatures[0].fieldName).toBe("NestedSig");
    });
});
