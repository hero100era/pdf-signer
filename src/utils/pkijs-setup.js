import * as pkijs from "pkijs";
import crypto from "crypto";

let initialized = false;

export function setupPkijs() {
    if (initialized) return;

    if (crypto.webcrypto) {
        pkijs.setEngine(
            "nodejs",
            new pkijs.CryptoEngine({
                crypto,
                substituteSource: crypto.webcrypto,
            }),
        );
    }
    initialized = true;
}
