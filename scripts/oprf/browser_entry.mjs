// Source of frappe_addons/chaotic_erpnext/chaotic_erpnext/public/js/oprf.min.js.
// Rebuild with scripts/build_oprf.ps1 after changing this file or @noble/curves.
//
// RFC 9497 OPRF, suite P256-SHA256, mode OPRF. The browser blinds the password,
// the authority applies the user's key, the browser removes the blind.
import { p256_oprf } from "@noble/curves/nist.js";

const oprf = p256_oprf.oprf;

window.ChaoticOprf = Object.freeze({
    suite: "P256-SHA256",
    // -> { blind, blinded }; keep `blind` in memory only, send `blinded`.
    blind: (input) => oprf.blind(input),
    // -> 32 bytes that only the holder of the authority's key could have helped make.
    finalize: (input, blind, evaluated) => oprf.finalize(input, blind, evaluated),
});
