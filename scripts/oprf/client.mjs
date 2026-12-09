// The browser's half of the OPRF, for tests and scripts/benchmark.py.
// Reads one JSON request on stdin, writes one JSON answer on stdout:
//   {"blind": "<input hex>"}                              -> {"blind": hex, "blinded": hex}
//   {"blind": "<input hex>", "rng": "<48 bytes hex>"}    -> same, with a fixed blind (test vectors)
//   {"finalize": "<input hex>", "blind": hex, "evaluated": hex} -> {"output": hex}
import { p256_oprf } from "@noble/curves/nist.js";

const oprf = p256_oprf.oprf;
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const bytes = (text) => Uint8Array.from(Buffer.from(text, "hex"));

let raw = "";
for await (const chunk of process.stdin) raw += chunk;
const request = JSON.parse(raw);
let answer;
if ("finalize" in request) {
    answer = { output: hex(oprf.finalize(bytes(request.finalize), bytes(request.blind), bytes(request.evaluated))) };
} else {
    const rng = request.rng ? () => bytes(request.rng) : undefined;
    const made = oprf.blind(bytes(request.blind), rng);
    answer = { blind: hex(made.blind), blinded: hex(made.blinded) };
}
process.stdout.write(JSON.stringify(answer));
