// Long-running Groth16 verifier, used by the benchmark scripts only.
// Reads one JSON object {proof, publicSignals} per line on stdin and writes
// "1" (valid) or "0" (invalid) per line. Production verifies through the
// snarkjs command line instead, which starts a new process each time.
//
//   node scripts/verify_worker.js keys/auth_verification_key.json
//
// snarkjs is resolved from NODE_PATH (the global npm folder).
const fs = require("fs");
const readline = require("readline");
const snarkjs = require("snarkjs");

const key = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const quiet = { debug() {}, info() {}, warn() {}, error() {} };
const lines = readline.createInterface({ input: process.stdin });
let queue = Promise.resolve();

lines.on("line", (line) => {
    queue = queue.then(async () => {
        let valid = false;
        try {
            const { proof, publicSignals } = JSON.parse(line);
            valid = await snarkjs.groth16.verify(key, publicSignals, proof, quiet);
        } catch (error) {
            valid = false;
        }
        process.stdout.write(valid ? "1\n" : "0\n");
    });
});
lines.on("close", () => queue.then(() => process.exit(0)));
process.stdout.write("ready\n");
