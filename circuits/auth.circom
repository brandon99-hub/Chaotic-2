pragma circom 2.0.0;

include "poseidon.circom";   // circom -l node_modules/circomlib/circuits

// Proves knowledge of X (derived from the password in the browser) such that
// commitment = Poseidon(X), bound to one challenge.
//
// Public signals, in order: [commitment, challenge].
template Auth() {
    signal input X;              // private
    signal input challenge;      // public: binding of purpose, user, site, nonce
    signal output commitment;    // public: compared with the stored value

    component hasher = Poseidon(1);
    hasher.inputs[0] <== X;
    commitment <== hasher.out;

    // Groth16 binds public inputs at verification; this constraint keeps
    // `challenge` from being optimised out of the circuit.
    signal challengeSquared;
    challengeSquared <== challenge * challenge;
}

component main {public [challenge]} = Auth();
