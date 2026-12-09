pragma circom 2.1.0;

include "./poseidon_bls12381.circom";

// Strawman grant-binding relation for zk-ticket-authorization (task 0.4).
// NOT reviewed -- proves the toolchain round-trip (0.1 spike), not the final
// cryptographic design. Real domain separator / exact public-input layout
// still need review.
//
// Private: k (the owner secret K).
// Public: scope, commitment, grantHash, authTag.
// Constraints:
//   H(DOMAIN, scope, k) == commitment
//   H(k, grantHash)     == authTag
template GrantBindingV1() {
    signal input k;
    signal input scope;
    signal input commitment;
    signal input grantHash;
    signal input authTag;

    // STRAWMAN placeholder -- not a reviewed domain separator.
    var DOMAIN = 424242424242;

    component h1 = PoseidonBls12381T4();
    h1.inputs[0] <== DOMAIN;
    h1.inputs[1] <== scope;
    h1.inputs[2] <== k;
    h1.out === commitment;

    component h2 = PoseidonBls12381T3();
    h2.inputs[0] <== k;
    h2.inputs[1] <== grantHash;
    h2.out === authTag;
}

component main { public [scope, commitment, grantHash, authTag] } = GrantBindingV1();
