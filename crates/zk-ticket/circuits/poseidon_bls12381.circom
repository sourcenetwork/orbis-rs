pragma circom 2.1.0;

include "./bls12381_poseidon_constants.circom";

// Standard Poseidon permutation (Grassi/Khovratovich/... "Poseidon paper" structure):
// half the full rounds, then all partial rounds (S-box on element 0 only), then
// the other half of the full rounds. Round numbers/constants/MDS matrix are
// specific to (t, full_rounds, partial_rounds) and were generated for BLS12-381's
// scalar field by poseidon-paramgen (v1, M=128) -- see bls12381_poseidon_constants.circom.
//
// NOT reviewed. Strawman for the zk-ticket-authorization spike only.

template PoseidonBls12381T3() {
    signal input inputs[2];
    signal output out;

    var nRoundsF = 8;
    var nRoundsP = 56;
    var nRounds = nRoundsF + nRoundsP;
    var halfF = nRoundsF \ 2;
    var C[64][3] = BLS12381_POSEIDON_T3_C();
    var M[3][3] = BLS12381_POSEIDON_T3_M();

    signal state[nRounds + 1][3];
    state[0][0] <== 0;
    state[0][1] <== inputs[0];
    state[0][2] <== inputs[1];

    signal ark[nRounds][3];
    signal sq[nRounds][3];
    signal qu[nRounds][3];
    signal sbox[nRounds][3];

    for (var r = 0; r < nRounds; r++) {
        var isFull = (r < halfF) || (r >= halfF + nRoundsP);
        for (var j = 0; j < 3; j++) {
            ark[r][j] <== state[r][j] + C[r][j];
            sq[r][j] <== ark[r][j] * ark[r][j];
            qu[r][j] <== sq[r][j] * sq[r][j];
            if (isFull || j == 0) {
                sbox[r][j] <== qu[r][j] * ark[r][j];
            } else {
                sbox[r][j] <== ark[r][j];
            }
        }
        for (var j = 0; j < 3; j++) {
            var lc = 0;
            for (var k = 0; k < 3; k++) {
                lc += M[k][j] * sbox[r][k];
            }
            state[r + 1][j] <== lc;
        }
    }

    out <== state[nRounds][0];
}

template PoseidonBls12381T4() {
    signal input inputs[3];
    signal output out;

    var nRoundsF = 8;
    var nRoundsP = 56;
    var nRounds = nRoundsF + nRoundsP;
    var halfF = nRoundsF \ 2;
    var C[64][4] = BLS12381_POSEIDON_T4_C();
    var M[4][4] = BLS12381_POSEIDON_T4_M();

    signal state[nRounds + 1][4];
    state[0][0] <== 0;
    state[0][1] <== inputs[0];
    state[0][2] <== inputs[1];
    state[0][3] <== inputs[2];

    signal ark[nRounds][4];
    signal sq[nRounds][4];
    signal qu[nRounds][4];
    signal sbox[nRounds][4];

    for (var r = 0; r < nRounds; r++) {
        var isFull = (r < halfF) || (r >= halfF + nRoundsP);
        for (var j = 0; j < 4; j++) {
            ark[r][j] <== state[r][j] + C[r][j];
            sq[r][j] <== ark[r][j] * ark[r][j];
            qu[r][j] <== sq[r][j] * sq[r][j];
            if (isFull || j == 0) {
                sbox[r][j] <== qu[r][j] * ark[r][j];
            } else {
                sbox[r][j] <== ark[r][j];
            }
        }
        for (var j = 0; j < 4; j++) {
            var lc = 0;
            for (var k = 0; k < 4; k++) {
                lc += M[k][j] * sbox[r][k];
            }
            state[r + 1][j] <== lc;
        }
    }

    out <== state[nRounds][0];
}
