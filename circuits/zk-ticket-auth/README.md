# zk-ticket-auth circuit (strawman — NOT reviewed)

This is task 0.4 of the ZK ticket authorization plan
(`docs/zk-ticket-authorization.md`): a strawman Circom circuit implementing
the grant-binding relation, drafted for review before anything
production-facing depends on its exact shape. Task 0.3
(`crates/integrations/zk-groth16`, package `orbis-zk-groth16`) is now built
against it — see that crate's own README — but the circuit itself is still
the unreviewed strawman described here; everything in Phase 1/2 still
depends on both together being reviewed before going live.

**This circuit, its parameters, and its toolchain have not had a real
cryptographic review.** Treat the domain separator, the field encoding of
`scope`/`grant_hash`, and the Poseidon parameterization below as provisional.

## The relation

Private witness: `k` (the owner secret `K`, as a native BLS12-381 scalar
field element — for this strawman, `K` *is* a field element; it is not bytes
hashed down to one).

Public inputs: `scope`, `commitment`, `grantHash`, `authTag` (also field
elements — for this strawman, the Rust side is responsible for reducing
`account_scope` bytes and the SHA-256 of `canonical_bytes(GrantAuthorizationStatement)`
to field elements before they ever reach the circuit; the circuit itself
only ever sees field elements).

Constraints (`grant_binding.circom`):

```
H(DOMAIN, scope, k) == commitment   // ties k to the pre-configured owner_secret_commitment (C)
H(k, grantHash)      == authTag     // ties k to *this* grant, once
```

`H` is Poseidon. `DOMAIN` is a hardcoded circuit constant (currently a
placeholder literal, `424242424242` — not a reviewed domain separator; a real
one should be derived the same way on the Rust side that reconstructs
`grantHash`/`authTag` as public inputs, since the circuit has no input for
it).

## Why BLS12-381, and why not circomlib's Poseidon

The spec calls for Groth16 over BLS12-381 (not BN254 — see the Dec 2026 EF
BN254 security advisory referenced in the spec). Circom supports this
directly via `--prime bls12381` (circom ≥ 2.2.3), and snarkjs supports a
matching `bls12381` powers-of-tau. But `circomlib`'s Poseidon gadget hardcodes
round constants generated for BN254's scalar field specifically — those
constants are wrong (and insecure) for BLS12-381's different field.

`bls12381_poseidon_constants.circom` and the hand-rolled permutation in
`poseidon_bls12381.circom` replace circomlib's Poseidon for this one purpose.
The permutation structure (half full rounds → partial rounds → half full
rounds, S-box `x^5`) follows the original Poseidon paper's construction;
`poseidon-paramgen` (crates.io, from `penumbra-zone/poseidon377` — a repo
this project already trusts via `poseidon377`) generated the actual round
constants and MDS matrix for BLS12-381's scalar field, `t ∈ {3, 4}`, at
128-bit security. See `tools/gen-poseidon-constants/` to regenerate.

**This is the first security-relevant choice in this strawman that most
needs real review**: a hand-rolled Poseidon permutation, even following the
paper's structure faithfully, is exactly the kind of thing that's easy to
get subtly wrong. It has only been checked for round-trip *correctness*
(`circom` → `snarkjs` → `ark-groth16`), not independently audited against a
reference Poseidon implementation over this field.

## Why Groth16 verification needs its own dependency tree

`orbis-zk-groth16` (task 0.3, built in `crates/integrations/zk-groth16`)
uses `ark-groth16` + `ark-bls12-381` + `taceo-circom-types` (the last one
converts snarkjs' JSON proof/vk format into Arkworks types). `taceo-circom-types` hard-pins
arkworks `0.6.x`. The rest of this workspace (`crates/crypto`, etc.) is on
arkworks `0.4.x`. These two Arkworks versions use incompatible Rust types
across a crate boundary, so `orbis-zk-groth16` must stay isolated as its own
crate that never shares Arkworks types with the rest of the workspace. The
constants generator in `tools/gen-poseidon-constants/` happens to also use
arkworks (`0.4.x`, matching the rest of the workspace) but only as an
offline, standalone tool (`[workspace]` in its own `Cargo.toml` excludes it
from the root workspace) — it is not linked into anything at runtime.

## Regenerating / rebuilding

```sh
# 1. Regenerate the Poseidon constants (only needed if parameters change):
cd tools/gen-poseidon-constants && cargo run

# 2. Compile the circuit (requires circom >= 2.2.3):
circom grant_binding.circom --r1cs --wasm --prime bls12381 -o build

# 3. Generate a witness for a chosen (k, scope, grantHash) -- commitment and
#    authTag must be precomputed to match; see fixtures/example_input.json
#    for a worked example, or expose h1.out/h2.out as circuit outputs
#    temporarily to compute them for new inputs.
node build/grant_binding_js/generate_witness.js build/grant_binding_js/grant_binding.wasm \
    fixtures/example_input.json witness.wtns

# 4. Groth16 setup + prove (snarkjs; needs a bls12381 powers-of-tau --
#    this circuit has ~1,064 non-linear constraints, so 2^15 is enough):
npx snarkjs powersoftau new bls12381 15 pot_0000.ptau -v
npx snarkjs powersoftau contribute pot_0000.ptau pot_0001.ptau --name="local" -v
npx snarkjs powersoftau prepare phase2 pot_0001.ptau pot_final.ptau -v
npx snarkjs groth16 setup build/grant_binding.r1cs pot_final.ptau circuit_0000.zkey
npx snarkjs zkey export verificationkey circuit_0000.zkey verification_key.json
npx snarkjs groth16 prove circuit_0000.zkey witness.wtns proof.json public.json
npx snarkjs groth16 verify verification_key.json public.json proof.json
```

Compiled artifacts (`build/`, `*.wtns`, `*.ptau`, `*.zkey`) are not committed
— they're regenerated from the circom source above. The `fixtures/` files
*are* committed as a small worked example (see below).

## `fixtures/`

Generated with a throwaway, single-party, session-local powers-of-tau +
circuit-specific setup:

- `example_input.json`, `example_proof.json`, `example_public.json` — the
  original worked example, with `k`/`scope`/`grantHash` chosen by hand (not
  derived from a real `GrantAuthorizationStatement`). Useful for exercising
  the circuit/toolchain on its own.
- `example_verification_key.json` — the matching verifying key, shared by
  both fixture sets below (same circuit-specific setup).
- `grant_example_proof.json`, `grant_example_public.json` — a second proof
  over the *same* circuit, but this time `grantHash` is the real
  `SHA-256(canonical_bytes(statement))` (reduced mod `r`) of an actual
  `GrantAuthorizationStatement`. `orbis-zk-groth16`'s own test suite
  (`verifies_a_real_statement_grounded_proof`) builds that exact statement
  in Rust and checks this proof against it end-to-end — see that crate's
  README for the exact statement fields and the commitment/tag byte
  encodings, since this JSON alone doesn't carry them.

**These are test fixtures only, never a production trusted setup.** The
powers-of-tau and circuit-specific setup that produced
`example_verification_key.json` used session-local, single-party randomness
(no real multi-party ceremony) — whoever ran it knows the toxic waste, so
anyone who reused this exact setup for anything real could forge proofs
against it.

## What's still open (beyond the domain separator and Poseidon review above)

- `orbis-zk-groth16` (0.3) has now pinned a concrete field-encoding
  convention — `Fr::from_be_bytes_mod_order` applied to `account_scope`,
  the registered `owner_secret_commitment`, the SHA-256 of
  `canonical_bytes(GrantAuthorizationStatement)`, and the caller-supplied
  `redemption_tag`, in that order as the circuit's four public inputs — but
  this is that crate's own choice, not yet reviewed, and only as good as
  the circuit it's pinned against.
- `authTag` (the circuit's name for what `orbis-zk-groth16` calls
  `redemption_tag`) is **not** independently reconstructed by a
  verifier — it can't be, since computing it requires knowing `k`. A
  verifier is told the claimed value (by whoever is redeeming) and checks
  the proof against it; a successful check is what makes that value safe to
  use as an anti-replay key (see `ZkGrantVerifier::verify`'s doc comment in
  `orbis-zk-ticket-core`). This wasn't obvious until 0.3 was actually
  implemented against this circuit — worth double-checking in review.
- Whether `k` should remain a bare field element (simplest, chosen here) or
  be derived from higher-entropy bytes via its own in-circuit reduction.
