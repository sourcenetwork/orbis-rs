# zk-ticket-auth circuit (strawman — NOT reviewed)

This is part of the ZK ticket authorization feature
(`docs/zk-ticket-authorization.md`): a strawman Circom circuit implementing
the grant-binding relation, drafted for review before anything
production-facing depends on its exact shape. `crates/zk-ticket/groth16`
(package `orbis-zk-groth16`) is now built against it — see that crate's own
README — but the circuit itself is still the unreviewed strawman described
here; the Sign and PRE ticket paths both still depend on both together
being reviewed before going live.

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

`orbis-zk-groth16` (built in `crates/zk-ticket/groth16`)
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

The additional MDS checks for the committed width-3 and width-4 matrices run
as an ordinary Rust test, `mds_validation::mds_matrices_pass_the_subspace_trail_screen`
in `crates/zk-ticket/poseidon/src/poseidon_constants.rs` — part of
`cargo test -p orbis-zk-ticket-poseidon`, not a separate manual step. It
re-parses the matrices straight out of this directory's own
`bls12381_poseidon_constants.circom`, independent of that crate's embedded
copy of the same constants.

This checks the exact BLS12-381 scalar field (the fixed Cauchy
construction), all square minors, and the single-S-box subspace-trail
criteria through period 56. See
[the focused review](../../../docs/zk-ticket-poseidon-review.md) for the
mathematical rationale and limits. Passing this matrix screen is not a
complete cryptographic audit of the hash or circuit.

```sh
# 1. If Poseidon parameters changed, regenerate the constants. Run from
#    this directory (crates/zk-ticket/circuits/):
(cd tools/gen-poseidon-constants && cargo run)

# 2. Compile the circuit, run a full Groth16 setup, and refresh the
#    committed e2e-setup/ files -- the one thing the Docker e2e tests and
#    the zk-ticket-jwt reference app actually read. Run from this
#    directory, and commit the result if the diff is what you expect:
./tools/regenerate-e2e-setup.sh
```

This is the default path for any circuit change — see the `e2e-setup/`
section below for exactly what the script does and checks before
overwriting anything committed. See `fixtures/`'s own section instead for
compiling and running a setup fully by hand, e.g. to build a new worked
example with your own chosen `(k, scope, grantHash)`.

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

### Building a new worked example by hand

This is how the files above were made, and the way to build a *new* one
with your own chosen `(k, scope, grantHash)` — for just refreshing
`e2e-setup/` after a circuit change, use `tools/regenerate-e2e-setup.sh`
instead (see above).

```sh
# 1. Compile the circuit (requires circom >= 2.2.3). Run from this
#    directory -- grant_binding.circom lives here, not under tools/.
#    circom's -o flag requires the output directory to already exist:
mkdir -p build
circom grant_binding.circom --r1cs --wasm --prime bls12381 -o build

# 2. Generate a witness for a chosen (k, scope, grantHash) -- commitment
#    and authTag must be precomputed to match; see
#    fixtures/example_input.json for a worked example, or expose
#    h1.out/h2.out as circuit outputs temporarily to compute them for new
#    inputs.
node build/grant_binding_js/generate_witness.js build/grant_binding_js/grant_binding.wasm \
    fixtures/example_input.json witness.wtns

# 3. Groth16 setup + prove (snarkjs; needs a bls12381 powers-of-tau --
#    this circuit has ~1,064 non-linear constraints, so 2^15 is enough).
#    `groth16 setup`'s own initial zkey has delta=1 (vk_gamma_2==vk_delta_2),
#    so a phase-2 `zkey contribute` is required before snarkjs will even
#    export a verification key from it -- it refuses otherwise ("SOUNDNESS
#    ERROR: ... Proofs can be forged"), even for a single-party setup:
npx snarkjs powersoftau new bls12381 15 pot_0000.ptau -v
npx snarkjs powersoftau contribute pot_0000.ptau pot_0001.ptau --name="local" -v
npx snarkjs powersoftau prepare phase2 pot_0001.ptau pot_final.ptau -v
npx snarkjs groth16 setup build/grant_binding.r1cs pot_final.ptau circuit_0000.zkey
npx snarkjs zkey contribute circuit_0000.zkey circuit_final.zkey --name="local"
npx snarkjs zkey export verificationkey circuit_final.zkey verification_key.json
npx snarkjs groth16 prove circuit_final.zkey witness.wtns proof.json public.json
npx snarkjs groth16 verify verification_key.json public.json proof.json
```

Compiled artifacts (`build/`, `*.wtns`, `*.ptau`, `*.zkey`) are not
committed — they're regenerated from the circom source above. Only the
`fixtures/` files listed above are committed, as a small worked example.

## `e2e-setup/`

**If you change `grant_binding.circom`, `poseidon_bls12381.circom`, or
`bls12381_poseidon_constants.circom`, run `tools/regenerate-e2e-setup.sh`
and commit the result**, or the change you just made is never actually
exercised. The Docker e2e tests below, and the `zk-ticket-jwt` reference
app's default setup, don't compile or re-derive anything — they just read
whatever bytes are already sitting in this directory. An edited circuit
with a stale `e2e-setup/` keeps testing the *old* circuit indefinitely,
silently.

`tools/regenerate-e2e-setup.sh` compiles the circuit as it stands, runs a
fresh throwaway single-party Groth16 setup, and — only if a proof against
that new setup actually verifies (it proves+verifies against the existing
`fixtures/example_input.json` worked example as its own sanity check
before touching anything committed) — overwrites `grant_binding.{r1cs,wasm}`,
`generate_witness.js`, `witness_calculator.js`, `circuit_final.zkey`, and
`verification_key.json` below in place. Review `git diff --stat
e2e-setup/` afterward and commit if that's what you expect (the zkey and
verification key always change, even with no circuit edit at all, since
every run's trusted-setup randomness is fresh and throwaway by design; the
r1cs/wasm/witness-calculator files only change if the circuit itself did).

This is a second, separate circuit-specific setup from `fixtures/`'s (own
powers-of-tau, own zkey, own verifying key — not the same ceremony),
built the same throwaway, single-party way and committed for the same
reason: generating it needs the real `circom`/`snarkjs` toolchain, which a
test shouldn't have to redo on every run. Used by
`bin/orbis-node/src/tests/e2e/zk_ticket_sign_scenario.rs` and
`zk_ticket_pre_scenario.rs` to generate a *fresh* witness/proof at test
time, bound to whatever `network_id`/`ring_id` that specific test run's
provisioned environment actually gets — unlike `fixtures/`'s proofs, which
are for a fixed, hand-chosen statement, this setup's proving/verifying
keys are reused across runs but every proof itself is generated live.

- `grant_binding.wasm` + `generate_witness.js` + `witness_calculator.js` —
  the witness calculator (circom's `build/grant_binding_js/` output; all
  three files are required together — `generate_witness.js` loads
  `witness_calculator.js` as a sibling).
- `circuit_final.zkey` — the proving key. Larger than anything else
  committed in this directory (~1.2 MB) because, unlike `fixtures/`'s
  verifying-key-only artifacts, generating a *fresh* proof per test run
  needs the proving key itself, not just the means to verify one — safe to
  commit only because this setup is already throwaway by construction, the
  same reasoning as `example_verification_key.json` above.
- `verification_key.json` — registered on-chain (via `set_zk_ticket_auth`)
  for the test's `KeyDerivation`, the same raw-JSON-bytes format
  `orbis-zk-groth16::checked_verifying_key` already expects.
- `grant_binding.r1cs` — the compiled constraint system (circom's own
  `--r1cs` output). Reveals nothing about any ceremony's randomness — it's
  a deterministic function of the circuit *source* alone, same as
  `grant_binding.wasm` (confirmed byte-identical to a fresh
  `circom ... --r1cs --wasm` run of this same source), so committing it is
  exactly as safe as committing the wasm. Added so a browser can run its
  *own* circuit-specific Groth16 setup (`snarkjs.zKey.newZKey`) against a
  universal powers-of-tau it fetches separately, without needing circom
  itself — see `bin/example-integrations/zk-ticket-jwt`'s own "Alice runs
  her own trusted setup" flow.

Confirmed working end to end when generated (2026-12-09): a witness built
from the existing `fixtures/example_input.json` and proved against
`circuit_final.zkey` produces the exact same public inputs as
`fixtures/example_public.json`, and `snarkjs groth16 verify` against
`verification_key.json` succeeds.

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
