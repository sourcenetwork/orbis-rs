# Orbis Lean proofs

This project lives at `proofs/lean/` at the root of `orbis-rs`, mirroring the
`proofs/` layout used across other company repositories. It builds
independently of Cargo. The Rust paths below are relative to the repository root.

Every `*.lean` file directly in this directory (other than `lakefile.lean`
itself) is its own build root — a proof is built because its file exists, no
separate import list. Subdirectories hold detail files behind a thin hub file
of the same name (e.g. a future `Foo.lean` importing `Foo/Bar.lean`). Because
roots are listed at elaboration time, adding or removing a top-level file
needs a reconfigure: `lake build -R`.

## Check the proofs

```sh
lake build -R
```

uses the toolchain pinned in `lean-toolchain`. To inspect the hypotheses and
the axioms a public theorem depends on:

```sh
lake env lean --stdin <<'LEAN'
import PolynomialCommitment
#print PolynomialCommitment.eval_commit
#print axioms PolynomialCommitment.eval_commit
#print PolynomialCommitment.verify_share_iff
#print axioms PolynomialCommitment.verify_share_iff
LEAN
```

## What is proved

[PolynomialCommitment.lean](PolynomialCommitment.lean) models the running sum
and power used by both backends for a nonempty list of coefficients, constant
coefficient first. Write C(a) = G · a.

| Theorem | Conclusion and hypotheses | Rust correspondence |
| --- | --- | --- |
| `eval_commit` | Committing each coefficient and evaluating gives C(f(x)), assuming C preserves addition and scalar multiplication. | `crates/crypto/src/helpers.rs` function `eval_poly_at` and each backend's `dkg.rs` method `eval_polynomial` |
| `verify_share_iff` | A scalar share s satisfies the group equality exactly when s = f(x), additionally assuming C is injective. | Both backends' `common.rs` method `PolynomialCommitment::verify_share` and `test_helpers/test_helper.rs` function `test_polynomial_commitment_verification` under `crates/crypto/src/` |

The proofs concern the modeled loops. Connecting these loops to a standard
polynomial, establishing the hypotheses for each concrete group, and verifying
Rust execution, encoding, and error handling are separate tasks. The claims
do not cover timing, secrecy, or malicious protocol participants.

Run the related Rust tests from the repository root.

```sh
cargo test --locked -p crypto --no-default-features --features bls12-381 --lib test_all_dkg_tests
cargo test --locked -p crypto --no-default-features --features jubjub --lib test_all_dkg_tests
```

## Mathlib

Pinned to the `v4.18.0` tag (matching `lean-toolchain`) via the `require` line
in `lakefile.lean`. CI fetches Mathlib's prebuilt `.olean` cache rather than
compiling it (`use-mathlib-cache: true` on the `leanprover/lean-action` step);
locally, run `lake exe cache get` after `lake update mathlib` for the same effect.

## Suggested extensions

1. **Interpolation.** Relate `evalPolyAt` to polynomial evaluation. Prove the
   product formula used by `lagrange_at_zero` equals the basis polynomial
   evaluated at zero. Apply
   [Lagrange.eq_interpolate](https://leanprover-community.github.io/mathlib4_docs/Mathlib/LinearAlgebra/Lagrange.html#Lagrange.eq_interpolate).
   Keep participant IDs distinct and nonzero after conversion into the field.
2. **Refresh.** For zero-constant deltas, show that adding them preserves
   f(0) and the new shares verify under the updated public polynomial.
3. **Resharing.** Given deg f < t_old ≤ |S|, qᵢ(0) = f(xᵢ) and
   deg qᵢ < t_new for each selected dealer i, prove that
   Q = Σᵢ∈S λᵢ(S, 0) qᵢ has degree below t_new and Q(0) = f(0).
   Prove the receiver's share equals Q at its new ID and matches the weighted
   public polynomial. Changing contributions outside S must have no effect.
   All receivers need a common S and consistent dealer polynomials.
4. **Coordinator.** Model `bin/orbis-node/src/dkg/v0/coordinator/state_machine.rs`
   separately, as its own top-level root file. Prove that a reshare receiver
   can emit `CompletePhase4` only after dealer selection, secret share
   availability and aggregate key availability. A departing dealer has its
   own completion rule.

A useful deterministic example for the existing selected-subset test is a
2-of-3 to 3-of-4 change with S = {1, 3}, f = 5 + 2X, q₁ = 7 + 3X + 4X²
and q₃ = 11 + 5X + 2X². Weights 3/2 and −1/2 give Q = 5 + 2X + 5X².
The new shares are 12, 29, 56 and 93. Include a valid contribution from
dealer 2 and check that varying it leaves these outputs unchanged. This is
a proposed cross-language test vector. The existing Rust test uses randomness.

Each new concept gets its own top-level file (or a hub file plus a matching
subdirectory for detail files). Keep the theorem table current, and review any
new axioms and reject unfinished proofs. Shared fixtures help detect
divergence between Rust and the model.
