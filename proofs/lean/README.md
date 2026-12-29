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
import LagrangeAtZero
import FreshDkgAggregation
import ResharingReconstruction
#print axioms PolynomialCommitment.eval_commit
#print axioms LagrangeAtZero.eval_zero_eq_sum
#print axioms FreshDkgAggregation.aggregate_eval_commit
#print axioms ResharingReconstruction.combined_eval_zero
LEAN
```

Every theorem below depends on at most `[propext, Classical.choice, Quot.sound]`
— Lean/Mathlib's three standard foundational axioms, not a project-specific
escape hatch. `PolynomialCommitment.lean` imports no Mathlib and depends on
none of them at all. A `sorry` or a new custom `axiom` would show up here and
should be treated as a build failure, not merely a review comment.

## What is proved

| File | Theorem | Conclusion and hypotheses | Rust correspondence |
| --- | --- | --- | --- |
| [PolynomialCommitment.lean](PolynomialCommitment.lean) | `eval_commit` | Committing each coefficient and evaluating gives C(f(x)), assuming C preserves addition and scalar multiplication. | `crates/crypto/src/helpers.rs` function `eval_poly_at` and each backend's `dkg.rs` method `eval_polynomial` |
| [PolynomialCommitment.lean](PolynomialCommitment.lean) | `verify_share_iff` | A scalar share s satisfies the group equality exactly when s = f(x), additionally assuming C is injective. | Both backends' `common.rs` method `PolynomialCommitment::verify_share` and `test_helpers/test_helper.rs` function `test_polynomial_commitment_verification` under `crates/crypto/src/` |
| [LagrangeAtZero.lean](LagrangeAtZero.lean) | `coeff_eq_basis_eval_zero` | The Rust Lagrange-at-zero formula (separate numerator/denominator products, divided once) equals Mathlib's `Lagrange.basis` evaluated at 0. | `lagrange_at_zero` in `crates/crypto/src/jubjub/dkg.rs` and the BLS12-381 backend's equivalent |
| [LagrangeAtZero.lean](LagrangeAtZero.lean) | `eval_zero_eq_sum` | Any valid threshold-sized subset of shares, combined with these Lagrange-at-zero weights, reconstructs the same secret f(0), via Mathlib's `Lagrange.eq_interpolate`. | The reconstruction property `lagrange_at_zero` exists to provide |
| [FreshDkgAggregation.lean](FreshDkgAggregation.lean) | `evalLoop_add` / `evalPolyAt_add` | Evaluating the coefficient-wise sum of two polynomials equals the sum of evaluating them separately. | The shared `evalLoop` behind `eval_poly_at`/`eval_polynomial`, applied to two nodes' coefficient lists |
| [FreshDkgAggregation.lean](FreshDkgAggregation.lean) | `aggregate_eval_commit` | Two nodes' commitments, each already verifying its own share, still verify the pointwise-summed commitment against the summed share. Two-node case only — n-node generalization is a follow-up. | Fresh DKG's non-reshare aggregation, `compute_secret_share`/`compute_public_polynomial` in `crates/crypto/src/jubjub/dkg.rs` |
| [ResharingReconstruction.lean](ResharingReconstruction.lean) | `combined_eval_zero` | The Lagrange-weighted combination of selected dealers' new polynomials, `Q`, satisfies `Q(0) = f(0)` — the old secret is preserved. Property 1 of 4 resharing properties; degree bound, new-share agreement and unselected-dealer irrelevance are not yet proved. | The reshare branches of `compute_secret_share`/`compute_aggregate_public_key`, and `DkgMode.Reshare`'s doc comment, in `crates/crypto/src/jubjub/dkg.rs` and `crates/crypto/src/trait/dkg.rs` |

The proofs concern the modeled loops and algebra. Connecting them to concrete
groups and fields, establishing the hypotheses for each, and verifying Rust
execution, encoding, and error handling are separate tasks. The claims do not
cover timing, secrecy, or malicious protocol participants.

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
