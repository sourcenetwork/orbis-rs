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
import RefreshPreservesSecret
import CoordinatorPhase4
import DkgSingleUseContribution
import ThresholdPointRecovery
import PetMatchSoundness
import PrimeOrderCommitment
import ResharingTestVector
#print axioms PolynomialCommitment.eval_commit
#print axioms LagrangeAtZero.eval_zero_eq_sum
#print axioms FreshDkgAggregation.aggregate_eval_commit
#print axioms FreshDkgAggregation.aggregate_eval_commit_list
#print axioms ResharingReconstruction.combined_eval_zero
#print axioms RefreshPreservesSecret.aggregate_commit_zero
#print axioms CoordinatorPhase4.reshare_receiver_needs_all_three
#print axioms CoordinatorPhase4.terminal_never_emits_complete_phase4
#print axioms DkgSingleUseContribution.first_contribution_wins
#print axioms DkgSingleUseContribution.honest_retry_is_not_equivocation
#print axioms ThresholdPointRecovery.combine_shares_recovers_secret_smul
#print axioms PetMatchSoundness.verify_pet_match_iff_fingerprint_eq
#print axioms PrimeOrderCommitment.commit_mapAdd
#print axioms PrimeOrderCommitment.commit_injective
#print axioms ResharingTestVector.secret_preserved
#print axioms ResharingTestVector.share_one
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
| [FreshDkgAggregation.lean](FreshDkgAggregation.lean) | `aggregate_eval_commit` | Two nodes' commitments, each already verifying its own share, still verify the pointwise-summed commitment against the summed share. | Fresh DKG's non-reshare aggregation, `compute_secret_share`/`compute_public_polynomial` in `crates/crypto/src/jubjub/dkg.rs` |
| [FreshDkgAggregation.lean](FreshDkgAggregation.lean) | `aggregate_eval_commit_list` | Generalizes `aggregate_eval_commit` to an arbitrary nonempty list of nodes, by folding the pairwise combination: committing each node's own constant term and coefficients first, then summing the resulting points, agrees with summing the raw polynomials and committing once at the end (`sumCommittedPolys_eq`), which reduces the whole statement to one application of `eval_commit` at the already-aggregated polynomial. | Same as above, for n ≥ 1 nodes |
| [ResharingReconstruction.lean](ResharingReconstruction.lean) | `combined_eval_zero` | The Lagrange-weighted combination of selected dealers' new polynomials, `Q`, satisfies `Q(0) = f(0)` — the old secret is preserved. Property 1 of 4 resharing properties. | The reshare branches of `compute_secret_share`/`compute_aggregate_public_key`, and `DkgMode.Reshare`'s doc comment, in `crates/crypto/src/jubjub/dkg.rs` and `crates/crypto/src/trait/dkg.rs` |
| [ResharingReconstruction.lean](ResharingReconstruction.lean) | `combined_degree_lt` | If every selected dealer's new polynomial has degree below the new threshold, so does `Q`. Property 2 of 4. | Same as above; the new committee's threshold bound |
| [ResharingReconstruction.lean](ResharingReconstruction.lean) | `combined_eval` | A receiver's new share — the Lagrange-weighted combination of shares received from each selected dealer at its own new ID — equals `Q` evaluated there, so a receiver never needs to materialize `Q` itself. Property 3 of 4. | Same as above; how a receiver actually aggregates its incoming shares |
| [ResharingReconstruction.lean](ResharingReconstruction.lean) | `combined_congr` | `Q` only depends on selected dealers' polynomials; any two assignments agreeing on the selected subset give the same `Q`, however they disagree outside it. Property 4 of 4 — all 4 resharing properties are now proved. | `select_reshare_participants`'s chosen subset, `docs/reshare-participant-selection.md` and `participating_ids` in `crates/crypto/src/trait/dkg.rs` |
| [RefreshPreservesSecret.lean](RefreshPreservesSecret.lean) | `aggregate_eval_zero` | Summing zero-constant-term delta polynomials gives another zero-constant-term polynomial — the aggregate delta is `0` at `0`, so adding it to the existing secret share leaves the secret unchanged. | `DkgMode.Refresh`'s doc comment in `crates/crypto/src/trait/dkg.rs` |
| [RefreshPreservesSecret.lean](RefreshPreservesSecret.lean) | `aggregate_commit_zero` | If each node's delta commitment has identity constant term, and committing is additive and maps `0` to the identity, the summed commitment's constant term is the identity too. | `PolynomialCommitment::constant_term_is_identity` in `crates/crypto/src/trait/dkg.rs` |
| [CoordinatorPhase4.lean](CoordinatorPhase4.lean) | `emits_complete_phase4_imp` | The coordinator emits `CompletePhase4` on some event only through one of two paths: the general one gated by `should_complete_phase4`, or a departing pure `Dealer` completing unconditionally on `Phase2SharesDistributed`. | `transition`/`push_phase4_if_ready` in `bin/orbis-node/src/dkg/v0/coordinator/state_machine.rs` |
| [CoordinatorPhase4.lean](CoordinatorPhase4.lean) | `reshare_receiver_needs_all_three` | A reshare receiver or dealer-receiver can only reach `CompletePhase4` once dealer selection, a secret share, and the aggregate public key are all available — a departing dealer's role rules out the other path. | `should_complete_phase4`'s reshare branch, same file |
| [CoordinatorPhase4.lean](CoordinatorPhase4.lean) | `emits_reveal_commitment_needs_own_hash_broadcast` | Commitment-before-reveal: a node can only reveal its actual polynomial commitment once its own commitment-hash broadcast has completed. | `should_reveal_commitment`, same file |
| [CoordinatorPhase4.lean](CoordinatorPhase4.lean) | `terminal_never_emits_complete_phase4` | From a terminal phase, `transition` never emits `CompletePhase4` again, on any event. Originally proved only in a weaker form, `terminal_emits_complete_phase4_only_via_known_gap`, after this formalization found the pure-`Dealer` completion path on `Phase2SharesDistributed` had no phase guard, unlike every other phase-advancing branch — a genuine bug, since fixed on the Rust side, with this proof strengthened to match. | The `Phase2SharesDistributed` branch of `transition`, same file |
| [DkgSingleUseContribution.lean](DkgSingleUseContribution.lean) | `first_contribution_wins` | No pre-finalization replacement: folding any sequence of per-sender contributions through an accept-once guard, starting empty, leaves it holding exactly the first one — every later contribution is rejected and changes nothing. | `receive_share`/`receive_commitment`'s `contains_key`-then-insert-or-reject guard, identical in `crates/crypto/src/jubjub/dkg.rs` and `crates/crypto/src/bls12_381/dkg.rs` |
| [DkgSingleUseContribution.lean](DkgSingleUseContribution.lean) | `provesEquivocationWith_symm` / `provesEquivocationWith_irrefl` | Equivocation doesn't depend on comparison order, and a statement is never equivocation evidence against an identical copy of itself. | `DkgCommitmentStatement::proves_equivocation_with`, `crates/reporting/src/dkg.rs` |
| [DkgSingleUseContribution.lean](DkgSingleUseContribution.lean) | `honest_retry_is_not_equivocation` | Single-use nonce: two statements differing in `attemptId` or `nonce` can never be flagged as equivocation, matching `session_nonce`'s doc comment word for word. | Same file; called from `commitment_audit.rs`'s `handle_commitment_audit_message` via `find_conflicting_commitment_pair_for_attempt` |
| [ThresholdPointRecovery.lean](ThresholdPointRecovery.lean) | `combine_shares_recovers_secret_smul` | Lagrange-combining each node's `f.eval i • R` contribution reconstructs `f.eval 0 • R` — the secret applied to `R` — for any valid threshold-sized subset. One proof for three "Lagrange interpolation in the exponent" Rust functions over three different `R`. | PRE's `recover`/`recover_commit`, threshold BLS signature's `recover`/`recover_signature`, and PET's `combine_pet_check_shares`, in `crates/crypto/src/{jubjub,bls12_381}/{pre,sign,pet}.rs` |
| [PetMatchSoundness.lean](PetMatchSoundness.lean) | `verify_pet_match_iff_fingerprint_eq` | Given the tag's construction equation and a correctly recovered `combined_check`, the PET match check succeeds iff the claimed owner's fingerprint equals the audited target's — never otherwise, since scalar multiplication over a field commutes. | `Pet::verify_pet_match`, `crates/crypto/src/{jubjub,bls12_381}/pet.rs` |
| [PrimeOrderCommitment.lean](PrimeOrderCommitment.lean) | `commit_mapAdd` / `commit_mapScale` | `PolynomialCommitment.lean`'s abstract `mapAdd`/`mapScale` hypotheses, discharged generically: for `commit G a := a.val • G` with `G` of additive order `p` in any `AddCommGroup`, `commit` is additive and `commit G (a * r) = r.val • commit G a`. Holds for any prime-order cyclic group, so one proof covers both backends — no per-curve work needed. | Both backends' `dkg.rs` evaluate polynomials over `G : M` with scalars in `ZMod p`, `p` the curve's (prime) group order |
| [PrimeOrderCommitment.lean](PrimeOrderCommitment.lean) | `commit_injective` | `PolynomialCommitment.lean`'s abstract `injective` hypothesis for `verify_share_iff`, discharged generically: if `G` has prime order `p`, `commit G` is injective on `ZMod p`, via Mathlib's `nsmul_injOn_Iio_addOrderOf`. | Both backends' `common.rs::verify_share`'s soundness — a forged share can't collide with the honest one |
| [ResharingTestVector.lean](ResharingTestVector.lean) | `secret_preserved` / `share_one`-`share_four` | A concrete 2-of-3 → 3-of-4 reshare (`f = 5 + 2X`, dealers `{1, 3}` with `q1 = 7 + 3X + 4X²`, `q3 = 11 + 5X + 2X²`), specializing `combined_eval_zero`/`combined_eval`: the old secret `5` is preserved, and the four new shares are `12, 29, 56, 93`. Emitted as JSON for `proofs/conformance` to check against the real reshare code. | `crates/crypto/src/jubjub/dkg.rs`'s `compute_secret_share`/`compute_aggregate_public_key`, reshare branches — see "Cross-language conformance" below |

The proofs concern the modeled loops and algebra. Connecting them to concrete
groups and fields, establishing the hypotheses for each, and verifying Rust
execution, encoding, and error handling are separate tasks. The claims do not
cover timing, secrecy, or malicious protocol participants.

Run the related Rust tests from the repository root.

```sh
cargo test --locked -p crypto --no-default-features --features bls12-381 --lib test_all_dkg_tests
cargo test --locked -p crypto --no-default-features --features jubjub --lib test_all_dkg_tests
```

## Cross-language conformance

`ResharingTestVector.lean` computes one concrete resharing example from
`ResharingReconstruction.lean`'s own proven theorems (not a parallel
reimplementation) and emits it as JSON between sentinel markers:

```sh
lake env lean --run ResharingTestVector.lean
```

`proofs/conformance` (a separate Cargo crate, workspace member) shells out to
that generator, parses the JSON, and drives the *real* `crates/crypto`
reshare code — `DKGNode::receive_commitment`/`receive_share`/
`compute_secret_share`/`compute_aggregate_public_key` — on the exact same
input coefficients, asserting its output matches the Lean-proven values. The
input coefficients and the expected outputs both come from the Lean file
alone; the Rust test hand-copies nothing. Run it from the repository root:

```sh
cargo test -p lean-conformance --no-default-features --features jubjub
```

Set `ORBIS_REQUIRE_LAKE=1` to make a missing `lake` a hard failure (for a
Lean-equipped CI job); otherwise the test skips gracefully when `lake` isn't
on `PATH`. Currently covers the Jubjub backend only — the BLS12-381 backend's
equivalent (`crates/crypto/src/bls12_381/dkg.rs`) is structurally identical
and is a natural follow-up, gated behind this crate's own `bls12-381` feature
(already forwarded, no test written yet).

## Mathlib

Pinned to the `v4.18.0` tag (matching `lean-toolchain`) via the `require` line
in `lakefile.lean`. CI fetches Mathlib's prebuilt `.olean` cache rather than
compiling it (`use-mathlib-cache: true` on the `leanprover/lean-action` step);
locally, run `lake exe cache get` after `lake update mathlib` for the same effect.

## Suggested extensions

Three follow-ups flagged earlier are now done: `FreshDkgAggregation.lean`'s
`aggregate_eval_commit` is generalized from two nodes to an arbitrary
nonempty list (`aggregate_eval_commit_list`); `PolynomialCommitment.lean`'s
abstract `mapAdd`/`mapScale`/`injective` hypotheses are discharged generically
for any prime-order cyclic group in `PrimeOrderCommitment.lean` — one proof
covers both the Jubjub and BLS12-381 backends, since both use prime-order
subgroups by construction, no per-curve arithmetic needed; and the
cross-language test vector below is built (Jubjub only so far).

1. **Remaining coordinator invariants.** `CoordinatorPhase4.lean` now covers
   `CompletePhase4`-emission (including the terminal-state guard below) and
   commitment-before-reveal. Single-use nonce and no pre-finalization share
   replacement — the two remaining items from the project plan — are now
   covered too, in `DkgSingleUseContribution.lean`: they turned out to live
   outside `state_machine.rs` as expected, split across `receive_share`/
   `receive_commitment` (both crypto backends, identical "accept once per
   sender" guard) and `DkgCommitmentStatement::proves_equivocation_with`
   (`crates/reporting/src/dkg.rs`, the self-chosen `session_nonce` that
   makes a dealer's commitment to a value single-use per attempt). Neither
   guard had an existing Rust test exercising it directly.
   **Gap found while proving `terminal_never_emits_complete_phase4` (fixed):**
   unlike every other phase-advancing branch in `transition`, the pure-`Dealer`
   completion path on `Phase2SharesDistributed` had no phase guard — a
   duplicated/replayed event for an already-`Phase4Complete` dealer would
   re-emit `CompletePhase4` and regress `next_phase` back to
   `Phase4Completing`. Confirmed reachable in practice via a concurrent repro
   test (`bin/orbis-node/src/dkg/v0/coordinator/reshare/selection.rs`'s
   `concurrent_initiate_phase1_commitments_can_double_fire_phase2_for_reshare_dealer`):
   two unsynchronized call sites into `initiate_phase1_commitments` both reach
   the reshare-dealer bypass for the same attempt. Fixed on the Rust side by
   adding the missing phase guard to `transition`'s `Phase2SharesDistributed`/
   `Dealer` arm, matching every other branch; this file's proof was
   strengthened to match. The underlying double-entry into
   `initiate_phase2_shares` (redundant share regeneration/resend) is left
   unfixed — accepted as low-risk, since the worst case is wasted work in a
   node that is departing the ring anyway.
2. **BLS12-381 cross-language conformance.** `proofs/conformance` currently
   only drives the Jubjub backend against `ResharingTestVector.lean`'s
   vector. The BLS12-381 backend's reshare path
   (`crates/crypto/src/bls12_381/dkg.rs`) is structurally identical
   (same `lagrange_at_zero`, same `compute_secret_share`/
   `compute_aggregate_public_key` shape, matching `PolynomialCommitment`
   field names) — a second test gated behind this crate's `bls12-381`
   feature (already forwarded in `Cargo.toml`, unused) should need no new
   Lean work, just a second `#[test]` function against `crypto::bls12_381`'s
   types.

Each new concept gets its own top-level file (or a hub file plus a matching
subdirectory for detail files). Keep the theorem table current, and review any
new axioms and reject unfinished proofs. Shared fixtures help detect
divergence between Rust and the model.
