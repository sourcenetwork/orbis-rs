import Mathlib.Algebra.Polynomial.Eval.Defs
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

/-!
# Refresh: zero-constant-term deltas preserve the secret

Models `DkgMode.Refresh` in `crates/crypto/src/trait/dkg.rs`: "Rotate shares
while keeping the same secret. Each node contributes a polynomial with a
zero constant term so the aggregate delta is zero at x = 0. The output of
`compute_secret_share` is an additive delta — the node layer adds it to the
existing share."

This proves that headline claim: if every node's delta polynomial has `0` as
its constant term, their sum does too, so adding the aggregate delta to the
existing secret share leaves the secret unchanged.

The companion public-key-side fact below needs `commit` to distribute over
an arbitrary `Finset` sum, not just a pairwise one like
`FreshDkgAggregation.lean`'s `aggregate_eval_commit` — via `Finset.sum_induction`,
a ready-made combinator for exactly "a pointwise-zero property survives
summing," rather than a hand-rolled induction.
-/

namespace RefreshPreservesSecret

open Polynomial

variable {F : Type*} [Field F] {ι : Type*}

/-- Summing zero-constant-term delta polynomials gives another zero-constant-term
polynomial: the aggregate delta evaluates to `0` at `0`, same as each
contribution. -/
theorem aggregate_eval_zero (s : Finset ι) (deltas : ι → F[X])
    (hzero : ∀ i ∈ s, (deltas i).eval 0 = 0) :
    (∑ i ∈ s, deltas i).eval 0 = 0 := by
  rw [Polynomial.eval_finset_sum]
  exact Finset.sum_eq_zero hzero

section PublicKey

variable {M : Type} [AddCommMonoid M]
variable (commit : F → M)
variable (mapAdd : ∀ a b : F, commit (a + b) = commit a + commit b)
variable (mapZero : commit 0 = 0)

include mapAdd mapZero

/-- Companion fact for the aggregate public key: since each node's delta
commitment has identity constant term
(`PolynomialCommitment::constant_term_is_identity` in
`crates/crypto/src/trait/dkg.rs`), and committing is additive and maps `0`
to the group identity, the summed commitment's constant term is the
identity too. -/
theorem aggregate_commit_zero (s : Finset ι) (a : ι → F)
    (hzero : ∀ i ∈ s, commit (a i) = 0) :
    commit (∑ i ∈ s, a i) = 0 :=
  Finset.sum_induction a (fun c => commit c = 0)
    (fun x y hx hy => by simp [mapAdd, hx, hy]) mapZero hzero

end PublicKey

end RefreshPreservesSecret
