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

The companion public-key-side fact — summing commitments whose constant term
commits to the group identity still commits to the identity (validated by
`PolynomialCommitment::constant_term_is_identity`) — needs `commit` to
distribute over an arbitrary `Finset` sum, not just a pairwise one like
`FreshDkgAggregation.lean`'s `aggregate_eval_commit`. Left as a follow-up.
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

end RefreshPreservesSecret
