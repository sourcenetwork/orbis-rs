import LagrangeAtZero

/-!
# Resharing preserves the secret: Q(0) = f(0)

Models the reshare branches of `compute_secret_share` and
`compute_aggregate_public_key` in `crates/crypto/src/jubjub/dkg.rs` (and the
BLS12-381 backend's equivalent), which combine selected dealers' resharing
polynomials with `lagrange_at_zero` weights. Per `DkgMode.Reshare`'s doc
comment in `crates/crypto/src/trait/dkg.rs`, each old dealer's new polynomial
has its own *unweighted* old share as its constant term: `(q i).eval 0 = f.eval (v i)`
for an old polynomial `f`. The Lagrange-weighted combination of selected
dealers' new polynomials, `Q := Σ i ∈ s, C (coeff s v i) * q i`, then
reconstructs the same secret: `Q.eval 0 = f.eval 0`.

This is property 1 of the 4 resharing-correctness properties from the project
plan (secret preservation). The other three — `Q.degree` respects the new
threshold, every receiver's new share matches `Q` at its new ID, and
contributions from unselected dealers have no effect — are separate
follow-ups.
-/

namespace ResharingReconstruction

open Polynomial LagrangeAtZero

variable {F : Type*} [Field F] {ι : Type*} [DecidableEq ι]

/-- The resharing polynomial: selected dealers' new polynomials, combined with
Lagrange-at-zero weights for the selected subset. -/
noncomputable def combined (s : Finset ι) (v : ι → F) (q : ι → F[X]) : F[X] :=
  ∑ i ∈ s, C (coeff s v i) * q i

/-- Resharing preserves the secret: if every selected dealer's new polynomial
has the old secret's share at that dealer as its own constant term, the
Lagrange-weighted combination reconstructs the old secret exactly. -/
theorem combined_eval_zero (s : Finset ι) (v : ι → F) (f : F[X]) (q : ι → F[X])
    (hv : Set.InjOn v s) (hdeg : f.degree < s.card)
    (hq : ∀ i ∈ s, (q i).eval 0 = f.eval (v i)) :
    (combined s v q).eval 0 = f.eval 0 := by
  unfold combined
  rw [Polynomial.eval_finset_sum, eval_zero_eq_sum s v f hv hdeg]
  refine Finset.sum_congr rfl fun i hi => ?_
  rw [Polynomial.eval_mul, Polynomial.eval_C, hq i hi]
  ring

end ResharingReconstruction
