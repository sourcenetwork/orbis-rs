import Mathlib.LinearAlgebra.Lagrange

/-!
# Lagrange reconstruction at zero

Models `lagrange_at_zero` in `crates/crypto/src/jubjub/dkg.rs` (and the BLS12-381
backend's equivalent) and the reconstruction property it exists to provide: any
valid threshold-sized subset of shares reconstructs the same secret `f(0)`, for a
secret-sharing polynomial `f` of degree below the threshold.

This connects that Rust formula to Mathlib's `Lagrange.basis`/`Lagrange.interpolate`
API rather than reproving interpolation theory from scratch.
-/

namespace LagrangeAtZero

open Polynomial

variable {F : Type*} [Field F] {ι : Type*} [DecidableEq ι]

/-- The Lagrange basis coefficient at `x = 0` for participant `i` within the finite
index set `s`, given a map `v` from indices to their field-element evaluation points:
`λᵢ(0) = ∏_{j ∈ s, j ≠ i} (0 - v j) / (v i - v j)`.

Matches `lagrange_at_zero` in `crates/crypto/src/jubjub/dkg.rs`, which accumulates
the numerator and denominator as two separate running products before dividing once
at the end: the same value as this single running product of per-term quotients,
by elementary field algebra (dividing a product of quotients term-by-term equals
dividing the two products), asserted here in prose rather than as a separate
lemma. `coeff_eq_basis_eval_zero` below proves something else: that this `coeff`
equals Mathlib's own Lagrange basis polynomial evaluated at zero, letting
`eval_zero_eq_sum` reuse Mathlib's interpolation theorem instead of reproving it. -/
noncomputable def coeff (s : Finset ι) (v : ι → F) (i : ι) : F :=
  ∏ j ∈ s.erase i, (0 - v j) / (v i - v j)

/-- `coeff` is exactly Mathlib's Lagrange basis polynomial evaluated at zero. -/
theorem coeff_eq_basis_eval_zero (s : Finset ι) (v : ι → F) (i : ι) :
    coeff s v i = (Lagrange.basis s v i).eval 0 := by
  unfold coeff
  rw [Lagrange.basis, Polynomial.eval_prod]
  refine Finset.prod_congr rfl fun j _ => ?_
  simp only [Lagrange.basisDivisor, Polynomial.eval_mul, Polynomial.eval_C, Polynomial.eval_sub,
    Polynomial.eval_X]
  ring

/-- Reconstruction: for any polynomial `f` of degree below the size of the index set
`s`, and any evaluation map `v` injective on `s`, the shares `f (v i)` for `i ∈ s`,
combined with these Lagrange coefficients, recover `f 0` — regardless of which valid
threshold-sized subset `s` is. This is the mathematical content behind "any valid
threshold-sized subset reconstructs the same secret." -/
theorem eval_zero_eq_sum (s : Finset ι) (v : ι → F) (f : F[X])
    (hv : Set.InjOn v s) (hdeg : f.degree < s.card) :
    f.eval 0 = ∑ i ∈ s, f.eval (v i) * coeff s v i := by
  conv_lhs => rw [Lagrange.eq_interpolate hv hdeg]
  rw [Lagrange.interpolate_apply, Polynomial.eval_finset_sum]
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [Polynomial.eval_mul, Polynomial.eval_C, ← coeff_eq_basis_eval_zero]

end LagrangeAtZero
