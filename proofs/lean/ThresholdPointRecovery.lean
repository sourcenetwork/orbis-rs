import Mathlib.LinearAlgebra.Lagrange
import LagrangeAtZero

/-!
# Threshold recovery: Lagrange interpolation in the exponent

Three Rust `recover`/`combine` functions share one algebraic core, each
"Lagrange interpolation in the exponent" (the BLS backend's own phrase) over
a different point `R`, all three accumulating the same numerator/denominator
running products before a single final division — the computation strategy
`LagrangeAtZero.coeff` already identifies with Mathlib's `Lagrange.basis`:

* PRE's `ThresholdDealer::recover`/`recover_commit`
  (`crates/crypto/src/{jubjub,bls12_381}/pre.rs`): `R = xG + rG` (the
  encryption commitment point), each node's contribution `ski * R`.
* Threshold BLS signature recovery, `ThresholdSigner::recover`/
  `recover_signature` (`crates/crypto/src/bls12_381/sign.rs`): `R = H(pk ||
  msg)`, each node's contribution `ski * R` (its BLS signature share).
* PET's `Pet::combine_pet_check_shares`
  (`crates/crypto/src/{jubjub,bls12_381}/pet.rs`): `R = tag.ephemeral_point`,
  each node's contribution `share_i * R` (its partial PET check).

In every case, `ski`/`share_i` is this node's DKG secret share of some
polynomial `f` (the main ring key, or the PET checking key), so each
contribution is `f.eval i • R`. Lagrange-combining these contributions with
the same weights `LagrangeAtZero.coeff` already proves correct for
reconstructing `f.eval 0` from plain scalar shares reconstructs `f.eval 0 •
R` instead — the secret applied to `R`, which is exactly what each Rust
function's final loop computes and what its doc comment claims it recovers
(`sk*(xG+rG)`, `sk*H(msg)`, `pet_sk*R`).

Property proved: `combine_shares_recovers_secret_smul` — a direct corollary
of `LagrangeAtZero.eval_zero_eq_sum`, pushed through scalar multiplication's
module-compatibility (`smul_smul`, `Finset.sum_smul`) rather than reproving
interpolation theory again from scratch.
-/

namespace ThresholdPointRecovery

open Polynomial

variable {F : Type*} [Field F] {ι : Type*} [DecidableEq ι]
variable {M : Type*} [AddCommMonoid M] [Module F M]

/-- Lagrange-combining each node's `f.eval (v i) • R` contribution (its
secret share of `f`, applied to a shared point `R` via scalar
multiplication) reconstructs `f.eval 0 • R` — the secret `f(0)` applied to
`R` — for any valid threshold-sized subset `s`. -/
theorem combine_shares_recovers_secret_smul
    (s : Finset ι) (v : ι → F) (f : F[X]) (R : M)
    (hv : Set.InjOn v s) (hdeg : f.degree < s.card) :
    ∑ i ∈ s, LagrangeAtZero.coeff s v i • (f.eval (v i) • R) = f.eval 0 • R := by
  simp_rw [smul_smul]
  rw [← Finset.sum_smul, LagrangeAtZero.eval_zero_eq_sum s v f hv hdeg]
  refine congrArg (· • R) (Finset.sum_congr rfl fun i _ => ?_)
  ring

end ThresholdPointRecovery
