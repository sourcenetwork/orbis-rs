import Mathlib.GroupTheory.OrderOfElement
import Mathlib.Data.ZMod.Basic

/-!
# Discharging `PolynomialCommitment`'s abstract hypotheses for a prime-order curve

`PolynomialCommitment.lean` proves its theorems for an abstract `commit : F → M`
satisfying `mapAdd`, `mapScale` and, for `verify_share_iff`, `injective` —
tracked since then as a Phase 1 follow-up ("track per-backend discharge of
mapAdd/mapScale/injective"), since each real backend's actual `commit`
function needs these checked, not just assumed.

This file discharges all three *generically*, for any prime-order cyclic
group, which covers both Jubjub and BLS12-381 at once: both curves' relevant
subgroups have prime order `r` matching their scalar field `Fr` (modeled
here as `ZMod r`) by construction — the curve is chosen with a prime-order
subgroup specifically so this holds, a standard elliptic-curve-cryptography
fact, not something that needs re-deriving per curve. `commit G a := a.val •
G` models "multiply the generator `G` by the scalar `a`'s representative in
`[0, r)`", exactly how a real implementation computes scalar multiplication.
`mapScale`/`mapAdd` are written here with `•` (the natural-number scalar
action already available on any `AddCommGroup`) rather than
`PolynomialCommitment.lean`'s abstract `HMul M F M` `*` notation; a concrete
curve backend's own `Point * Scalar` implementation is exactly this action
reindexed through `ZMod.val`, so the correspondence is direct: `commit a * r`
there is `r.val • commit G a` here.

Properties proved:
1. `commit_mapAdd` / `commit_mapScale`: `commit` is additive and
   scale-compatible — these need nothing curve-specific, they hold for any
   `AddCommGroup` and any choice of `G`.
2. `commit_injective`: injective whenever `G` has prime order `p` matching
   the scalar field `ZMod p` — the one property that genuinely depends on
   the subgroup having prime order, via Mathlib's `nsmul_injOn_Iio_addOrderOf`.
-/

namespace PrimeOrderCommitment

variable {M : Type*} [AddCommGroup M] {p : ℕ} [NeZero p]

/-- `commit`'s natural model for a prime-order generator: multiply `G` by
the scalar's representative in `[0, p)`. -/
def commit (G : M) (a : ZMod p) : M := a.val • G

/-- `mapAdd`: holds for any `AddCommGroup`, given only that `G`'s additive
order is `p` (so that `nsmul` by any representative only depends on it
modulo `p`, matching `ZMod p`'s own wraparound addition). -/
theorem commit_mapAdd (G : M) (hG : addOrderOf G = p) (a b : ZMod p) :
    commit G (a + b) = commit G a + commit G b := by
  have hmod : ∀ n : ℕ, (n % p) • G = n • G := fun n => hG ▸ mod_addOrderOf_nsmul G n
  unfold commit
  rw [ZMod.val_add, hmod, add_nsmul]

omit [NeZero p] in
/-- `mapScale`, written with `•` — see the module doc for the
correspondence with `PolynomialCommitment.lean`'s `HMul`-based `mapScale`. -/
theorem commit_mapScale (G : M) (hG : addOrderOf G = p) (a r : ZMod p) :
    commit G (a * r) = r.val • commit G a := by
  have hmod : ∀ n : ℕ, (n % p) • G = n • G := fun n => hG ▸ mod_addOrderOf_nsmul G n
  unfold commit
  rw [ZMod.val_mul, hmod, mul_nsmul]

/-- Injective whenever `G` has prime order `p` matching the scalar field
`ZMod p` — the curve-specific property, since it fails for a generator
whose order doesn't match the field (e.g. the identity element, or a
composite-order subgroup where two distinct scalars could coincide). -/
theorem commit_injective [Fact p.Prime] (G : M) (hG : addOrderOf G = p) :
    Function.Injective (commit G : ZMod p → M) := by
  intro a b hab
  have hinj : Set.InjOn (fun n : ℕ => n • G) (Set.Iio (addOrderOf G)) :=
    nsmul_injOn_Iio_addOrderOf
  rw [hG] at hinj
  have ha : a.val ∈ Set.Iio p := ZMod.val_lt a
  have hb : b.val ∈ Set.Iio p := ZMod.val_lt b
  exact ZMod.val_injective p (hinj ha hb hab)

end PrimeOrderCommitment
