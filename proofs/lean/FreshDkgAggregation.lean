import Mathlib.Algebra.Group.Defs
import Mathlib.Tactic.Abel
import PolynomialCommitment

/-!
# Fresh DKG: coefficient-wise sums of polynomials evaluate additively

Step one toward "aggregated shares agree with the aggregated public polynomial"
(`compute_secret_share` and `compute_public_polynomial` in
`crates/crypto/src/jubjub/dkg.rs`, and the BLS12-381 backend's equivalent):
Fresh DKG's aggregate public polynomial is the coefficient-wise sum of every
node's own commitment, and the aggregate secret share is the sum of every
node's own polynomial evaluated at the same index — no Lagrange weighting
(that only applies to resharing, see `LagrangeAtZero.lean`).

This proves the fact about the shared `evalLoop` from `PolynomialCommitment.lean`
(evaluating the coefficient-wise sum of two polynomials equals the sum of
evaluating them separately), then composes it with `PolynomialCommitment.eval_commit`
to get the full "aggregate commitment verifies the aggregate share" statement,
for two nodes. Generalizing from two nodes to n (by repeated pairwise
combination) is left for a follow-up.
-/

namespace FreshDkgAggregation

open PolynomialCommitment

variable {F A : Type} [Mul F] [AddCommMonoid A] [HMul A F A]
variable (distribAdd : ∀ (a b : A) (x : F), (a + b) * x = a * x + b * x)

include distribAdd

/-- Evaluating the pointwise sum of two same-length coefficient lists equals the
sum of evaluating them separately. This is what lets two nodes' committed
polynomials be added coefficient-wise and still verify against the summed
share. -/
theorem evalLoop_add (x power : F) (acc1 acc2 : A) (l1 l2 : List A) (hlen : l1.length = l2.length) :
    evalLoop x (acc1 + acc2) power (List.zipWith (· + ·) l1 l2) =
      evalLoop x acc1 power l1 + evalLoop x acc2 power l2 := by
  induction l1 generalizing acc1 acc2 power l2 with
  | nil =>
    cases l2 with
    | nil => rfl
    | cons _ _ => simp at hlen
  | cons c1 l1 ih =>
    cases l2 with
    | nil => simp at hlen
    | cons c2 l2 =>
      have hlen' : l1.length = l2.length := by simpa using hlen
      have hacc : acc1 + acc2 + (c1 + c2) * power = acc1 + c1 * power + (acc2 + c2 * power) := by
        rw [distribAdd]; abel
      simp only [List.zipWith_cons_cons, evalLoop, hacc]
      exact ih _ _ _ l2 hlen'

/-- `evalPolyAt`-headed restatement of `evalLoop_add`: evaluating the pointwise
sum of two same-length coefficient lists, with their constant terms also
summed, equals the sum of evaluating them separately. -/
theorem evalPolyAt_add (x : F) (a1 a2 : A) (l1 l2 : List A) (hlen : l1.length = l2.length) :
    evalPolyAt x (a1 + a2) (List.zipWith (· + ·) l1 l2) =
      evalPolyAt x a1 l1 + evalPolyAt x a2 l2 :=
  evalLoop_add distribAdd x x a1 a2 l1 l2 hlen

section Composition

variable {M : Type} [AddCommMonoid F] [AddCommMonoid M] [HMul M F M]
variable (distribAddF : ∀ (a b x : F), (a + b) * x = a * x + b * x)
variable (distribAddM : ∀ (p q : M) (r : F), (p + q) * r = p * r + q * r)
variable (commit : F → M)
variable (mapAdd : ∀ a b : F, commit (a + b) = commit a + commit b)
variable (mapScale : ∀ (a r : F), commit (a * r) = commit a * r)

include distribAddF distribAddM mapAdd mapScale

omit distribAdd in
/-- Two nodes' commitments, each already verifying against its own share (via
`PolynomialCommitment.eval_commit`), still verify against the pointwise-summed
commitment and the summed share — "aggregated shares agree with the aggregated
public polynomial" for Fresh DKG, for two nodes. Generalizing from two nodes to
n follows by repeated pairwise combination (`List.foldr`), left as a follow-up. -/
theorem aggregate_eval_commit (x a₀₁ a₀₂ : F) (rest1 rest2 : List F)
    (hlen : rest1.length = rest2.length) :
    evalPolyAt x (commit a₀₁ + commit a₀₂)
        (List.zipWith (· + ·) (rest1.map commit) (rest2.map commit)) =
      commit (evalPolyAt x (a₀₁ + a₀₂) (List.zipWith (· + ·) rest1 rest2)) := by
  have hlenM : (rest1.map commit).length = (rest2.map commit).length := by
    simpa using hlen
  rw [evalPolyAt_add distribAddM x (commit a₀₁) (commit a₀₂) (rest1.map commit) (rest2.map commit)
      hlenM,
    evalPolyAt_add distribAddF x a₀₁ a₀₂ rest1 rest2 hlen,
    eval_commit commit mapAdd mapScale, eval_commit commit mapAdd mapScale]
  exact (mapAdd _ _).symm

end Composition

end FreshDkgAggregation
