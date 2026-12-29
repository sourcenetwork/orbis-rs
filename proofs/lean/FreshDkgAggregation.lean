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

This file proves the piece of that fact that is about the shared `evalLoop`
from `PolynomialCommitment.lean`: evaluating the coefficient-wise sum of two
polynomials equals the sum of evaluating them separately. Composing this with
`PolynomialCommitment.eval_commit` to get the full "aggregate commitment
verifies the aggregate share" statement, and generalizing from two nodes to
n, is left for a follow-up file.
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

end FreshDkgAggregation
