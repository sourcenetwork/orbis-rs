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
for two nodes (`aggregate_eval_commit`), then for an arbitrary nonempty list of
nodes by repeated pairwise combination (`aggregate_eval_commit_list`).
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
public polynomial" for Fresh DKG, for two nodes. `aggregate_eval_commit_list`
below generalizes this to n nodes by repeated pairwise combination. -/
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

omit distribAdd distribAddF distribAddM in
/-- Pairwise combination of two nodes' polynomials (each a constant term
plus its remaining coefficients) — the operation `aggregate_eval_commit`
above combines exactly once, generalized to n nodes below by folding it
repeatedly. -/
def combine (p q : F × List F) : F × List F :=
  (p.1 + q.1, List.zipWith (· + ·) p.2 q.2)

omit distribAdd distribAddF distribAddM in
/-- Coefficient-wise sum of a nonempty list of nodes' polynomials (`p`, the
list's head, plus `ps`, the rest), by folding `combine` — "repeated
pairwise combination," generalizing `aggregate_eval_commit` to n nodes. `p`
seeds the fold, so no additive identity on `F` is required. -/
def sumPolys (p : F × List F) (ps : List (F × List F)) : F × List F :=
  ps.foldl combine p

omit distribAdd distribAddF distribAddM mapScale [Mul F] [HMul M F M] in
/-- `commit` and coefficient-wise `List.zipWith (· + ·)` commute. -/
theorem map_commit_zipWith (l1 l2 : List F) :
    List.zipWith (· + ·) (l1.map commit) (l2.map commit) =
      (List.zipWith (· + ·) l1 l2).map commit := by
  induction l1 generalizing l2 with
  | nil => cases l2 <;> rfl
  | cons c1 rest1 ih =>
    cases l2 with
    | nil => rfl
    | cons c2 rest2 => simp [List.zipWith_cons_cons, mapAdd, ih]

omit distribAdd distribAddF distribAddM in
/-- The point-side step of `combine`: fold in one more node by committing
its own constant term and coefficients, then summing the resulting points
into an already-committed-and-summed accumulator. -/
def combineCommit (acc : M × List M) (q : F × List F) : M × List M :=
  (acc.1 + commit q.1, List.zipWith (· + ·) acc.2 (q.2.map commit))

omit distribAdd distribAddF distribAddM in
/-- The same fold as `sumPolys`, but via `combineCommit` — "the aggregate
public polynomial built from each node's own commitment broadcast," for n
nodes. -/
def sumCommittedPolys (p : F × List F) (ps : List (F × List F)) : M × List M :=
  ps.foldl (combineCommit commit) (commit p.1, p.2.map commit)

omit distribAdd distribAddF distribAddM mapScale [Mul F] [HMul M F M] in
/-- `combineCommit`'s result, when its accumulator is already `commit`'s
image of some polynomial, is `commit`'s image of `combine`'s result —
the single-step case `sumCommittedPolys_eq` below folds over the whole list. -/
theorem combineCommit_eq (p q : F × List F) :
    combineCommit commit (commit p.1, p.2.map commit) q =
      (commit (combine p q).1, (combine p q).2.map commit) := by
  simp only [combineCommit, combine]
  rw [mapAdd, map_commit_zipWith commit mapAdd]

omit distribAdd distribAddF distribAddM mapScale [Mul F] [HMul M F M] in
/-- `commit` commutes with the n-node fold: committing each node first and
summing the resulting points agrees with summing the raw polynomials and
committing once at the end. -/
theorem sumCommittedPolys_eq (p : F × List F) (ps : List (F × List F)) :
    sumCommittedPolys commit p ps = (commit (sumPolys p ps).1, (sumPolys p ps).2.map commit) := by
  induction ps generalizing p with
  | nil => rfl
  | cons q ps ih =>
    show ps.foldl (combineCommit commit) (combineCommit commit (commit p.1, p.2.map commit) q) = _
    rw [combineCommit_eq commit mapAdd]
    exact ih (combine p q)

omit distribAdd distribAddF distribAddM in
/-- Two nodes' commitments generalize to n: each already verifying against
its own share, the pointwise sum of all n nodes' commitments still verifies
against the pointwise-summed commitment and the summed share.
`aggregate_eval_commit` above is the `ps = [q]` case — this is the n-node
generalization the project plan called for, by folding rather than a fresh
induction, since `commit` distributing over the fold
(`sumCommittedPolys_eq`) reduces the whole statement to one application of
`PolynomialCommitment.eval_commit` at the already-aggregated polynomial. -/
theorem aggregate_eval_commit_list (x : F) (p : F × List F) (ps : List (F × List F)) :
    evalPolyAt x (sumCommittedPolys commit p ps).1 (sumCommittedPolys commit p ps).2 =
      commit (evalPolyAt x (sumPolys p ps).1 (sumPolys p ps).2) := by
  rw [sumCommittedPolys_eq commit mapAdd]
  exact eval_commit commit mapAdd mapScale x _ _

end Composition

end FreshDkgAggregation
