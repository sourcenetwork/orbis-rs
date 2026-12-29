/-!
# Polynomial commitments

A standalone Lean 4 model of the nonempty, ascending coefficient loops in
`crates/crypto/src/helpers.rs` (eval_poly_at) and both backends' `dkg.rs`
(eval_polynomial). Each backend checks the resulting equality in
`common.rs` (PolynomialCommitment::verify_share). See also the Rust test
`test_polynomial_commitment_verification`.

F represents scalars and M represents group points. Write point * scalar
in the same order as Rust. The hypotheses record the exact algebraic laws
needed of commit(a) = G * a. These results concern mathematical equality.
They assume successful operations and leave decoding, timing, concrete
group implementations, and correspondence to Rust as separate obligations.
-/

namespace PolynomialCommitment

variable {F A M : Type} [Mul F] [Add A] [HMul A F A]

/-- Accumulate coefficients starting at the given power of x. -/
def evalLoop (x : F) (acc : A) (power : F) : List A → A
  | [] => acc
  | c :: cs => evalLoop x (acc + c * power) (power * x) cs

/-- Splitting out the constant coefficient rules out an empty commitment. -/
def evalPolyAt (x : F) (a₀ : A) (rest : List A) : A :=
  evalLoop x a₀ x rest

variable [Add F] [Add M] [HMul M F M]
variable (commit : F → M)
variable (mapAdd : ∀ a b : F, commit (a + b) = commit a + commit b)
variable (mapScale : ∀ a r : F, commit (a * r) = commit a * r)

include mapAdd mapScale

/-- If the accumulators correspond before an iteration, they correspond at the end. -/
theorem evalLoop_commit (x acc power : F) (cs : List F) :
    evalLoop x (commit acc) power (cs.map commit) =
      commit (evalLoop x acc power cs) := by
  induction cs generalizing acc power with
  | nil => rfl
  | cons c cs ih =>
    simp only [List.map_cons, evalLoop]
    rw [← mapScale, ← mapAdd]
    exact ih _ _

/-- Every correctly generated share satisfies the verification equation. -/
theorem eval_commit (x a₀ : F) (rest : List F) :
    evalPolyAt x (commit a₀) (rest.map commit) =
      commit (evalPolyAt x a₀ rest) :=
  evalLoop_commit commit mapAdd mapScale x a₀ x rest

/-- With injectivity, no other scalar satisfies that equation at this index. -/
theorem verify_share_iff
    (injective : ∀ a b : F, commit a = commit b → a = b)
    (x a₀ share : F) (rest : List F) :
    evalPolyAt x (commit a₀) (rest.map commit) = commit share ↔
      share = evalPolyAt x a₀ rest := by
  rw [eval_commit commit mapAdd mapScale]
  constructor
  · intro h
    exact (injective _ _ h).symm
  · intro h
    exact congrArg commit h.symm

end PolynomialCommitment
