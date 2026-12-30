import ResharingReconstruction

/-!
# A concrete 2-of-3 → 3-of-4 resharing example

The cross-language test vector for the "cross-language test vectors" item in
`README.md`'s suggested extensions: one fixed reshare, computed here from
`ResharingReconstruction.lean`'s own theorems (not a parallel reimplementation),
with the resulting numbers checked against `crates/crypto`'s real reshare code
by `proofs/conformance`.

Old committee: 3 nodes, threshold 2, secret polynomial `f = 5 + 2X` (so the old
secret is `f.eval 0 = 5`, and dealer `i`'s old share is `f.eval i`). Reshare to
a new committee of 4 nodes, threshold 3, with dealers `{1, 3}` selected (meets
the old threshold of 2). Each selected dealer's new polynomial carries its own
*unweighted* old share as its constant term, per `DkgMode.Reshare`'s doc
comment in `crates/crypto/src/trait/dkg.rs`:

* `q1 = 7 + 3X + 4X²` — `q1.eval 0 = 7 = f.eval 1`, dealer 1's old share.
* `q3 = 11 + 5X + 2X²` — `q3.eval 0 = 11 = f.eval 3`, dealer 3's old share.

The Lagrange-at-zero weights for `{1, 3}` are `3/2` (dealer 1) and `-1/2`
(dealer 3) (`lagrange_at_zero` in `crates/crypto/src/jubjub/dkg.rs`). Combining
`q1`/`q3` with these weights gives `Q = 5 + 2X + 5X²`:

* `Q.eval 0 = 5` — the old secret, preserved (`combined_eval_zero`).
* `Q.eval x` for the new committee's indices `1..4` — the new shares, each
  the Lagrange-weighted combination of what dealers 1 and 3 send a receiver
  at its own new index (`combined_eval`, matching `compute_secret_share`'s
  reshare-receiver branch): `12, 29, 56, 93`.
-/

namespace ResharingTestVector

open Polynomial ResharingReconstruction

/-- The old committee's secret polynomial: old secret `5`, old threshold 2. -/
noncomputable def f : Polynomial ℚ := C 5 + C 2 * X

/-- Dealer 1's reshare-polynomial coefficients, lowest degree first — shared by
`q1` below and the JSON contract's `q1_coeffs`, so changing one changes the
other: a change here changes `q1`, hence changes what every theorem mentioning
`q1` must prove, and `proofs/conformance`'s Rust test reads this same tuple
verbatim (never a separately hand-typed copy). -/
def q1Coeffs : ℕ × ℕ × ℕ := (7, 3, 4)

/-- Dealer 3's reshare-polynomial coefficients, lowest degree first — see
`q1Coeffs`. -/
def q3Coeffs : ℕ × ℕ × ℕ := (11, 5, 2)

/-- Dealer 1's reshare polynomial: constant term `7 = f.eval 1`. -/
noncomputable def q1 : Polynomial ℚ :=
  C (q1Coeffs.1 : ℚ) + C (q1Coeffs.2.1 : ℚ) * X + C (q1Coeffs.2.2 : ℚ) * X ^ 2

/-- Dealer 3's reshare polynomial: constant term `11 = f.eval 3`. -/
noncomputable def q3 : Polynomial ℚ :=
  C (q3Coeffs.1 : ℚ) + C (q3Coeffs.2.1 : ℚ) * X + C (q3Coeffs.2.2 : ℚ) * X ^ 2

/-- The selected dealers' old-committee indices, doubling as their evaluation
points (an old dealer's id is its own evaluation point in the old sharing). -/
def v : ℕ → ℚ := fun i => (i : ℚ)

/-- Dealer `i`'s reshare polynomial, for `i` outside `{1, 3}` arbitrary
(irrelevant by `combined_congr`, since only `q 1`/`q 3` are ever read). -/
noncomputable def q : ℕ → Polynomial ℚ := fun i => if i = 1 then q1 else q3

theorem hv : Set.InjOn v ({1, 3} : Finset ℕ) := (Nat.cast_injective (R := ℚ)).injOn

theorem hdeg : f.degree < ({1, 3} : Finset ℕ).card := by
  have h : f.degree ≤ 1 := by unfold f; compute_degree
  have hcard : ({1, 3} : Finset ℕ).card = 2 := by decide
  rw [hcard]
  calc f.degree ≤ (1 : ℕ) := h
    _ < (2 : ℕ) := by norm_num

theorem hq : ∀ i ∈ ({1, 3} : Finset ℕ), (q i).eval 0 = f.eval (v i) := by
  intro i hi
  fin_cases hi <;> unfold q v f q1 q3 q1Coeffs q3Coeffs <;> norm_num

/-- `combined_eval_zero`, specialized: resharing preserves the old secret `5`. -/
theorem secret_preserved : (combined ({1, 3} : Finset ℕ) v q).eval 0 = 5 := by
  rw [combined_eval_zero ({1, 3} : Finset ℕ) v f q hv hdeg hq]
  unfold f
  norm_num

theorem coeff_one : LagrangeAtZero.coeff ({1, 3} : Finset ℕ) v 1 = 3 / 2 := by
  unfold LagrangeAtZero.coeff v
  have herase : ({1, 3} : Finset ℕ).erase 1 = {3} := by decide
  rw [herase, Finset.prod_singleton]
  norm_num

theorem coeff_three : LagrangeAtZero.coeff ({1, 3} : Finset ℕ) v 3 = -(1 / 2) := by
  unfold LagrangeAtZero.coeff v
  have herase : ({1, 3} : Finset ℕ).erase 3 = {1} := by decide
  rw [herase, Finset.prod_singleton]
  norm_num

/-- `combined_eval`, specialized: a receiver's new share at `x` is the
Lagrange-weighted combination of what each selected dealer sends it at `x`. -/
theorem share_at (x : ℚ) :
    (combined ({1, 3} : Finset ℕ) v q).eval x = (3 / 2) * q1.eval x + (-(1 / 2)) * q3.eval x := by
  rw [combined_eval ({1, 3} : Finset ℕ) v q x, Finset.sum_pair (by decide : (1 : ℕ) ≠ 3),
    coeff_one, coeff_three]
  simp [q]

/-- New receiver 1's share. -/
theorem share_one : (combined ({1, 3} : Finset ℕ) v q).eval 1 = 12 := by
  rw [share_at]; unfold q1 q3 q1Coeffs q3Coeffs; norm_num

/-- New receiver 2's share. -/
theorem share_two : (combined ({1, 3} : Finset ℕ) v q).eval 2 = 29 := by
  rw [share_at]; unfold q1 q3 q1Coeffs q3Coeffs; norm_num

/-- New receiver 3's share. -/
theorem share_three : (combined ({1, 3} : Finset ℕ) v q).eval 3 = 56 := by
  rw [share_at]; unfold q1 q3 q1Coeffs q3Coeffs; norm_num

/-- New receiver 4's share. -/
theorem share_four : (combined ({1, 3} : Finset ℕ) v q).eval 4 = 93 := by
  rw [share_at]; unfold q1 q3 q1Coeffs q3Coeffs; norm_num

/-!
## Generator

Emits the whole vector as JSON between two sentinel lines, for
`proofs/conformance`'s `tests/lean_conformance.rs` to extract: the input
coefficients (`q1Coeffs`/`q3Coeffs` above, the same tuples `q1`/`q3` are built
from — not a separately hand-typed copy) and the Lagrange weights'
selected-dealer set, so the Rust side builds its scenario from this file
alone with no separately hand-copied numbers, plus the proven outputs
(`old_secret`, `share_1`-`share_4`). The outputs are not computed by this `IO`
action — `secret_preserved`/`share_one`-`share_four` above are, and this only
restates their already-checked conclusions as text, so a wrong output literal
here would first have to survive `lake build -R` as a false theorem.
-/

def tripleCsv (t : ℕ × ℕ × ℕ) : String :=
  toString t.1 ++ "," ++ toString t.2.1 ++ "," ++ toString t.2.2

def contract : List String :=
  [ "old_threshold=2"
  , "old_total=3"
  , "new_threshold=3"
  , "new_total=4"
  , "selected_dealers=1,3"
  , "q1_coeffs=" ++ tripleCsv q1Coeffs
  , "q3_coeffs=" ++ tripleCsv q3Coeffs
  , "old_secret=5"
  , "share_1=12"
  , "share_2=29"
  , "share_3=56"
  , "share_4=93" ]

def beginMarker : String := "---BEGIN ORBIS LEAN RESHARE VECTOR JSON---"
def endMarker : String := "---END ORBIS LEAN RESHARE VECTOR JSON---"

def jsonString (s : String) : String := "\"" ++ s ++ "\""

def jsonArray (xs : List String) : String :=
  "[" ++ String.intercalate "," xs ++ "]"

def contractJson : String :=
  "{" ++ jsonString "generated_by" ++ ":" ++ jsonString "proofs/lean/ResharingTestVector.lean" ++ ","
      ++ jsonString "values" ++ ":" ++ jsonArray (contract.map jsonString) ++ "}"

def emit : IO Unit := do
  IO.println beginMarker
  IO.println contractJson
  IO.println endMarker

end ResharingTestVector

def main : IO Unit := ResharingTestVector.emit
