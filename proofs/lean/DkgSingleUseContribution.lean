/-!
# Single-use nonce and no pre-finalization contribution replacement

Models two related guards, grounded in `crates/crypto/src/{jubjub,bls12_381}/dkg.rs`
and `crates/reporting/src/dkg.rs`, both aimed at the same goal: a sender only
ever gets to commit to one value per session, before the ceremony finalizes.

1. **No pre-finalization replacement.** `receive_share`/`receive_commitment`
   (byte-identical structure in both backends) check `received_shares`/
   `received_commitments` for an existing entry from `from_id` before ever
   inserting; a second delivery from the same sender is always rejected
   (`"Duplicate share from node {id}"`/`"Duplicate commitment from node {id}"`),
   regardless of what value it carries. Modeled generically below as
   `AcceptOnce`, since the guard's shape (contains-check, then insert-or-reject)
   is identical for both `ShareValue` and `PolynomialCommitment`, across both
   backends — one proof covers all four call sites. A comment at
   `bls12_381/dkg.rs:334-336` (mirrored in the Jubjub backend) confirms shares
   need no separate nonce-replay check precisely because this guard already
   rejects any second share from a sender before one could matter.
2. **Single-use nonce.** `DkgCommitmentStatement::proves_equivocation_with`
   (`crates/reporting/src/dkg.rs:78-83`) treats two signed commitments from
   the same dealer, for the same attempt, under the same self-chosen
   `session_nonce`, with different bytes, as proof of equivocation — this is
   the mechanism `commitment_audit.rs`'s `handle_commitment_audit_message`
   actually calls, via `find_conflicting_commitment_pair_for_attempt`. The
   field's own doc comment promises: "an honest retry has a different
   attempt ID and uses a fresh nonce, so it cannot be framed as
   equivocation" — formalized below as `honest_retry_is_not_equivocation`.

Properties proved:

1. `first_contribution_wins`: folding any sequence of candidate
   contributions from one sender through the accept-once guard, starting
   empty, leaves the slot holding exactly the first candidate — every later
   one is rejected and changes nothing. This is "no pre-finalization
   replacement": the accepted value is fixed the moment it is first
   accepted, for the rest of the session.
2. `provesEquivocationWith` is symmetric (`provesEquivocationWith_symm`) and
   irreflexive (`provesEquivocationWith_irrefl`): checking the pair in
   either order gives the same answer, and a statement is never equivocation
   evidence against an identical copy of itself — an honest resend of the
   exact same commitment can never be mistaken for equivocation.
3. `honest_retry_is_not_equivocation`: two statements that differ in
   `attemptId` or `nonce` can never be flagged as equivocation, matching
   the Rust doc comment's guarantee word for word.

No existing Rust test exercises `receive_share`/`receive_commitment`'s
duplicate-sender rejection directly, nor `proves_equivocation_with` as a
standalone function (only wire round-trip tests touch it) — these invariants
were flagged as unverified on the Rust side when first located.
-/

namespace DkgSingleUseContribution

variable {α : Type}

/-- A per-sender accept-once slot: `none` while empty, `some v` once a value
has been accepted. Mirrors `received_shares`/`received_commitments`'s
per-sender `HashMap` entry in both crypto backends. -/
abbrev Slot (α : Type) := Option α

/-- One delivery attempt against the slot. `receive_share`/
`receive_commitment` return `Err(...)` and change nothing once the slot is
already occupied; otherwise they accept the candidate and insert it. -/
def step (slot : Slot α) (candidate : α) : Slot α :=
  match slot with
  | some v => some v
  | none => some candidate

/-- Once a value has been accepted, folding any further sequence of
candidates through `step` leaves it untouched. -/
theorem step_preserves_accepted (v : α) (candidates : List α) :
    candidates.foldl step (some v) = some v := by
  induction candidates with
  | nil => rfl
  | cons hd tl ih => simpa [step] using ih

/-- No pre-finalization replacement: whatever sequence of contributions a
sender sends, the slot ends up holding exactly the first one (or `none` if
the sender never sent anything) — every later contribution, honest or not,
and however it differs from the first, is rejected outright and never
overwrites it. -/
theorem first_contribution_wins (candidates : List α) :
    candidates.foldl step none = candidates.head? := by
  cases candidates with
  | nil => rfl
  | cons hd tl => simpa [step] using step_preserves_accepted hd tl

variable {AttemptId NodeId Nonce Bytes : Type}

/-- The fields of `DkgCommitmentStatement` that `proves_equivocation_with`
actually inspects. -/
structure Statement (AttemptId NodeId Nonce Bytes : Type) where
  attemptId : AttemptId
  nonce : Nonce
  fromNodeId : NodeId
  commitment : Bytes

/-- `DkgCommitmentStatement::proves_equivocation_with`: same attempt, same
self-chosen nonce, same dealer, but different committed bytes. -/
def provesEquivocationWith (a b : Statement AttemptId NodeId Nonce Bytes) : Prop :=
  a.attemptId = b.attemptId ∧ a.nonce = b.nonce ∧
    a.fromNodeId = b.fromNodeId ∧ a.commitment ≠ b.commitment

/-- Equivocation doesn't depend on which of the two statements is "ours"
and which is the revealed one — `commitment_audit.rs` always calls
`commitments_prove_equivocation(ours, reveal)` in that fixed order, but the
property itself is symmetric in the pair. -/
theorem provesEquivocationWith_symm {a b : Statement AttemptId NodeId Nonce Bytes} :
    provesEquivocationWith a b → provesEquivocationWith b a := by
  rintro ⟨hAttempt, hNonce, hNode, hCommit⟩
  exact ⟨hAttempt.symm, hNonce.symm, hNode.symm, fun h => hCommit h.symm⟩

/-- A statement is never equivocation evidence against an identical copy of
itself: honestly resending the exact same commitment can never be framed as
equivocation. -/
theorem provesEquivocationWith_irrefl (a : Statement AttemptId NodeId Nonce Bytes) :
    ¬ provesEquivocationWith a a := fun h => h.2.2.2 rfl

/-- Formalizes the Rust doc comment's exact promise: "an honest retry has a
different attempt ID and uses a fresh nonce, so it cannot be framed as
equivocation." -/
theorem honest_retry_is_not_equivocation {a b : Statement AttemptId NodeId Nonce Bytes}
    (h : a.attemptId ≠ b.attemptId ∨ a.nonce ≠ b.nonce) :
    ¬ provesEquivocationWith a b := by
  rintro ⟨hAttempt, hNonce, _, _⟩
  rcases h with h | h
  · exact h hAttempt
  · exact h hNonce

end DkgSingleUseContribution
