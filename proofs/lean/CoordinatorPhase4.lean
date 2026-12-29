/-!
# Coordinator Phase 4 completion has exactly two legitimate triggers

Models `transition`, `push_phase4_if_ready`, `should_complete_phase4`, and the
relevant parts of `SessionSnapshot`/`DkgEvent`/`DkgRole`/`SessionKind` from
`bin/orbis-node/src/dkg/v0/coordinator/state_machine.rs`. `SessionKind`'s
`Fresh`/`FreshPet`/`Reshare`/`ResharePet` variants collapse to a 2-constructor
`fresh`/`reshare`, since every predicate this file touches only distinguishes
Fresh-like from Reshare-like sessions, treating a PET variant identically to
its non-PET counterpart. `Nat` subtraction is already saturating in Lean, so
`s.totalNodes - 1` needs no special handling to match Rust's
`total_nodes.saturating_sub(1)`.

Properties proved:

1. `transition` emits `DkgCommand::CompletePhase4` on some event only through
   one of its two documented paths — the general one, gated by
   `should_complete_phase4` (reshare receivers/dealer-receivers need dealer
   selection, a secret share and an aggregate public key; everyone else needs
   enough received shares plus the same two availabilities), or the
   departing-dealer-specific one (a pure `Dealer`, on `Phase2SharesDistributed`,
   gated only by not already being in a terminal phase — it never computes a
   share or key of its own, so it has nothing else to gate on).
2. Commitment-before-reveal: `transition` emits `DkgCommand::RevealCommitment`
   only once this node's own commitment-hash broadcast has completed — a node
   cannot reveal its actual polynomial commitment before committing to its
   hash of it.
3. From a terminal phase (`Phase4Completing`/`Phase4Complete`), `transition`
   never emits `CompletePhase4` again, on any event. An earlier version of
   this file found the departing-dealer path in (1) unguarded — a genuine
   Rust bug, since fixed (see `terminal_never_emits_complete_phase4` and the
   `Phase2SharesDistributed`/`Dealer` arm in `state_machine.rs`) — and this
   model now reflects that fix.
-/

namespace CoordinatorPhase4

inductive DkgRole where
  | standard | dealer | receiver | dealerReceiver
  deriving DecidableEq

inductive DkgPhase where
  | initializing | phase0CommitmentHashes | phase1Commitments
  | phase2Shares | phase4Completing | phase4Complete
  deriving DecidableEq

inductive SessionKind where
  | fresh | reshare
  deriving DecidableEq

inductive DkgEvent where
  | commitmentHashRecorded
  | commitmentRecorded
  | shareRecorded (fromNodeId : Nat)
  | reshareParticipantSetAccepted
  | phase2SharesDistributed (localNodeId : Nat)
  | readinessChanged

structure SessionSnapshot where
  kind : SessionKind
  phase : DkgPhase
  role : DkgRole
  totalNodes : Nat
  shareReceived : Nat
  reshareSelectedDealers : Prop
  secretShareAvailable : Prop
  aggregatePublicKeyAvailable : Prop
  hasPolynomial : Prop
  hashBroadcastComplete : Prop
  commitmentHashesReceived : Nat

def SessionSnapshot.phase4ExpectedShares (s : SessionSnapshot) : Nat :=
  if s.role = DkgRole.receiver then s.totalNodes else s.totalNodes - 1

def SessionSnapshot.shouldCompletePhase4 (s : SessionSnapshot) : Prop :=
  s.phase ≠ DkgPhase.phase4Completing ∧ s.phase ≠ DkgPhase.phase4Complete ∧
    (if s.kind = SessionKind.reshare ∧
        (s.role = DkgRole.receiver ∨ s.role = DkgRole.dealerReceiver) then
      s.reshareSelectedDealers ∧ s.secretShareAvailable ∧ s.aggregatePublicKeyAvailable
    else
      s.shareReceived ≥ s.phase4ExpectedShares ∧ s.secretShareAvailable ∧
        s.aggregatePublicKeyAvailable)

/-- Whether `transition` emits `CompletePhase4` on this event, from this
snapshot. -/
def emitsCompletePhase4 (s : SessionSnapshot) (e : DkgEvent) : Prop :=
  match e with
  | .shareRecorded _ | .reshareParticipantSetAccepted | .readinessChanged =>
    s.shouldCompletePhase4
  | .phase2SharesDistributed _ =>
    s.role = DkgRole.dealer ∧
      s.phase ≠ DkgPhase.phase4Completing ∧ s.phase ≠ DkgPhase.phase4Complete
  | .commitmentHashRecorded | .commitmentRecorded => False

theorem emits_complete_phase4_imp (s : SessionSnapshot) (e : DkgEvent) :
    emitsCompletePhase4 s e →
      s.shouldCompletePhase4 ∨
        (s.role = DkgRole.dealer ∧ s.phase ≠ DkgPhase.phase4Completing ∧
          s.phase ≠ DkgPhase.phase4Complete ∧ ∃ n, e = DkgEvent.phase2SharesDistributed n) := by
  cases e with
  | shareRecorded _ | reshareParticipantSetAccepted | readinessChanged =>
    exact Or.inl
  | phase2SharesDistributed n =>
    exact fun h => Or.inr ⟨h.1, h.2.1, h.2.2, n, rfl⟩
  | commitmentHashRecorded | commitmentRecorded =>
    exact False.elim

/-- Specializing `emits_complete_phase4_imp` to reshare receivers: for them,
`CompletePhase4` can only be emitted once dealer selection, a secret share,
and the aggregate public key are all available — directly matching the
original request ("prove that a reshare receiver can emit `CompletePhase4`
only after dealer selection, secret share availability and aggregate key
availability"). The second disjunct of `emits_complete_phase4_imp` cannot
apply here: a departing dealer's role is `DkgRole.dealer`, never `receiver`
or `dealerReceiver`. -/
theorem reshare_receiver_needs_all_three (s : SessionSnapshot) (e : DkgEvent)
    (hkind : s.kind = SessionKind.reshare)
    (hrole : s.role = DkgRole.receiver ∨ s.role = DkgRole.dealerReceiver)
    (h : emitsCompletePhase4 s e) :
    s.reshareSelectedDealers ∧ s.secretShareAvailable ∧ s.aggregatePublicKeyAvailable := by
  rcases emits_complete_phase4_imp s e h with hscp | ⟨hdealer, _, _, _⟩
  · unfold SessionSnapshot.shouldCompletePhase4 at hscp
    rw [if_pos ⟨hkind, hrole⟩] at hscp
    exact hscp.2.2
  · rcases hrole with hr | hr <;> rw [hdealer] at hr <;> exact absurd hr (by decide)

def SessionSnapshot.shouldRevealCommitment (s : SessionSnapshot) : Prop :=
  s.kind = SessionKind.fresh ∧ s.phase = DkgPhase.phase0CommitmentHashes ∧
    s.role ≠ DkgRole.receiver ∧ s.hasPolynomial ∧ s.hashBroadcastComplete ∧
    s.commitmentHashesReceived ≥ s.totalNodes - 1

/-- Whether `transition` emits `RevealCommitment` on this event, from this
snapshot. -/
def emitsRevealCommitment (s : SessionSnapshot) (e : DkgEvent) : Prop :=
  match e with
  | .commitmentHashRecorded => s.shouldRevealCommitment
  | _ => False

/-- Commitment-before-reveal: a node can only reveal its actual polynomial
commitment once its own commitment-hash broadcast has completed — it cannot
reveal before committing to its hash of it. -/
theorem emits_reveal_commitment_needs_own_hash_broadcast (s : SessionSnapshot) (e : DkgEvent)
    (h : emitsRevealCommitment s e) : s.hashBroadcastComplete := by
  cases e with
  | commitmentHashRecorded => exact h.2.2.2.2.1
  | _ => exact h.elim

/-- From a terminal phase (`Phase4Completing`/`Phase4Complete`), `transition`
never emits `CompletePhase4` again, on any event. The general path is ruled
out by `shouldCompletePhase4`'s own first two conjuncts; the departing-dealer
path on `Phase2SharesDistributed` is ruled out by the phase guard added to
its `emitsCompletePhase4` case above. An earlier version of this file proved
only the weaker `terminal_emits_complete_phase4_only_via_known_gap`, because
that guard was missing from both the Rust `transition` function and this
model of it — a duplicated or replayed `Phase2SharesDistributed` for an
already-terminal dealer would re-emit `CompletePhase4` and even regress
`next_phase` from `Phase4Complete` back to `Phase4Completing`. That was a
genuine finding from this formalization, not a limitation of the proof;
it has since been fixed on the Rust side (the `Phase2SharesDistributed`/
`Dealer` arm in `state_machine.rs`), and this file now models the fix
instead of just documenting the gap. -/
theorem terminal_never_emits_complete_phase4 (s : SessionSnapshot) (e : DkgEvent)
    (hterm : s.phase = DkgPhase.phase4Completing ∨ s.phase = DkgPhase.phase4Complete)
    (h : emitsCompletePhase4 s e) : False := by
  rcases emits_complete_phase4_imp s e h with hscp | ⟨_, hne1, hne2, _⟩
  · exact absurd hterm (fun ht => ht.elim hscp.1 hscp.2.1)
  · exact absurd hterm (fun ht => ht.elim hne1 hne2)

end CoordinatorPhase4
