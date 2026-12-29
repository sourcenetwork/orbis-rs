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

Property proved: `transition` emits `DkgCommand::CompletePhase4` on some event
only through one of its two documented paths — the general one, gated by
`should_complete_phase4` (reshare receivers/dealer-receivers need dealer
selection, a secret share and an aggregate public key; everyone else needs
enough received shares plus the same two availabilities), or the
departing-dealer-specific one (a pure `Dealer`, on `Phase2SharesDistributed`,
completes unconditionally — it never computes a share or key of its own, so
it has nothing to gate on).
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
  | .phase2SharesDistributed _ => s.role = DkgRole.dealer
  | .commitmentHashRecorded | .commitmentRecorded => False

theorem emits_complete_phase4_imp (s : SessionSnapshot) (e : DkgEvent) :
    emitsCompletePhase4 s e →
      s.shouldCompletePhase4 ∨
        (s.role = DkgRole.dealer ∧ ∃ n, e = DkgEvent.phase2SharesDistributed n) := by
  cases e with
  | shareRecorded _ | reshareParticipantSetAccepted | readinessChanged =>
    exact Or.inl
  | phase2SharesDistributed n =>
    exact fun h => Or.inr ⟨h, n, rfl⟩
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
  rcases emits_complete_phase4_imp s e h with hscp | ⟨hdealer, _⟩
  · unfold SessionSnapshot.shouldCompletePhase4 at hscp
    rw [if_pos ⟨hkind, hrole⟩] at hscp
    exact hscp.2.2
  · rcases hrole with hr | hr <;> rw [hdealer] at hr <;> exact absurd hr (by decide)

end CoordinatorPhase4
