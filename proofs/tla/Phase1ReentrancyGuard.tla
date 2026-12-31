--------------------------- MODULE Phase1ReentrancyGuard ---------------------------
\* The story. `initiate_phase1_commitments` guards against re-entry by reading
\* the attempt's phase first: if the attempt has already reached Phase 2 (or
\* later), it returns early as a no-op (phase1.rs:13-31). Otherwise it
\* generates/publishes the commitment, writes the phase forward to
\* Phase1Commitments, and -- for a reshare dealer -- calls straight into
\* `initiate_phase2_shares` itself (phase1.rs:96-117). The read (the guard
\* check) and the write (the phase transition + bypass call) are two
\* *separate* critical sections: each is its own `with_attempt_state`/
\* `update_phase_for_attempt` call, with no lock held across both. Two
\* concurrent callers for the same attempt can therefore both read the old
\* phase before either has written the new one, and both go on to fire the
\* Phase 2 bypass for the same attempt.
\*
\* What must never happen: the Phase 2 bypass fires more than once for the
\* same attempt. `Atomic` switches between the two designs this model
\* compares:
\*   FALSE - as shipped: the check and the write are separate steps (RED).
\*           CONFORMANCE-CHECKED: reshare/selection.rs's
\*           concurrent_initiate_phase1_commitments_can_double_fire_phase2_for_reshare_dealer
\*           races the real function directly and asserts the double-fire.
\*   TRUE  - the untried fix: check-and-claim in one atomic step, e.g. a
\*           single with_attempt_state_mut doing both (GREEN).
\*           DESIGN EXPLORATION ONLY: no such fix exists in the codebase,
\*           so there is nothing to conformance-check this against. This
\*           shows the fix *would* work, not that anything built does.
\*
\* Rust: bin/orbis-node/src/dkg/v0/coordinator/phases/phase1.rs
\* initiate_phase1_commitments (13-23 the check, 96-117 the write + bypass).
\*
\* A race existing is not the same question as a race being dangerous.
\* selection.rs's own doc comment argues the dangerous consequence (a
\* duplicate/regressed CompletePhase4) is already closed at a different
\* layer -- `transition`'s phase guard (state_machine.rs: the
\* Phase2SharesDistributed/Dealer arm only pushes DkgCommand::CompletePhase4
\* when `snapshot.phase` is not already Phase4Completing/Phase4Complete,
\* checked and written atomically inside the same with_attempt_state_mut
\* closure that claim_transition uses for every event). `AttemptCompletePhase4`
\* and `INV_AtMostOneCompletePhase4` below model that second, independent
\* layer, so this file can check both questions instead of asserting the
\* second one only in prose: can the bypass fire twice (INV_AtMostOneFire,
\* RED under Atomic = FALSE), and even so, can CompletePhase4 itself ever be
\* emitted twice (INV_AtMostOneCompletePhase4 -- GREEN regardless of Atomic,
\* because this layer was never split the way the bypass's check was).
EXTENDS Naturals, FiniteSets

\* The two callers raced in the real reproduction test (selection.rs, see
\* above). Not a CONSTANT: the race doesn't depend on how many callers there
\* are, only on there being more than one, so there's nothing to vary per run.
Callers == {"c1", "c2"}

\* TRUE merges the guard check and the phase-2 claim into one critical
\* section (the fix); FALSE splits them into two, as shipped today.
CONSTANT Atomic

\* phase: the attempt's phase, as far as this race cares. "Before" is
\* anything before shares are distributed; "SharesDistributed" collapses
\* Phase2Shares/Phase4Completing/Phase4Complete into one value, since
\* phase1.rs's guard (lines 17-20) blocks re-entry identically for all three.
\*
\* pc[c]: caller c's progress through initiate_phase1_commitments.
\*   "NotCalled"   - hasn't entered yet
\*   "PassedGuard" - checked phase, saw "Before", decided to proceed, but
\*                   hasn't written anything yet. Only reachable when
\*                   Atomic = FALSE: this is the open window the race lives in.
\*   "Done"        - returned, whether blocked or after firing
\*
\* firedBy: the set of callers that reached the reshare-dealer Phase 2 bypass
\* for this attempt -- what INV_AtMostOneFire below is about.
\*
\* phase4Started: has any fired caller's attempt to progress to
\* Phase4Completing already been claimed? Models the guarded phase on the
\* OTHER side of `transition`'s check (state_machine.rs), independent of
\* `Atomic` -- this layer is never split, so it is always checked and
\* claimed in one step, regardless of how the bypass above behaved.
\* completePhase4EmittedBy: the set of callers whose attempt actually won
\* that claim -- what INV_AtMostOneCompletePhase4 below is about.
VARIABLES phase, pc, firedBy, phase4Started, completePhase4EmittedBy

vars == <<phase, pc, firedBy, phase4Started, completePhase4EmittedBy>>

Init == /\ phase = "Before"
        /\ pc = [c \in Callers |-> "NotCalled"]
        /\ firedBy = {}
        /\ phase4Started = FALSE
        /\ completePhase4EmittedBy = {}

\* Split design (Atomic = FALSE), step 1: read `phase` and decide, writing
\* nothing yet. Models phase1.rs:13-23.
CheckGuard(c) ==
  /\ ~Atomic
  /\ pc[c] = "NotCalled"
  /\ UNCHANGED <<phase4Started, completePhase4EmittedBy>>
  /\ IF phase = "SharesDistributed"
     THEN /\ pc' = [pc EXCEPT ![c] = "Done"]
          /\ UNCHANGED <<phase, firedBy>>
     ELSE /\ pc' = [pc EXCEPT ![c] = "PassedGuard"]
          /\ UNCHANGED <<phase, firedBy>>

\* Split design (Atomic = FALSE), step 2: a *separate*, later step that
\* writes the phase forward and fires the bypass. Nothing re-checks `phase`
\* here -- the decision to proceed was already made, in the past, by step 1.
\* Models phase1.rs:96-117.
FireFromPassed(c) ==
  /\ ~Atomic
  /\ pc[c] = "PassedGuard"
  /\ phase' = "SharesDistributed"
  /\ firedBy' = firedBy \cup {c}
  /\ pc' = [pc EXCEPT ![c] = "Done"]
  /\ UNCHANGED <<phase4Started, completePhase4EmittedBy>>

\* The fix: check and claim in a single atomic step, so no other caller's
\* step can land in the gap between the read and the write.
CheckAndClaim(c) ==
  /\ Atomic
  /\ pc[c] = "NotCalled"
  /\ UNCHANGED <<phase4Started, completePhase4EmittedBy>>
  /\ IF phase = "SharesDistributed"
     THEN /\ pc' = [pc EXCEPT ![c] = "Done"]
          /\ UNCHANGED <<phase, firedBy>>
     ELSE /\ phase' = "SharesDistributed"
          /\ firedBy' = firedBy \cup {c}
          /\ pc' = [pc EXCEPT ![c] = "Done"]

\* The second, independent layer: a fired caller's own later attempt to
\* progress toward CompletePhase4, through the normal claim_transition
\* machinery (state_machine.rs). Unlike the bypass above, the real check and
\* the real write happen in the same with_attempt_state_mut closure, so this
\* is one atomic step regardless of `Atomic` -- that constant only ever
\* governed the bypass's own guard, never this one.
AttemptCompletePhase4(c) ==
  /\ c \in firedBy
  /\ pc[c] = "Done"
  /\ pc' = [pc EXCEPT ![c] = "Phase4Tried"]
  /\ UNCHANGED <<phase, firedBy>>
  /\ IF phase4Started
     THEN UNCHANGED <<phase4Started, completePhase4EmittedBy>>
     ELSE /\ phase4Started' = TRUE
          /\ completePhase4EmittedBy' = completePhase4EmittedBy \cup {c}

Next == \E c \in Callers :
          CheckGuard(c) \/ FireFromPassed(c) \/ CheckAndClaim(c) \/ AttemptCompletePhase4(c)

Spec == Init /\ [][Next]_vars

\* The property this whole model exists to check: the reshare-dealer Phase 2
\* bypass never fires twice for the same attempt.
INV_AtMostOneFire == Cardinality(firedBy) <= 1

\* The property that actually matters downstream, per selection.rs's own
\* reasoning: even if the bypass above does fire twice, CompletePhase4 is
\* still only ever emitted once, because the guard that gates it was never
\* split into a separate check-then-act. Checking this is what turns "we
\* believe the consequence is closed" into something TLC actually explored.
INV_AtMostOneCompletePhase4 == Cardinality(completePhase4EmittedBy) <= 1
=======================================================================================
