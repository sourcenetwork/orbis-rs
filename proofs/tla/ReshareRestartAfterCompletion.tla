----------------------- MODULE ReshareRestartAfterCompletion -----------------------
\* The story. `coordinate_reshare_pet` (ceremony_start.rs) starts a new
\* reshare-PET attempt for a ring, gated by two checks taken under a
\* per-ceremony lock (`lock_ceremony_start`, held from line 898 through the
\* rest of the function): "is there already a live attempt for this
\* ceremony?" (transport_attempt, line 899) and "is a bundle already staged
\* for this exact round?" (PendingReshareBundle::load_pet, line 924 -- a
\* match returns DkgError::AlreadyCompleted at line 933, refusing to start).
\* The ceremony ID is derived deterministically from the ring and committee
\* parameters (derive_reshare_pet_session_id), so repeated PSS ticks for the
\* same still-pending round all contend for the SAME lock -- this model does
\* not need more than one starter to represent that part faithfully.
\*
\* `complete_reshare_pet_phase4` (phase4.rs) finishes an attempt for a
\* Receiver/DealerReceiver node: it writes the staged bundle to disk
\* (`save_pet`, line 834), then updates the phase (842), clears the PSS
\* retry flag (848), then detaches the transport (`complete_transport_attempt`,
\* 853) -- four separate steps, under NO lock shared with the starter side
\* above. The starter's "is there a live attempt" check becomes false only
\* once this detach has actually happened.
\*
\* What must never happen: a new attempt starts (`Started`) for a round
\* whose own bundle has already been staged -- the exact hazard the comment
\* at ceremony_start.rs:903-922 describes (a second attempt's dealer
\* randomness is not Lagrange-compatible with the first's, even though both
\* attempts' *public* key would match). Safety here rests entirely on
\* `save_pet` happening before the detach in the completer's own program
\* order, with no lock enforcing it -- `SaveBeforeDetach` makes that
\* ordering an explicit, checkable choice instead of an assumption:
\*   TRUE  - the real order, as shipped (phase4.rs:834 before :853).
\*           CONFORMANCE-CHECKED: none -- no Rust test forces this exact
\*           interleaving (it would require a fault-injection hook inside
\*           complete_reshare_pet_phase4, which is production code this
\*           project's own rule keeps test-only hooks out of). This model is
\*           the only evidence for this specific claim right now.
\*   FALSE - a hypothetical reordering (detach before save) nobody shipped.
\*           DESIGN EXPLORATION / GUARD-RAIL ONLY: checks that a future
\*           refactor swapping these two steps would be a real regression,
\*           not a harmless reordering.
\*
\* Rust: bin/orbis-node/src/dkg/v0/network/ceremony_start.rs
\* coordinate_reshare_pet (894-938); bin/orbis-node/src/dkg/v0/coordinator/
\* phases/phase4.rs complete_reshare_pet_phase4 (834-853).
EXTENDS Naturals

\* TRUE: save_pet before the detach, as shipped. FALSE: the reverse, to
\* check this model actually notices if that order were ever lost.
CONSTANT SaveBeforeDetach

\* transportLive: does the starter's transport_attempt check see a live
\* attempt for this ceremony? Starts TRUE -- this model begins mid-flight,
\* with one attempt already running toward completion, which is the only
\* case worth racing (a starter arriving before any attempt exists has
\* nothing to race against).
\* stagedRound: has this round's bundle been written by save_pet yet?
\* cpc: the completer's progress through its two relevant steps, in
\* whichever order SaveBeforeDetach puts them: "NotDone" (neither done) ->
\* "Step1Done" (first of the two done) -> "Done" (both done).
\* startOutcome: the single modeled starter's progress and conclusion.
\* "Pending" -> "CheckingStaged" (passed the live-attempt check) ->
\* "AlreadyActive" / "AlreadyCompleted" / "Started". "Started" is the one
\* value INV_NoUnsafeRestart cares about: reaching it here always means a
\* second attempt began for a round this model treats as already in play.
VARIABLES transportLive, stagedRound, cpc, startOutcome

vars == <<transportLive, stagedRound, cpc, startOutcome>>

Init == /\ transportLive = TRUE
        /\ stagedRound = FALSE
        /\ cpc = "NotDone"
        /\ startOutcome = "Pending"

\* The completer's first step. Models phase4.rs:834 (save_pet) when
\* SaveBeforeDetach, or :853 (the detach) when not.
CompleterStep1 ==
  /\ cpc = "NotDone"
  /\ cpc' = "Step1Done"
  /\ IF SaveBeforeDetach
     THEN /\ stagedRound' = TRUE
          /\ UNCHANGED transportLive
     ELSE /\ transportLive' = FALSE
          /\ UNCHANGED stagedRound
  /\ UNCHANGED startOutcome

\* The completer's second step -- whichever of the two didn't happen above.
\* Separate action: nothing holds a lock across both, so anything else
\* enabled in between (the starter's single atomic check) is free to run.
CompleterStep2 ==
  /\ cpc = "Step1Done"
  /\ cpc' = "Done"
  /\ IF SaveBeforeDetach
     THEN /\ transportLive' = FALSE
          /\ UNCHANGED stagedRound
     ELSE /\ stagedRound' = TRUE
          /\ UNCHANGED transportLive
  /\ UNCHANGED startOutcome

\* The starter's two checks, as two separate steps -- `lock_ceremony_start`
\* (898-924) does hold across both in the real code, but that lock
\* serializes concurrent *starters* against each other (ceremony_start.rs's
\* own comment at 903-922 says so); the completer takes no such lock, so it
\* was never what makes this safe. Splitting these into separate TLA+ steps
\* lets the completer's two unlocked steps land in the gap between them, so
\* TLC checks the real reason this is safe directly: by the time
\* `transportLive` can ever be FALSE here, `SaveBeforeDetach`'s step order
\* already forces `stagedRound` to be TRUE first (see CompleterStep1/2 --
\* whichever of the two sets transportLive' = FALSE, the other already set
\* stagedRound' = TRUE one step earlier) -- an ordering guarantee, not a
\* locking one.
StarterCheckLive ==
  /\ startOutcome = "Pending"
  /\ UNCHANGED <<transportLive, stagedRound, cpc>>
  /\ startOutcome' = IF transportLive THEN "AlreadyActive" ELSE "CheckingStaged"

StarterCheckStaged ==
  /\ startOutcome = "CheckingStaged"
  /\ UNCHANGED <<transportLive, stagedRound, cpc>>
  /\ startOutcome' = IF stagedRound THEN "AlreadyCompleted" ELSE "Started"

Next == CompleterStep1 \/ CompleterStep2 \/ StarterCheckLive \/ StarterCheckStaged

Spec == Init /\ [][Next]_vars

\* The property this model exists to check: a new attempt never starts for
\* a round this model treats as already in play -- it must always resolve
\* to AlreadyActive or AlreadyCompleted, never slip through as Started.
INV_NoUnsafeRestart == startOutcome # "Started"
=======================================================================================
