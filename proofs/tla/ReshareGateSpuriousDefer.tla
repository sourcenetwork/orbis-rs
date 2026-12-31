---- MODULE ReshareGateSpuriousDefer ----
EXTENDS Naturals

(* Rust: bin/orbis-node/src/dkg/v0/coordinator/reshare/bulletin_update.rs
   `update_bulletin_if_selector`'s `requires_pet` branch (lines 144-227).

   Story: before signing and posting the main-key reshare update, the
   canonical new-committee leader (node 1) must first make sure the ring's
   separate PET checking key has *also* finished resharing for this exact
   round -- `requires_pet` is the atomicity gate for that. It takes a
   cheap, un-locked local snapshot first (`already_staged`, line 174: does
   a matching bundle already exist?) to skip redundantly calling
   `coordinate_reshare_pet` when `pss_ring`'s own early PET trigger has
   already finished (the comment at 158-173 explains why: an unconditional
   call there would start a needless second preparation round). If the
   snapshot says "not yet", it calls the real `coordinate_reshare_pet`
   (line 185) -- a function that does genuine async work (a bulletin read,
   a lock acquisition) *before* it takes its own, independent look at the
   same staged-bundle state (`ceremony_start.rs:924-938`).

   If the original PET ceremony finishes in that gap, `coordinate_reshare_pet`
   correctly returns `Err(DkgError::AlreadyCompleted(..))` --
   `ReshareRestartAfterCompletion.tla` already proves that outcome itself is
   safe and intended, not a bug. The bug was what this caller used to do
   next: `if let Err(error) = coordinate_reshare_pet(...).await { ...;
   return Ok(readiness_info); }` treated *every* error the same way --
   defer the whole tick, skip `wait_for_reshare_pet_staged` entirely --
   even though `AlreadyCompleted` specifically means "the thing you wanted
   is already there." This is the gap
   `test_reshare_main_completes_promptly_when_pet_already_staged`'s own doc
   comment names (CodeRabbit flagged it on review): "the redundant second
   round failing and withholding the update even though the correct bundle
   is staged." FIXED: `update_bulletin_if_selector` now special-cases
   `AlreadyCompleted` to fall through to `wait_for_reshare_pet_staged`
   instead of deferring (lines 191-201) -- see the Green config.

   `completed` models the PET round's actual staged/detached state as one
   atomic fact (safe to collapse, since `ReshareRestartAfterCompletion.tla`
   separately proves `coordinate_reshare_pet`'s own view of it is
   consistent). `Precheck` models the gate's local, un-locked snapshot,
   frozen at whatever `completed` was *when it ran*. `CallCoordinate`
   models the real call: its outcome depends on `completed`'s value *now*,
   which TLC is free to have changed since the snapshot, because real
   async work (the bulletin read, the lock) happens in between in the real
   code. *)

CONSTANT TreatAlreadyCompletedAsProceed

VARIABLES completed, precheckDone, precheckSawStaged, coordinateOutcome, tickOutcome

vars == <<completed, precheckDone, precheckSawStaged, coordinateOutcome, tickOutcome>>

Init ==
  /\ completed = FALSE
  /\ precheckDone = FALSE
  /\ precheckSawStaged = FALSE
  /\ coordinateOutcome = "NotCalled"
  /\ tickOutcome = "Pending"

\* The original PET ceremony's own completion (save_pet + detach, proven
\* safe as one fact by ReshareRestartAfterCompletion.tla) can happen at any
\* point relative to this gate's two reads.
OriginalCompletes ==
  /\ ~completed
  /\ completed' = TRUE
  /\ UNCHANGED <<precheckDone, precheckSawStaged, coordinateOutcome, tickOutcome>>

\* bulletin_update.rs:174-183 -- a plain, un-locked read, taken once.
Precheck ==
  /\ ~precheckDone
  /\ precheckDone' = TRUE
  /\ precheckSawStaged' = completed
  /\ UNCHANGED <<completed, coordinateOutcome, tickOutcome>>

\* bulletin_update.rs:184 `if !already_staged` being false: skip straight to
\* wait_for_reshare_pet_staged, which will see the bundle immediately.
SkipCoordinateBecauseAlreadyStaged ==
  /\ precheckDone
  /\ precheckSawStaged
  /\ tickOutcome = "Pending"
  /\ tickOutcome' = "ProceededToWait"
  /\ UNCHANGED <<completed, precheckDone, precheckSawStaged, coordinateOutcome>>

\* bulletin_update.rs:185-200 -- only reachable when the precheck missed it.
\* `completed` here is read fresh, not the Precheck snapshot: this is the
\* TOCTOU gap itself.
CallCoordinate ==
  /\ precheckDone
  /\ ~precheckSawStaged
  /\ coordinateOutcome = "NotCalled"
  /\ coordinateOutcome' = IF completed THEN "AlreadyCompletedErr" ELSE "StartedOrActive"
  /\ tickOutcome' =
       IF completed
       THEN (IF TreatAlreadyCompletedAsProceed THEN "ProceededToWait" ELSE "Deferred")
       ELSE "ProceededToWait"
  /\ UNCHANGED <<completed, precheckDone, precheckSawStaged>>

Next == OriginalCompletes \/ Precheck \/ SkipCoordinateBecauseAlreadyStaged \/ CallCoordinate

Spec == Init /\ [][Next]_vars

\* Once the PET round has genuinely completed, this tick must never end up
\* deferring the main-key update outright -- it should fall through to
\* wait_for_reshare_pet_staged instead, which would find the bundle right
\* away. CallCoordinate's own construction means "Deferred" is only ever
\* reachable through the race (precheck missed it, completion landed before
\* the real call's own check), never through a path where completed was
\* false at decision time -- so any violation here is specifically that
\* race, not something else.
INV_NoSpuriousDefer == ~(tickOutcome = "Deferred" /\ completed)

====
