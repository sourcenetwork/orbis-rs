---- MODULE ReshareStartupReconcileClobber ----
EXTENDS Naturals

(* Rust: bin/orbis-node/src/pss/v0/mod.rs `reconcile_pending_reshares`
   (lines 728-911); write site bin/orbis-node/src/dkg/v0/coordinator/
   reshare/bulletin_update.rs:525 (`pending.save(...)`); storage primitives
   `PendingReshareBundle::load`/`save`/`clear` in bin/orbis-node/src/
   ring_state.rs (lines 616-645).

   Story: on startup, `reconcile_pending_reshares` resolves any reshare
   bundle a node staged to disk before a crash, but never saw confirmed on
   the bulletin (restart insurance -- see bulletin_update.rs:507-511's own
   comment on why that copy exists). For a ring with such a bundle, it:
     1. `PendingReshareBundle::load(ring_pk)` -- a synchronous, un-locked
        read of whatever is currently stored (line 743).
     2. An async bulletin read (line 771-785) -- genuine I/O, a real yield
        point -- to learn the ring's current on-chain committee/threshold.
     3. Decide promote-or-discard using what step 1 saw, then call
        `PendingReshareBundle::clear(ring_pk)` (line 849) -- an
        *unconditional* delete of whatever is in that storage slot *now*,
        not a compare-and-delete against what step 1 actually read.

   `runtime/mod.rs`'s own comment (467-470) defends this ordering only
   against "a live PSS tick" -- it is awaited before `spawn_pss_scheduler`.
   But the P2P router is already spawned and accepting messages *before*
   this function ever runs (`runtime/mod.rs` logs "Router started ... ready
   to accept connections" during node init, which completes before
   `run_server` -- where this function lives -- is even called). So a
   currently-live, independent reshare attempt for the *same* ring can
   reach its own Phase 4 completion and write a brand-new restart-insurance
   copy (bulletin_update.rs:525) at any point during this function's step 2
   await -- including after step 1's stale snapshot was taken.

   Step 3's `clear()` doesn't know that happened: it deletes whatever key
   it finds, which may no longer be the bundle step 1 looked at but the
   live attempt's brand-new one. The live attempt's *in-memory* copy
   (`dkg_session_state`'s staged-bundle map) is untouched, so this process
   still completes that attempt correctly -- the actual loss is the
   on-disk safety net: if *this same node* crashes again before that live
   attempt's own bulletin-confirmation wait promotes it, there is no
   recovery copy left, and the share for this committee generation can be
   lost for good. Rarer to trigger than `ReshareGateSpuriousDefer` (needs a
   second crash in a narrow window, not just one PSS tick), worse outcome
   (permanent share loss, not one delayed tick).

   `storage` models the single fact this race is about: what's currently
   at the `PendingReshareBundle` key for this ring ("Old" -- the stale
   pre-crash copy -- "New" -- the live attempt's fresh copy -- or "Empty").
   `snapshot` freezes what `reconcile`'s step 1 saw. `LiveStage` -- the
   live attempt's write -- is free to interleave at any point, exactly
   like `OriginalCompletes` in `ReshareGateSpuriousDefer.tla`; nothing
   locks reconcile's three steps against it. *)

CONSTANT ClearIsCompareAndDelete

VARIABLES storage, reconcilePhase, snapshot, clobbered

vars == <<storage, reconcilePhase, snapshot, clobbered>>

Init ==
  /\ storage = "Old"
  /\ reconcilePhase = "Start"
  /\ snapshot = "None"
  /\ clobbered = FALSE

\* mod.rs:743 -- PendingReshareBundle::load, synchronous, un-locked.
ReconcileLoad ==
  /\ reconcilePhase = "Start"
  /\ reconcilePhase' = "Loaded"
  /\ snapshot' = storage
  /\ UNCHANGED <<storage, clobbered>>

\* mod.rs:771-785 -- the async bulletin read: the real yield point this
\* race needs. Nothing else in `reconcile_pending_reshares` suspends.
ReconcileBulletinRead ==
  /\ reconcilePhase = "Loaded"
  /\ reconcilePhase' = "Read"
  /\ UNCHANGED <<storage, snapshot, clobbered>>

\* bulletin_update.rs:525 -- a live, independently-running reshare attempt
\* for this same ring reaches its own Phase 4 completion and stages a
\* fresh restart-insurance copy. Can happen before reconcile starts,
\* during its await, or after it finishes -- only the middle case is the
\* race, and the model doesn't need to be told which: the invariant below
\* only fires on the outcome that actually matters.
LiveStage ==
  /\ storage # "New"
  /\ storage' = "New"
  /\ UNCHANGED <<reconcilePhase, snapshot, clobbered>>

\* mod.rs:849 -- PendingReshareBundle::clear, as shipped: deletes the key
\* outright. ClearIsCompareAndDelete models the fix: only clear if the key
\* still holds what step 1 actually examined.
ReconcileClear ==
  /\ reconcilePhase = "Read"
  /\ snapshot = "Old"
  /\ reconcilePhase' = "Done"
  /\ IF ClearIsCompareAndDelete
     THEN /\ clobbered' = FALSE
          /\ storage' = IF storage = "Old" THEN "Empty" ELSE storage
     ELSE /\ clobbered' = (storage = "New")
          /\ storage' = "Empty"
  /\ UNCHANGED snapshot

Next == ReconcileLoad \/ ReconcileBulletinRead \/ LiveStage \/ ReconcileClear

Spec == Init /\ [][Next]_vars

\* The property this model exists to check: a live attempt's freshly-staged
\* restart-insurance copy must never be destroyed by a startup
\* reconciliation pass that was actually looking at older, stale data.
INV_NoClobberingLiveStage == ~clobbered

====
