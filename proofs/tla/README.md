# orbis-rs — TLA+ specs

Formal models of concurrent/distributed protocol behavior that Rust's type
system and tests can't pin down on their own: what happens across every
possible interleaving of concurrent calls, not just the ones a test happens
to hit. Lives alongside [`../lean/`](../lean/README.md), which proves
algebraic/functional-correctness facts about the crypto math instead.

Loosely follows the same conventions as the sibling `defradb.rs` repo's
`proofs/tla/` (not copied — that project is much larger and older): one
module per concern, a plain-English "story" comment plus a `Rust:` pointer
to the exact code it abstracts, and a Red/Green pair of `.cfg` files per
model — Red reproduces a real bug (or the as-shipped design) violating the
invariant, Green is the same invariant holding under a fix or a different
design. TLC either finds a concrete counterexample trace (Red) or exhausts
the reachable state space without one (Green).

## Conformance status

A `.tla` file is never linked to the real Rust it describes — no import, no
execution, nothing automatic. The only thing binding a model to the code is
a human reading both and a `Rust:` comment pointing between them, which can
drift silently if the code changes and the model doesn't. So every model
here is labeled as one of:

- **Conformance-checked** — the model describes code that already exists,
  and a named Rust test exercises that real code directly (even if only
  probabilistically, by racing many trials). If the real code's behavior
  ever changes, that test is the thing that would actually notice; the
  `.tla` file itself cannot.
- **Design exploration** — the model describes a design with no
  implementation (an untried fix, a proposal). There is nothing to
  conformance-test yet, by construction. Treat it as "would this design
  work, if built," never as "this is what the code does."
- **Consequence-bounded** — the model shows a race exists (conformance-checked
  or not) *and* checks a second, weaker invariant: even so, some specific bad
  outcome still can't happen, because a separate, independent mechanism
  catches it. This is how to formalize "yes it races, but that's fine because
  X" instead of only asserting X in a comment — model the downstream
  consequence as its own state and invariant, not just whether the race itself
  occurs. Still needs its own conformance note: the *second* mechanism may or
  may not itself have a Rust test, separately from the race it's shown to
  survive.

A model with no real implementation and no named conformance test is
neither — don't add one without picking which bucket it's in.

## Running a model

```
cd proofs/tla
./tools/tlc -config <name>.cfg <Module>.tla
```

Or run every model and check each one's verdict against the oracle header
in its own `.cfg` (its first line, `\* run-all: <Module>.tla <GREEN|RED>`):

```
./run-all.sh          # run everything, exit non-zero on any mismatch
./run-all.sh --list   # just show what would run, without running it
```

New `.cfg` files need no listing anywhere else — `run-all.sh` discovers
every one in this directory by itself.

`tools/tlc` fetches and SHA-256-verifies the TLC jar on first use (git-ignored,
pinned version). It auto-detects Java; if `java -version` fails on macOS
(Homebrew's `openjdk` is keg-only), either run
`brew install openjdk` and let the script find
`/opt/homebrew/opt/java/bin/java` itself, or set `JAVA=/path/to/java`.

## Models

| Module | Invariant | Plain English | Verdict (cfg) | Conformance | Source it abstracts |
|---|---|---|---|---|---|
| [Phase1ReentrancyGuard.tla](Phase1ReentrancyGuard.tla) | `INV_AtMostOneFire` | The reshare-dealer Phase 2 bypass fires at most once per attempt | RED (`_Red_SplitCheck`): check and claim as two separate steps, as shipped — TLC finds both callers firing. GREEN (`_Green_AtomicClaim`): check-and-claim as one atomic step — holds. | RED: **conformance-checked** — `reshare/selection.rs`'s `concurrent_initiate_phase1_commitments_can_double_fire_phase2_for_reshare_dealer` races the real function 20 trials and asserts the double-fire. GREEN: **design exploration** — no atomic-claim fix exists in the codebase; nothing to check it against. | `bin/orbis-node/src/dkg/v0/coordinator/phases/phase1.rs` `initiate_phase1_commitments` (13-23 check, 96-117 write+bypass) |
| [Phase1ReentrancyGuard.tla](Phase1ReentrancyGuard.tla) | `INV_AtMostOneCompletePhase4` | Even though the bypass above can fire twice, `CompletePhase4` is still only ever emitted once | GREEN (`_Green_RaceSurvivedByPhaseGuard`, `Atomic = FALSE`, the real race): holds anyway. | **Consequence-bounded** — the race from the row above is present in this same run; what's checked here is that `transition`'s own, never-split guard still catches the duplicate downstream. That guard's logic has Rust unit test coverage in `state_machine.rs`; this model's contribution is confirming it's sufficient *even under* the real race, which those unit tests don't exercise together. | `bin/orbis-node/src/dkg/v0/coordinator/state_machine.rs` `transition`'s `Phase2SharesDistributed`/`Dealer` arm (phase guard before pushing `DkgCommand::CompletePhase4`) |
| [ReshareRestartAfterCompletion.tla](ReshareRestartAfterCompletion.tla) | `INV_NoUnsafeRestart` | A new reshare-PET attempt never starts for a round whose bundle is already staged (or still in flight) | GREEN (`_Green_SaveBeforeDetach`): the real, as-shipped step order — holds. RED (`_Red_DetachBeforeSave`): a hypothetical reordering nobody shipped — TLC finds the unsafe restart in 3 steps. | GREEN: **not conformance-checked** — tried via natural-scheduler racing (`reshare.rs`'s `test_reshare_pet_restart_during_completion_never_starts_a_second_attempt`), ruled out by a sensitivity check (see Findings): the two steps apparently never yield to the scheduler between each other, so no amount of outside racing or manual interleaving can land in the gap without a hook inside production code, which this project doesn't add. This model is the only evidence for the claim right now. RED: **design exploration / guard-rail** — nothing shipped does this; it exists to confirm the model would actually notice if a future refactor swapped the two steps. | `bin/orbis-node/src/dkg/v0/network/ceremony_start.rs` `coordinate_reshare_pet` (894-938, the live-attempt and staged-bundle checks under `lock_ceremony_start`); `bin/orbis-node/src/dkg/v0/coordinator/phases/phase4.rs` `complete_reshare_pet_phase4` (834-853, `save_pet` then detach, unlocked) |
| [ReshareGateSpuriousDefer.tla](ReshareGateSpuriousDefer.tla) | `INV_NoSpuriousDefer` | Once the PET round has genuinely completed, the main-key bulletin-update gate never spuriously defers the whole tick | RED (`_Red_GenericErrorHandling`, the behavior *before* the fix below): TLC finds the defer in 4 steps; kept as a regression guard-rail. GREEN (`_Green_SpecialCaseAlreadyCompleted`, now shipped): special-cases `AlreadyCompleted` — holds. | FIXED (`bulletin_update.rs:191-201`, special-cases `DkgError::AlreadyCompleted` to fall through instead of deferring). Not one direct test, but composed from three real pieces: (1) the race reaching `AlreadyCompleted` is conformance-checked by `reshare.rs`'s `test_reshare_gate_precheck_can_miss_a_bundle_coordinate_then_finds_staged` (14/14 with a test-side timing widening, no hook); (2) `wait_for_reshare_pet_staged` returning true on exactly that state is already covered by `bulletin_update.rs`'s own `wait_for_reshare_pet_staged_returns_true_when_matching_bundle_already_present` unit test; (3) this model's GREEN run. See Findings. | `bin/orbis-node/src/dkg/v0/coordinator/reshare/bulletin_update.rs` `update_bulletin_if_selector`'s `requires_pet` branch (144-227: `already_staged` precheck at 174, the `coordinate_reshare_pet` call and its fixed error handling at 185-201) |
| [ReshareStartupReconcileClobber.tla](ReshareStartupReconcileClobber.tla) | `INV_NoClobberingLiveStage` | A live reshare attempt's freshly-staged restart-insurance copy is never destroyed by a startup reconciliation pass that read stale data | RED (`_Red_UnconditionalClear`, as shipped): TLC finds the clobber in 4 steps. GREEN (`_Green_CompareAndDelete`, a hypothetical fix): holds. | RED: **design exploration** — not conformance-checked; no test races `reconcile_pending_reshares` against a concurrently-completing live attempt for the same ring (existing `reconcile_pending_reshares_*` tests, `pss/v0/tests.rs`, are all single-threaded). GREEN: **design exploration** — no such fix exists in the codebase. See Findings. | `bin/orbis-node/src/pss/v0/mod.rs` `reconcile_pending_reshares` (728-911: the stale `load` at 743, the async bulletin read at 771-785, the unconditional `clear` at 849); write site `bin/orbis-node/src/dkg/v0/coordinator/reshare/bulletin_update.rs:525` |

## Findings

`Phase1ReentrancyGuard`'s Red run reproduces, by exhaustive search rather
than by racing real threads, the same double-fire the conformance-checking
Rust test proves by racing 20 trials and checking at least one hits it —
two independent kinds of evidence for the same real bug, one mechanical and
exhaustive over the abstraction, one probabilistic over the real code. The
model's Green run is design exploration, not a parallel test of anything
shipped: it shows an *untried* fix — merging the guard check and the phase
transition into one atomic step — closes the race completely, for any
number of callers, not just the two the Rust test happens to race. Nothing
conformance-checks the Green side, because nothing in the codebase
implements it.

This is **not** a recommendation to make that change: the team has already
weighed this specific race and deliberately left it unfixed, since the
dangerous consequence (a duplicate/regressed `CompletePhase4`) is already
closed at a different layer (`transition`'s phase guard — see
`state_machine.rs`), leaving only wasted work (redundant share
regeneration/resend in a departing node) as the actual remaining effect.
The model exists to make that trade-off precise: *if* this were ever worth
fixing, atomicity of check-and-claim is the fix, and nothing less local
(e.g. retrying `initiate_phase1_commitments` itself) would do.

`INV_AtMostOneCompletePhase4` turns that last paragraph's claim from prose
into something TLC actually explored: run with the real, as-shipped
`Atomic = FALSE` (so the bypass race from the row above is genuinely
present, not assumed away), it still holds — `firedBy` can reach both
callers, but `completePhase4EmittedBy` never exceeds one, because
`transition`'s own guard checks and claims in a single step and was never
split the way the bypass's guard was. Breaking that guard on purpose (making
it check-then-act like the bypass) immediately produces a 7-state trace
where both callers land in `completePhase4EmittedBy` — confirming the
invariant is actually sensitive to this, not vacuously true for some
unrelated structural reason.

### `ReshareRestartAfterCompletion`: a race nobody wrote a test for

Unlike `Phase1ReentrancyGuard`, this one wasn't already known — it came from
reading `coordinate_reshare_pet`'s own comment admitting its live-attempt
check alone isn't enough, and tracing whether the second check it relies on
(`PendingReshareBundle::load_pet`) is actually guaranteed to see a
same-round completion in time. It is, in the shipped code, but only because
`save_pet` happens to run before the detach in `complete_reshare_pet_phase4`
— nothing locks the two sides together. The GREEN run confirms that ordering
is sufficient; the RED run (a hypothetical swap of the two steps) confirms
the model would actually catch it if that ordering were ever lost, e.g. by a
future refactor.

This is the one case in this file with no Rust conformance test and a real
reason it's hard to add one: forcing this exact interleaving would mean
pausing `complete_reshare_pet_phase4` between `save_pet` and the detach,
which means a fault-injection hook inside production code — the kind this
project's own standing rule keeps out. For now, the TLA+ model is the only
evidence for this specific claim, which is a real, not a comment-level, gap:
re-read it by hand after touching either side.

One attempt was actually tried and ruled out, not just reasoned about:
`reshare.rs`'s
`test_reshare_pet_restart_during_completion_never_starts_a_second_attempt`
races the real `start_reshare_pet` entry point against the real ceremony's
own completion, as fast and often as the Tokio scheduler allows, hoping
natural interleaving lands in the gap on its own — no hook, same idea as
`selection.rs`'s race test. A sensitivity check (temporarily reordering
`complete_reshare_pet_phase4` to the unsafe order, reverted immediately)
showed this doesn't work: 3/3 runs, ~10,000+ racing calls each, never
caught the deliberately-broken code. That result is narrower than it
might sound, though: `save_pet` (sync) is actually followed by *two*
real `.await` points before the detach
(`update_phase_for_attempt`, `unmark_ring_pss_for_attempt` —
phase4.rs:843,849), so a gap does exist in the code; these 3 trials just
didn't land in it. Why racing doesn't land there in practice is still an
open question (uncontended locks resolving without a true scheduler
yield is one plausible mechanism, not independently confirmed) — not
something this result settles. The test is kept (it still exercises a
real, legitimate property of the entry point under load) but its doc
comment is explicit that it does not conformance-check this specific
ordering claim — don't be misled by a clean run from it.

### `ReshareGateSpuriousDefer`: a race the team already flagged but never pinned down

This one didn't come from reading code cold — `reshare.rs`'s
`test_reshare_main_completes_promptly_when_pet_already_staged` already has
a doc comment admitting "the actual failure CodeRabbit flagged — the
redundant second round failing and withholding the update even though the
correct bundle is staged — needs old dealers to be genuinely
slower/unavailable for that second round specifically, which isn't
reproducible here." Tracing the actual call path
(`update_bulletin_if_selector`'s `already_staged` precheck at
`bulletin_update.rs:174`, falling through to the real
`coordinate_reshare_pet` at line 185) pins the mechanism down precisely:
the precheck and `coordinate_reshare_pet`'s own internal staged-bundle
check (`ceremony_start.rs:924-938`) are two separate, un-synchronized
reads of the same fact, taken at two different times with real async work
(a bulletin read, a lock acquisition) in between. If the PET round
completes in that gap, `coordinate_reshare_pet` correctly returns
`Err(DkgError::AlreadyCompleted(..))` — `ReshareRestartAfterCompletion.tla`
already proves that outcome itself is safe. The bug was what the *caller*
used to do with it: the generic `if let Err(error) = ... { defer; }` had
no special case for `AlreadyCompleted`, so it deferred the whole tick —
skipping `wait_for_reshare_pet_staged`, which would have found the bundle
immediately — instead of just proceeding. The RED run finds this in 4
steps; GREEN shows the fix (special-case `AlreadyCompleted` to fall
through instead of deferring) closes it without needing to eliminate the
race itself. **This fix is now shipped** (`bulletin_update.rs:191-201`).

Unlike the other two models, RED here described the *real, shipped*
behavior, not a hypothetical — so conformance-checking it was worth the
extra effort. Calling `update_bulletin_if_selector` itself turned out not
to be the way to do it cheaply: building a valid call means constructing a
fully realistic main-Reshare attempt state (a real `AttemptKey`, a staged
main-key `RingShareBundle`, `SessionKind::Reshare`, etc.) with no existing
test to crib from, and every call that *doesn't* defer runs a full
threshold-signing round — too expensive to race many times.

`reshare.rs`'s `test_reshare_gate_precheck_can_miss_a_bundle_coordinate_then_finds_staged`
takes a narrower but still real path instead: it reproduces the exact
`requires_pet` precheck-then-fallthrough sequence, using the same real
sub-calls (`PendingReshareBundle::load_pet`,
`pending_reshare_bundle_matches_round`, `coordinate_reshare_pet`) — but
deterministically rather than by racing. The bug's precondition is about
*order*, not about landing in a narrow timing window: "the precheck ran
before the round completed, and `coordinate_reshare_pet` ran after"
produces the identical real-code behavior whether that gap is a few
milliseconds (production) or fully separated in time. So the test calls
the precheck once before the ceremony even exists (trivially nothing
staged), waits deterministically for the real ceremony to finish on the
leader — bundle staged *and* transport attempt gone, since
`coordinate_reshare_pet` checks for a live attempt before it checks for a
staged bundle — then makes the one call under test exactly once and
asserts `AlreadyCompleted`. No sleep tuning, no flakiness, no probabilistic
hit rate to report. (An earlier version of this test raced a tight loop
against the real ceremony with a tuned `sleep` to widen the window, the
same category of trick `selection.rs`'s own race test uses — it worked,
but was strictly more complex than necessary for what this test actually
needs to show.)

The conformance test only covers the precheck missing a bundle that
`coordinate_reshare_pet` then finds staged (real code, real race), not
the caller's specific error-handling choice — that part is now simple
enough (`if !matches!(error, DkgError::AlreadyCompleted(_)) { defer; }`,
`bulletin_update.rs:191-201`) to trust by composition instead of by one
end-to-end test: the fixed branch falls through to
`wait_for_reshare_pet_staged`, and that function returning `true` on
exactly this state (a matching staged bundle) is already covered by
`bulletin_update.rs`'s own
`wait_for_reshare_pet_staged_returns_true_when_matching_bundle_already_present`
unit test. Reachability (conformance-checked) + destination correctness
(already unit-tested) + the fix's own abstract soundness (this model's
GREEN run) together cover the real claim, without needing the expensive
full-wrapper test to exercise all of it in one shot.

### `ReshareStartupReconcileClobber`: a different race in the same neighborhood, worse outcome, narrower trigger

Found by asking the same question `ReshareGateSpuriousDefer` came from —
"what else reads a staged-reshare fact without a lock, then acts on it
later?" — but pointed at a different function:
`reconcile_pending_reshares`, the startup-only pass that resolves a
reshare bundle a node staged to disk before a crash and never saw
confirmed. Its own neighboring comment (`runtime/mod.rs:467-470`) argues
it's safe to run unlocked because it's "awaited directly, before the PSS
scheduler starts touching the same rings" — true, but that only rules out
racing the *scheduler*. The P2P router is spawned and already accepting
live messages earlier still, during node init, well before
`reconcile_pending_reshares` gets its turn in `run_server` — confirmed by
reading the actual startup sequence, not assumed. A currently-live,
independently-running reshare attempt for the same ring can reach its own
Phase 4 completion during this function's one async bulletin read (its
only real yield point) and stage a brand-new restart-insurance copy
(`bulletin_update.rs:525`) — which the function's own later `clear()`
call then deletes, because that call removes the storage key
unconditionally rather than checking it still holds what the function's
earlier `load()` actually examined.

The consequence is different in shape from `ReshareGateSpuriousDefer`'s:
nothing about the *current* process breaks, since the live attempt's own
promotion reads from an in-memory map untouched by this race. What's lost
is purely the on-disk safety net — so the real damage needs a *second*
crash, before that live attempt's own bulletin-confirmation wait promotes
it, with nothing left on disk to recover from at that point. Narrower to
trigger than the other bug (two crashes in a tight window, not one
ordinary PSS tick) but worse if it lands (a permanently unrecoverable
share for that committee generation, not one delayed tick).

Even then, the system isn't necessarily stuck. The existing offline
handling (`coordinator/reporting.rs:615-617`) is specifically gated on a
co-signer reachability probe — it demerits a dealer only if it's
*genuinely unreachable* at probe time, exonerating one that's merely slow
or reachable-but-withholding. The scenario here needs a *second* crash to
cause real damage, and while that node is actually down, it is genuinely
unreachable — the same condition this mechanism already watches for — so
if the rest of the committee is trying to reach it as a co-signer during
that window, the existing reshare-out-and-backup-promotion path should
catch it before it ever comes back. What this README has *not* traced is
the case where that second crash is short enough that the node is back
and reachable again before anyone's probe catches it — at that point it's
a responsive node silently missing a share it never persisted, not an
unreachable one, and whether some other mechanism (as opposed to the
reachability probe specifically) would notice and reshare it out is an
open question, not a confirmed one. So the honest claim is: the window
where this bug causes lasting damage is narrower than "any second crash"
— it's specifically bounded by whatever's needed for the committee to
observe that node as unreachable during that crash. Still a real
mitigating factor worth documenting, just not a blanket "the system
always heals itself" claim.

Not yet fixed, and not conformance-tested in either direction: the RED
run is design-exploration-only, same as `ReshareRestartAfterCompletion`'s
GREEN run, and for a similar reason — reproducing it for real would mean
restarting a node with a live router while a separate, independent
reshare attempt for the same ring completes its Phase 4 in the handful of
milliseconds that node's own bulletin read is in flight, which is a timing
needle this project's "no test-only hooks in production code" rule
doesn't offer an easy way to widen. The GREEN run checks a specific fix
(compare-and-delete instead of unconditional delete) closes it, but
doesn't attempt the follow-on question a real fix would also need to
answer: what should reconcile actually *do* when it finds the key no
longer matches what it read — leave the ring for a later startup pass, or
retry within the same pass? Left as an open question, not a design choice
this model makes for free.
