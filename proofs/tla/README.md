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
caught the deliberately-broken code. That's a stronger result than "the
window is narrow" — it means `save_pet` and the detach call apparently
never actually yield to the scheduler between each other, so there's no
gap for *any* external racing or manual interleaving to land in, only an
actual pause inside the function would do it. The test is kept (it still
exercises a real, legitimate property of the entry point under load) but
its doc comment is explicit that it does not conformance-check this
specific ordering claim — don't be misled by a clean run from it.
