# Preventing recurring CI failures

The gates decide model, proof, compiler and target acceptance. Preparation
and diagnostic tools supply their inputs and evidence.
[Validation handoff](../../AGENTS.md#tool-execution-and-validation) · [Guest CI acceptance](README.md#acceptance-and-handoff)

On a gate timeout, retain captured output and the last readable snapshot.
Selftest distinguishes completed work from spans still running at the snapshot.
Behavioral tests track active and completed modules independently of their
deterministic final report order. Publish snapshots atomically and preserve the
previous one when replacement fails. A timeout supplies no verdict. Missing or
malformed diagnostics cannot change the result. Exercise a real small timeout,
concurrent writers and failed replacement. Native-sized workloads remain hosted.

A deadline bounds the whole subprocess tree. Termination must release
descendant output handles and retain partial output. On Linux, follow declared
lineage through sessions opened by helpers. Nested cancellation must spare
sibling commands. Test normal exit and timeout cleanup with a real child and
grandchild on Windows and Linux, including ordinary session-creating helpers
and nested ownership on Linux.

Run focused controls for the [Guest model native-control step](README.md#workflow-boundaries).
Exercise selection, dependency ordering and result propagation. Run the native
population itself only in hosted Guest CI.

## Generated behavioral checks

The vector bit-count generator selects independent expected answers by an explicit
operation match, without depending on Sail vector literal order. Generated failures
name the operation, width, input, aliasing and expected and observed answers.
A small hosted Sail adapter check exercises the actual generated selector with
distinguishable answers before the full model evidence sweep. The integer oracle,
decoded corpus, instruction semantics and full Guest lanes remain intact.
Acceptance reproduces the original descending-index mismatch as a negative control
and checks every supported width and operation with the corrected selector.

Every host-reproducible corpus artifact belongs to the existing generated-artifact
registry, including block authority. The normal integration repair regenerates it
from its owners; focused controls reject missing or stale bytes. Behavioral emulator
acceptance remains separate.

Corpus image baselines bind each reviewed member's name, source bytes and encoded
image bytes. Migration first reproduces the existing aggregate baseline. An explicit
extension operation refuses changed or removed old members before recording new
members; an encoder or source change requires a separately reviewed baseline update.
Normal checks never rewrite baselines. Controls cover additions, removals, changed
sources and changed encoded images.

Checker mutation seeds select holder citations, landing declarations and authored
proof requirement citations by their documented structure rather than incidental
prose. Removing or reordering narrative text must not leave these controls
unseeded. Focused acceptance checks missing and unregistered holders and a
transposed proof requirement after such edits, and refuses a seed when its
required target is absent or exists only in a derived region. The checker
conditions and the requirement that every selected mutant actually applies
remain intact.

## Retained evidence

A retention producer copies explicitly selected files into a new contained bundle,
writes their hashes and byte counts, and emits a manifest citation with its hash.
It refuses existing destinations, escaping or ambiguous member names and symlinks;
interruption never publishes a partial bundle. Identity and gzip records bind both
stored and decoded bytes. The citation may have a readable descriptive label:
the resolved indexed target and independently recorded hash establish identity.
External roots, traversal checks, indexed membership and nested-manifest refusal
remain mandatory. Acceptance includes the existing retention controls and producer
controls for successful publication, collisions, escaping paths, changed bytes and
interrupted publication. Producing a bundle does not stage it or edit an owning note.

## Command and workflow preparation

Test that local preparation failures, timeout and changed inputs block
retirement and that an unchanged retirement resume reuses completed preparation.
[Fan-out preparation](../fanout.md#usage) · [CI selection](README.md#change-selection)

Help-only lane declarations generate their documentation and test enumeration from
command metadata. Operational commands retain independent handler fixtures; lane
portability checks do not depend on the checkout's historical staged boot receipts.
Strict current target verification remains in its dedicated acceptance checks.
Acceptance rejects undeclared or untested operational handlers and checks every
declared help spelling on both host platforms.

Instrument dispatch has an explicit convenience route that resolves a local Git
revision to a full lowercase commit SHA. Raw dispatch remains available for refusal
qualification, and the hosted plan still checks commit existence, main ancestry,
recipes and all inputs. Acceptance covers canonical resolution, invalid refs,
literal raw inputs and unchanged interrupted-dispatch behavior.

The instrument route and target-campaign planners load the revision guard from
the dispatch checkout. The instrument side guard uses that same helper and runs
Git in the side checkout. Jobs that have only a requested-ancestor checkout
guard it inline before running any of its code. Acceptance covers both revision
checks, including a mismatched checkout and an annotated tag that names a commit.

The target-campaign workflows check revision, timeout and staged readiness once
before allocating campaign runners. Explicit zero, fractional and out-of-range
timeouts are refused; accepted whole-number inputs are normalized before shell
arithmetic. Both planners use the same timeout helper with their respective
execution budgets and retain the requested revision's strict staging command.
No refused plan executes campaign code. Acceptance covers absent,
stale and incomplete staging, valid readiness, timeout boundaries and dependency
wiring; no readiness result substitutes for campaign execution.

Target runners share one Sail setup action for runner and recipe identity,
read-only restoration of Guest CI's model toolchain and solver-bound Sail memo,
and bootstrap. Each caller verifies its revision and staging before executing
the local action. The action preserves the existing cache keys, bootstrap logs
and failure behavior. A separate timed model build step sources its command
from the same trusted sparse checkout and retains its own deadline and log.
Acceptance checks each caller's guard order, cache identities and build step
binding. Hosted workflow analysis retains syntax and security checks.

The dependency audit resolves a job's local workflow call to a tracked file in
the same revision with a declared `workflow_call` trigger. It refuses cycles,
missing targets, symlinks, ref overrides and workflow calls from steps.
It reads tracked local composite actions as authored source and
checks their nested external actions against the same structured licence reviews
as workflow references. A step's local reference must resolve to tracked composite
metadata without a dynamic path, traversal or symlink. The target workflows'
`.target-ci` checkout is an alias for that source only when an earlier checkout
of this repository at the dispatching commit supplies the referenced action.
Focused controls refuse missing metadata, an untrusted alias and an altered pin
inside the composite; the checker retains a mutant for a nested external action.

The target alias and local workflow calls retain relative syntax because the reviewed
actionlint release cannot parse GitHub's newer self-repository references. Each
call documents a line-local exception to zizmor's `self-repository`
recommendation. The checkout-provenance and dependency audits still decide its
source; no other analyzer rule is excluded.

Explicit manual Host CI dispatches have separate concurrency groups even when
they test the same revision. Pull-request supersession and duplicate-push
cancellation retain their existing groups. Focused controls cover those cases
and distinct main revisions.

Artifacts whose names are stable across attempts replace their preceding upload
on rerun. Sail support's independent cold jobs instead retain attempt-qualified
artifacts, and its join selects only the current attempt. Acceptance exercises
replacement settings and selection with artifacts from multiple attempts;
successful historical receipts do not supply a current-attempt verdict.

Actionlint caches only the pinned source archive under its SHA-256 identity and
verifies cached bytes before extraction. Corruption cannot authorize an executable;
verified downloads publish atomically, with bounded network retries. Both workflow
analyzers remain mandatory. Acceptance exercises reuse without a network request,
corruption refusal or verified replacement, and interrupted download cleanup.

Formatting uses locked editions on explicitly selected changed files. Preparation
must not install shared Git hooks, weaken analyzers, silently accept rewritten
baselines or run full local gates. Focused tests and Python analysis supply local
feedback; Host CI and every Guest lane supply the final hosted handoff.

The bounded WSL distribution lease runs from its native pidfile directory rather
than inheriting a checkout. Its working directory cannot keep a retired worktree
open. Focused acceptance checks the actual launch directory and preserves the
existing lease identity, duration, idempotence and stop behavior.
