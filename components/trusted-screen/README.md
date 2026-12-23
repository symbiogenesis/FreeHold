# Trusted screens

## Consent request queue

The [queue](src/consent_queue.c) stages consent requests before holder review
under [R-12-081b](../../docs/spec.md#r-12-081b). The
[interface](include/vos_consent_queue.h) fixes storage ceilings for one
device. Composition binds principals to trust domains and supplies the
pending capacity and per-interval work limit at each level.
Every valid submission that reaches the scan spends one attempt at all three
levels, including coalescing and refusals for lack of pending capacity.
Duplicates match the same principal and immutable request ID. Both return the
same success value as initial queueing. The ingress adapter authenticates the
principal and binds the ID to the complete immutable request.

Only the trusted holder service can inspect, select and dismiss requests.
Selection spends a fresh holder action even if its request disappeared. A
matching request is removed from the queue and handed to review. The current
trusted path remains responsible for opening a prompt and any later authorization.
Dismiss-all clears the pending requests used by the holder's retract-all
action. Standing-grant revocation is handled by the trusted path. Neither
operation uses submission credits. The service serializes queue access and
reserves holder work independently of requester load. A trusted scheduler
starts each public interval. A restart clears pending work and changes the
generation while preserving the current interval's spent credits. A trusted
adapter must reject old principal bindings and give a new generation to any
reused principal slot. Across cold reset it must retain the credits or wait
for a new admitted interval before accepting submissions. Queue and holder
action serials cannot wrap within a generation.

Run `python3 tools/run.py test --only consent_queue` in Linux or WSL for the
strict Clang C17 and GCC ASan/UBSan controls. They cover principal, domain and
device pressure, coalescing, holder operations under saturation, churn and
stale selection. Installed scheduling, authenticated input, prompt and
protected export qualification remain Q50g integration work.

## Visible pixels trial

Q50i-i checks an independent visible projection for the
[protected still image](../../docs/spec.md#r-12-081d). This host trial uses
the uncompressed true-color header and image ID of the
[TGA specification](https://raw.githubusercontent.com/DEAKSoftware/Truevision-TGA/master/truevision-tga.pdf#page=11)
with the following local restrictions.

- Read the 18-byte header. Require type 2, zero color map fields and zero
  placement origin. Width and height are little-endian, each 1 through 64.
  Require 32-bit BGRA, eight straight alpha bits, either horizontal and
  vertical origin and no interleave. Skip exactly the declared ID. After
  the required pixel bytes allow up to 256 opaque bytes. The trial assigns
  no interpretation to that suffix or the ID, including any color hints.
- Normalize the origin to top left before selecting a nonempty in-bounds
  rectangle in native pixels. Use the stored eight-bit color codes without
  a profile transform. Composite each channel over opaque white in that
  code space, rounding to nearest. At opacity `a`, the contribution of the
  source is `channel * a / 255` and the background contributes `255 - a`.
- Freeze only the cropped RGB pixels and dimensions for inspection.
  Encode the entire preview in row order, top left first, as 24-bit BGR.
  Use a type-2 header with descriptor 32, zero ID, map and placement, and
  exactly the approved dimensions. No padding or trailer is permitted.

Compare the independent host projection with C on generated origins, crops,
rounding boundaries, transparent colors, location, comments, thumbnail and
suffix changes, a visibly changed source and malformed neighbors. Decode
the complete outgoing bytes independently. A hidden-bit mutation must fail
byte comparison. Failure must leave no sendable result. The
[Gallina comparison](#raster-flow-evidence) uses the same generated vectors.

## Bounded raster handoff

Q50g-ii-a exercises [one-shot approval](../../docs/spec.md#r-12-081c)
in a serialized trusted service. A queue selection opens review. The adapter
supplies an authenticated principal and immutable request binding. The
service freezes the raster and binds its snapshot, recipient, destination,
size limit and session to the selected request and generation. The only
operation and right are one visible-pixels delivery. Confirmation names
the exact review. A fresh selection requires fresh confirmation.

Consume before exposing a result. Refuse replay, stale review or generation,
changed fields or pixels, cancellation and inadequate capacity. An uncertain
remote result grants no retry. Exercise the actual queue and endpoint buffer
under strict Clang C17 and GCC ASan/UBSan with compiled behavioral mutations.
The adapter must serialize requests, isolate service state and change the
generation on recovery. Production still requires enforcement of those
assumptions, authentic ingress, power-safe state, accessible trusted review
and measured user trials.

## Confirmation after presentation

The [trusted caller](src/raster_review.c) exercises
[R-12-081e](../../docs/spec.md#r-12-081e) on the bounded raster handoff.
A fresh queue selection replaces any prior review. Each observation names
the panel, layout and exact selected review, including the generation,
request serial, session, recipient, destination and visible pixels.
The [interface](include/vos_raster_review.h) takes a single completion
for the whole decision screen. While it waits, input cannot arm approval.

After completion, the agent must observe all inputs clear for the quiet
interval. A held contact must lift first. An early press restarts the
interval on release. One new press held on the approval control for at
least the dwell can confirm on release. A slide off, extra contact or
ambiguous report discards the press. The deadline runs from selection
and excludes its final tick. Dismissal, lock, loss of ownership or
presentation, out-of-order observations and restart invalidate review.
Only a qualifying release reaches the one-use confirmation and its
independently resolved endpoint.

Run `python3 tools/run.py test --only test_raster_review` in Linux or WSL.
The [host trial](test/test_raster_review.c) drives the real queue and
output buffer with synthetic scanout and input reports.
[Compiled mutations](../../tools/tests/test_raster_review.py) exercise
the timing, identity and continuity checks. The fixture assumes serialized,
disjoint state and a trusted adapter that supplies complete, consecutive
reports and a monotonic clock. The adapter must report every continuity
break and cancel on lock or dismissal. The test timings have no production
standing. Q50g-ii-b still needs actual panel, latch and input evidence,
qualified accessible modes and trials, admitted budgets and the installed
transfer and recovery path.

## Raster flow evidence

The [Gallina model](../../proofs/RasterExport.v) checks the bounded export
against the [source flow rule](../../docs/spec.md#r-05-156f). Both projection
functions start with the complete source and share the format and extent
checks. The [reference](../../proofs/RasterExport.v#visible) reverses whole
axes before cropping and adds the opacity-weighted color to the background.
The [second projection](../../proofs/RasterExport.v#draw) addresses only the
crop and subtracts missing ink from white. The
[agreement proof](../../proofs/RasterExport.v#projection_agrees) covers all
inputs and crops. Separate lemmas bound
[sample accesses](../../proofs/RasterExport.v#sample_bound) and
[output octets](../../proofs/RasterExport.v#projected_wire_bytes).

The [authorization theorem](../../proofs/RasterExport.v#source_to_recipient)
connects a successful handoff to the selected request, the exact preview,
the live grant and the independently resolved output. Decoding reconstructs
the preview. The [converse](../../proofs/RasterExport.v#no_hidden_extension)
rules out extra bytes or noncanonical encodings. Every confirmation consumes
the pending review, including a refused one. Holding the request, approval,
endpoint and capacity fixed,
[equal projections](../../proofs/RasterExport.v#equal_preview_equal_observations)
give identical release bytes, ordered authorization decisions, modeled
helper effects and final state. Invalid input gives no release. The model
starts with a selected queue entry and treats the holder action and adapter
binding as trusted inputs. Its decisions exclude parser timing, compiler
branches and instruction counts.

The [native interface](include/vos_raster_export.h) requires a disjoint
output buffer, capacity and authority from the trusted adapter.
Confirmation checks every binding field against the live request before
encoding. The adapter must authenticate the association between that
authority and the actual buffer. In the [effect model](../../proofs/RasterExport.v#transitive_effects)
each helper may access only the logical objects of the corresponding
grant, epoch and role. Delivery models the endpoint reading the successful
prefix. The native service stops at writing that prefix.

Run `python3 tools/run.py test --only test_raster_` in a provisioned Linux
or WSL guest.

- The [native tests](../../tools/tests/test_raster_export.py) check the
  queue, approval, substitution of each endpoint field, replay and visible
  bytes. The [branch observer](test/test_raster_branches.c) compares ordered
  Clang coverage edges on a fixed-layout pair with different image IDs.
  A compiled mutant adds a silent branch on that ID. Equal output is
  required before reporting a branch difference.
- The [field check](../../tools/tests/test_raster_effects.py) expands direct
  calls from confirmation through comparison, dimensions, encoding and
  cancellation using Clang's C syntax tree. It resolves immutable local
  pointers at each call site and compares reads, writes and pointer arguments
  with the reviewed field sets. Controls change a resolution, add an output
  read, reference global data and reassign an alias. This check collapses
  array indices and considers all syntactic branches. It cannot prove
  address bounds, control dependence or pointer provenance.
- The [extracted comparison](../../tools/tests/test_raster_proof.py) strictly
  compiles the proof, rechecks it with `rocqchk` and runs the Gallina service
  through OCaml extraction. It consumes the native vector format and checks
  the complete preview, wire, denial, replay and recipient outcomes. A
  changed wire byte must fail comparison. The OCaml integer mapping is
  confined to this bounded test.

These results use FreeHold's Gallina definitions. They import no HoldFast law.
The [remaining integration](../../PLAN.md#production-security-qualification)
needs the checked source elaboration and actual pointer bindings, the
C-to-Gallina simulation and installed control and value correspondence on
all exits. The fixed-layout branch comparison cannot establish the timing
or history policy. Decoder containment, trusted display, one-shot recovery,
the linked endpoint and the joint disclosure budget still require their
own evidence.

## Joint history trial

Q50b-i uses the [joint budget](../../docs/spec.md#r-05-156d) and
[separate timing authority](../../docs/spec.md#r-05-156c) on finite,
deterministic executions. Supply every protected world in the declared
population for one public context and causal strategy. Check every prefix.
An observer's next request depends only on its prior view and public input.
Its metadata must be reproducible from public history, requests, delivered
payloads and the named disclosure history. The platform's protected timing,
progress and faults must also agree across content changes for equal actions
and allowed timings. Preserve ordered silence, multiplicity and termination.
Count distinct **joint** disclosure histories against lifetime and interval
limits, including renewal and reset. Check the useful raster handoff and
reject unlicensed time, correlated leaks, replenished credit, an extra
secret-dependent action or branch, and a visible difference hidden by a
missing world. A finite comparison establishes no universal, randomized,
durability or installed-roster result.

The [joint disclosure proof](../../proofs/JointDisclosure.v) covers any
nonempty finite list of distinct raster worlds with one trace each and one
public schedule. The [decision](../../proofs/JointDisclosure.v#accepts)
checks the horizon, termination padding, grant handles, scoped occurrences,
payloads and both budgets. It invokes the modeled raster confirmation with
the scheduled grant, approved preview and matching endpoint. Scheduling
assumes that these approvals and endpoints already exist.

[Replay](../../proofs/JointDisclosure.v#accepted_replay) reconstructs every
accepted prefix from its permitted packets and time disclosures. The same
three tables implement the observer strategy, metadata and protected platform
responses across all worlds. [Equal requests](../../proofs/JointDisclosure.v#actions_determine_platform)
fix the platform even across different authorized contents and times.
[Weighted replay](../../proofs/JointDisclosure.v#joint_distribution)
preserves arbitrary weights on finite atoms of that population, including
correlations and repeated observations.
[Joint support](../../proofs/JointDisclosure.v#joint_support_composes)
is bounded by the product of past and suffix support. At fixed content,
[every prefix](../../proofs/JointDisclosure.v#accepted_prefix) satisfies the
lifetime bound on complete views. Fixing prior disclosures also yields the
[interval bound](../../proofs/JointDisclosure.v#interval_coalition_bound).

The [comparison](../../tools/tests/test_joint_disclosure.py) supplies the
Python trial's complete source bytes, crops, schedules, arrivals and traces
to Gallina and compares decisions and prefix counts. This is a differential
test. Completeness of world enumeration, physical observer coverage, admission
and delivery, production randomness, durable credit and the final roster
remain open.

## Backup and migration trusted screens

[trusted_screen.c](src/trusted_screen.c) implements the bounded, GC-free C17
trusted-path backup export, user-data restore, and device-migration screen
controllers specified in [BackupTrustedScreen.v](../../proofs/BackupTrustedScreen.v)
and [the backup and migration contract](../../docs/implementation/contracts/backup-migration.md).
[The public header](include/vos_trusted_screen.h) defines the distinct flows,
caveat acknowledgments, one-use consent witnesses, and screen state machines,
linking against [backup.c](../backup/src/backup.c) for canonical `RecoverySecret-v1`
coding and [crypto_core.c](../storage/src/crypto_core.c) for SHA-256 and
HMAC-SHA256.

## Components and invariants

- **Distinct trusted flows and gate** (`vos_ts_trusted_path_set_gate`,
  `vos_ts_issue_witness`, `vos_ts_verify_and_consume_witness`): Requires an
  unlocked device, active trusted-path hardware latch, live primary credential
  (plus receiver credential for migration), and non-app origination, refusing
  `VOS_TS_FLOW_SYSTEM_ROLLBACK` (`R-10-038`, `R-10-040`).
- **One-time `RecoverySecret-v1` display and canonical entry**
  (`vos_ts_format_recovery_display`, `vos_ts_export_show_secret_once`,
  `vos_ts_restore_enter_recovery_secret`, `vos_ts_wipe`): Renders 16 uppercase
  4-digit hex groups (79 chars + NUL) once per export, rejects redisplay,
  decodes strictly canonical 64-char uppercase hex via
  `vos_bk_decode_recovery_secret` without an app parser, and clears display
  and secret buffers via volatile writes on completion, cancel, lock, or fault
  (`BM-KEY`, `BA-DISPLAY`).
- **Mandatory caveats and non-truncated root confirmation**
  (`vos_ts_export_authorize`, `vos_ts_restore_authorize`,
  `vos_ts_migration_present_roots`, `vos_ts_migration_confirm`): Enforces the
  `R-17-054a` off-device trade warning on export (`BA-RESIDUAL`), surrendered
  freshness and explicit discard-loss warnings on restore (`BA-SCHEMA`), and
  complete non-truncated quoted receiver-root rendering and confirmation after
  mutual appraisal (`BA-MIGRATE`).
- **One-use bound HMAC consent witnesses** (`vos_ts_trusted_path_lock`,
  `vos_ts_trusted_path_restart`, `vos_ts_witness_to_bk_consent`): Binds each
  witness to flow, unlocked profile, device generation, object/snapshot,
  destination, plan, discard flag, and receiver-root digest under HMAC-SHA256,
  expiring on lock, restart, binding change, or consumption (`BA-CONSENT`).

## Validation

Run `python tools/run.py test --only test_backup_trusted_screen` on Windows
(pure-Python reference oracle and proof-surface checks) and
`python3 tools/run.py test --only test_backup_trusted_screen` in WSL Linux
(additionally compiling [src/trusted_screen.c](src/trusted_screen.c),
[backup.c](../backup/src/backup.c), [crypto_core.c](../storage/src/crypto_core.c),
and [test/test_trusted_screen.c](test/test_trusted_screen.c) under GCC C17
ASan/UBSan and Clang strict C17, and executing 12 compiled behavioral mutants).
