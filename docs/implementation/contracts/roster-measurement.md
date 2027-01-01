# Composed-roster measurement instruments

This contract fixes the host-authorable instrumentation for M7.2 and M7.3 before
implementation. The [checklist](../../../PLAN.md)
owns their final acceptance: both still need M7.1's accepted composed roster and
its workload captures. The instruments analyze supplied observations; they do not
establish that a producer observed the machine completely or truthfully.

## Shared capture boundary

When the M7.2 and M7.3 workload and observation interval coincide, collect
their required producer observations in one execution of the accepted installed
image. Project each capture from that execution and bind its own bytes and
identity independently. Incomplete observations or distinct workload boundaries
still require their own complete capture. Each instrument retains its own
accounting and verdict.

Each instrument reads a JSON capture and a separately supplied expected-identity
JSON object. The latter contains `roster_revision`, `image_sha256`,
`composition_sha256` and `capture_sha256`. The revision is a full Git object ID;
the digests are SHA-256 hex strings. The capture's `identity` contains the first
three fields and must match. Its actual file bytes must match `capture_sha256`.
The report preserves these identities and identifies its implementation inputs.
Hashes bind inputs; they do not establish producer authenticity or boot acceptance.

Both captures carry `schema_version: 1`, `complete: true`, and
`window: {start_tick, end_tick, tick_hz}`. The observation interval is half-open,
start inclusive and end exclusive, with positive duration and tick frequency.
Ticks, counts, bytes and costs are integers, never booleans, floats or negative
values. Objects have their declared fields only, and identifiers are nonempty.
Unknown fields, duplicate JSON keys, missing fields, repeated identifiers, invalid
domains and identities, and unfinished captures are refused. Completeness is a
producer assertion checked structurally, not an independent measurement.

The verdict distinguishes malformed input (exit 2), a well-formed capture exceeding
declared limits (exit 1), and a capture within the checked limits (exit 0).
Every report keeps milestone acceptance open and states its host-analysis scope.
Rates are exact numerator/denominator pairs; no rounded value decides a limit.
Fixtures are synthetic. No fixture becomes a member of the accepted roster.

### Check captures from one observation window

```console
python tools/run.py ring-measurement rings.json --expected-identity rings-expected.json --allocation-capture churn.json --allocation-expected-identity churn-expected.json --json
```

The [shared check](../../../tools/vos/roster_measurement.py#join_allocation)
requires independently bound captures with identical roster revision, image,
composition, start tick, end tick and tick frequency. It keeps both sets of
input digests. A mismatch or incomplete input returns exit 2 without reporting
partial measurements. On valid input, `ring_verdict` and
`allocation.within_declared_limits` retain each decision. The top-level
`verdict` and exit code report whether either instrument found a limit excess.
The [controls](../../../tools/tests/test_ring_measurement_join.py) cover all
four limit outcomes and independently valid captures from different windows
or compositions.

The producer still needs to establish that the two inputs cover the same
execution and workload. Use the individual commands for distinct windows.

## Allocation churn

The capture contains `domains`, `teardowns` and `sweep_quanta` arrays.

- A domain has `id`, `period_ticks`, `background_ticks_per_period` and
  `quarantine_capacity_bytes`. These positive composition constants define an
  independent accounting bucket, with background time at most its period. A
  producer aggregates domains sharing one reservation before supplying a bucket.
- A teardown has a unique `id`, `domain`, `retire_tick`, `reuse_tick`,
  `swept_capability_bytes` and `quarantined_bytes`. It records a kernel-mediated
  teardown and its attributed capability-bearing footprint. Both endpoints must
  be inside the observation boundary, allowing reuse at its exclusive end. A
  nonempty quarantined extent has a positive residence interval.
- A sweep quantum has `domain`, `start_tick` and `end_tick`, with positive duration
  entirely inside the observation boundary. Same-domain quanta cannot overlap.

Periods start at tick zero; both observation endpoints align with every supplied
domain's period. The capture begins and ends without outstanding quarantines and
includes all sweep service. Empty teardown and quantum arrays can represent zero
activity, but an absent accounting-domain set cannot.
Positive attributed swept bytes require at least one recorded sweep quantum in
that domain; this structural check does not establish coverage of those bytes.

The analyzer reports teardown counts and exact rates, total/mean/maximum attributed
swept bytes, and peak simultaneously quarantined bytes. `quarantine_peak_tick`
locates the earliest positive quarantine maximum in absolute captured ticks,
both overall and per domain. Each domain's `sweep_peak_period_start_tick` gives
the tick-zero-anchored start of the earliest period attaining its positive sweep
maximum. Both locations are `null` when the corresponding peak is zero.
Half-open residence
intervals release bytes before another retirement at the same tick. The footprint
is an attributed teardown measurement, not a charge for a second shared sweep.
Actual sweep time is counted once from the quanta, split across every period it
overlaps, and compared per period with the declared background reservation. A low
whole-window average cannot excuse an overfull period. Peak quarantine usage is
compared with the declared pool capacity.

Acceptance cases cover zero activity, exact capacity and time equality, overlapping
quarantines, adjacent release/retire boundaries, a quantum spanning periods, a
burst exceeding quarantine capacity, and per-period service excess hidden by a low
average. Malformed timing, open retirements, duplicate/unknown identities and
changed capture bytes must refuse. These measurements serve R-08-008a; they change
no containment bound, reservation or reuse rule under R-08-006 through R-08-008.
Observed reuse times supply no proof that retired authority is dead.

### Scalar retirement observations

The [scalar lifecycle observer](../../../tools/vos/scalar_join.py#observations)
pairs a supervisor RETIRE request with the kernel's initial bitmap load, store,
fenced readback and sequence-last acknowledgment. It reads one exact-width
untagged word at each named instruction. The store must preserve every prior
bit and add exactly the old grant mask selected by the scalar composition. The
readback must match the store. Each row reports the words and trace orders,
added grant mask, request and acknowledgment orders, epochs, member mask,
acknowledgment clock sample and status. A successful acknowledgment advances
the epoch once, reports the retired phase and removes the selected members from
the started set. The focused host controls exercise the bitmap transition and
refuse changed bits, wrong memory effects and incomplete or ambiguous order.

The [scalar integration contract](boot-roster.md#2a-scalar-integration-and-producer-joins)
keeps the private copy-service allocation continuously owned. Its clear loop
erases data and tags while the abandoned image is retired. The scalar observer
reports the cleared extent and the trace orders of the reset boundaries and
completion attempt on the same retirement sequence. It requires one untagged
zero store at the named clear instruction for each consecutive eight-byte
granule, after the bitmap readback and before the completion attempt and its
acknowledgment. Its host controls distinguish a fully observed reset followed by
successful or incomplete retirement from missing, repeated, misplaced and
misordered stores. The
[kernel's replacement path](../../../kernel/README.md#bounded-scalar-effects-and-fault-restart)
installs disjoint fresh roots and keeps the retired bitmap bits set. Neither
observation provides the corresponding retired extent's reuse tick or the
scheduled sweep's attributed footprint and service. Trace order sequences
operations. The acknowledgment clock sample serves the reactor's backoff.

The full producer joins these observations to the installed allocator and
sweeper using the retired allocation identity and the composition's accounting
bucket. It records the tick and extent bytes entering quarantine at retirement,
the completion of the containment barrier, and the tick when that same extent
returns to the reusable pool. For each scheduled sweep quantum it records the
dispatch and stop ticks. Completed groups in the post-barrier pass supply
coverage and footprint attribution, while the quantum's service includes time
spent on a group discarded at preemption. Use the composition's tick frequency,
periods, background reservations and quarantine capacities for the whole
observation window.

A complete capture requires both endpoints of every quarantine interval in that
window and all sweep quanta charged to it. Missing clock or reservation inputs,
an open quarantine, an unmatched retirement or reuse, and a trace cut before
the observation ends withhold `complete: true`. A cutoff after installing
replacement roots and a retirement whose only completion evidence is a changed
epoch are refusal controls for the capture producer. The bounded scalar run
supplies retirement evidence for this join. The full-roster capture and M7.2's
limits verdict remain open.

The [qualified scalar join](../retained-evidence/m71b-scalar-source-receipts-20261203/manifest.json),
SHA256 `0c58bdf03bcc9b3cc8d023fffc86522bac6a5e245ab4ce5a44fa6c5d6964376c`,
records the initial bitmap read, publication and readback before clearing
the 524,288-byte private copy allocation on Sail. Both the normal and
incomplete cases report the next epoch after clearing the span. Only the normal
case acknowledges successful retirement.

#### Scalar allocation capture projection

The bounded scalar adapter joins a single successful [scalar target case
record](../../../tools/vos/scalar_join.py#execute_case) to independently supplied
allocator and sweep observations. It does not rerun the target observer or
establish producer truth. Its descriptor and ledger are closed JSON objects;
the case reader consumes the named producer fields and leaves unrelated
measurement metadata opaque.

```console
python tools/run.py allocation-churn --project-scalar EVIDENCE --case CASE --ledger LEDGER
```

- The descriptor contains integer `schema_version` (1), `case_sha256` and
  `ledger_sha256`, binding the exact case and ledger bytes supplied separately.
- The case must report `ok: true`, successful process and HTIF termination,
  matching image digests, no boot findings, no timeout and the current
  `observations` result. The result must report `ok: true`, no retirement finding,
  exactly one `retirement_acknowledgments` row with status `OK` and ordered
  request, initial bitmap read, publication, readback and acknowledgment.
  Verify the nonempty added mask, preservation of prior bits, matching
  publication/readback, nonempty member mask and single epoch advance. The
  `copy_reset` record must name that sequence and place the nonempty clear and
  completion attempt between readback and acknowledgment.
- The ledger contains integer `schema_version` (1), matching `image_sha256`
  and `trace_sha256`, `window`, `domains`, `sweep_quanta` in the analyzer's
  format and one `allocation` object. The allocation contains the analyzer's
  teardown fields and additionally `sequence`, `members`, `request_epoch`,
  `reported_epoch`, `added_bitmap_mask`, `span_base` and `barrier_tick`.
  The sequence, members, epochs and mask must match the case. The retired
  extent has positive bytes, does not overlap the private cleared span, and
  lies in the unsigned 64-bit address space without wrap. Retirement, barrier
  and reuse are ordered within the window with positive residence; positive
  attributed sweep bytes require a recorded quantum in that domain overlapping
  the barrier-to-reuse interval. The ledger must supply the clock frequency,
  periods, reservations and all these coordinates explicitly; the private
  clear count and acknowledgment clock do not supply them.
- Emit only a bounded projection of `window`, `domains`, `teardowns` and
  `sweep_quanta`, with separate input digests, case image/trace identities and
  the joined allocation and observed retirement/reset coordinates retained.
  The report has `milestone_acceptance: open` and no `complete: true` assertion;
  it cannot be substituted for a full-roster capture. Limits excess is left to
  the capture analyzer. The ledger producer must still establish complete
  allocation and sweep attribution, exact observed ticks and correspondence to
  the accepted installed roster.

Focused controls require a matched finite projection with unequal private reset
and retired extent sizes; reject stale descriptor bindings, a different trace
or image, missing observations after exit cutoff, failed or incomplete
retirement, epoch-only retirement, wrong retirement identity, overlapping
private and retired extents, open reuse or missing clock/sweep evidence.
Malformed projection inputs produce a diagnostic and no projection.

## Ring parameters

The capture additionally contains `declaration_sha256`,
`cost_unit: "declaration_units"`, and a nonempty `rings` array. The digest must match
the actual bytes of [the ring declaration](../../../interfaces/ring-reference.json),
whose existing reader owns each world's capacity, batch and operation constants.
The analyzer reads these constants instead of restating a second table.

A ring has a unique `ring_id`, a declared `world`, and a nonempty `activations`
array. An activation has `tick`, `queue_high_water`, `notifications`,
`activation_overhead_cost` and `requests`. Ticks strictly increase within the
observation window. The high-water observation covers the interval from the window
start or previous activation through this activation; it is a producer-supplied
maximum, not a maximum reconstructed from sampled indices. Any tail after the last
activation is unmeasured and remains explicit in the report.

Each request has `operation`, `validation_cost`, `device_service_bound`,
`cancellation_cleanup_cost`, `completion_publication_cost`, `payload_bytes`,
`segment_count` and `notifications`. The operation names a declaration member;
its recorded charges, payload, segments and generated notifications are compared
individually with that member's declared bounds. The whole batch respects the
world's `max_batch_size` and every represented operation's `max_requests_drained`.
This conservative mixed-batch check claims no more concurrency than each record
allows. Queue high water respects the world's capacity.

Activation cost is the sum of the four recorded request charges and the activation
overhead charged once, compared with the declared slot budget. Empty drains are
permitted and still charge their overhead. Activation `notifications` records
observed hints for cadence independently of the per-request generated counts:
R-12-096 permits spurious and coalesced notifications. This instrument implements
no notification counter in the ring and proves no lost-wakeup property.
Each activation's observed count covers the interval ending at that activation,
starting at the prior activation or the window start. The rate denominator is the
observed span from window start to the last activation, exposed as
`observed_interval_ticks`. An observation only at the window's starting boundary
has no elapsed span and reports a null rate. An unmeasured tail cannot reduce the
reported observed cadence by entering its denominator.

The report gives per-ring queue/batch maxima, per-operation accounting, activation
costs and remaining budgets, observed notification totals and exact rates, and
activation gaps. Cost units are the declaration's abstract units; tick frequency
does not convert them into measured cycles or target WCET. R-12-101's composed
progress proof and executable capture producer remain separate obligations.

Acceptance cases cover declared-bound equality and one-past violations, mixed
operations, per-operation drain limits, payload/segment/cost/notification excess,
overhead that alone exceeds the slot, an empty spurious drain, strict chronology,
unknown worlds/operations, duplicate rings, and stale declaration/capture identity.
Independent multi-ring and multi-world comparisons check that each ring consumes
its own world's bounds and observation span, including reordered operation-record
fields with their corresponding values.
Observed maxima and cadence describe only the supplied finite capture.

### Partial batches at the end of a burst

[3FS separates queue depth from batching delay](https://github.com/deepseek-ai/3FS/blob/main/src/lib/api/UsrbIo.md#hf3fs_iorcreate4).
For each admitted batching policy in M7.3, publish one independent request
and, where distinct and nonempty, one fewer than a full batch. Stop arrivals.
Exercise the last publication on both sides of the consumer's arm and recheck
with coalesced hints. Withhold new credits in a separate case. Follow each
accepted request by identity through service and terminal publication within
its declared progress bound, or its explicit bounded failure where permitted.
Keep transactions indivisible. No extra slot, priority boost or further
arrival may be needed to drain a partial batch.

Bind the producer and consumer observations to the same scheduled image.
An unmeasured tail, queue maximum or notification count cannot establish
progress. Reject a trace in which the last request remains pending past the
bound even if every observed activation fits its budget.

#### Checking isolated bursts

For an isolated experiment supply the usual activation capture and expected
identity, plus two JSON files. Use a separate capture per policy on each ring.

```console
python tools/run.py ring-measurement capture.json --expected-identity expected.json --bursts events.json --policy policy.json --json
```

Both extra files carry the same `capture_sha256` and a `rings` object keyed
by exactly the measured ring IDs. The independently supplied policy also
binds `bursts_sha256`, the digest of the events file. Each policy entry
supplies `batch_size`, the positive `bound_ticks` from publication through
terminal publication and the boolean `allow_failure`. The policy may narrow
the declared maximum batch size. The events file asserts `complete: true`.
Each ring lists disjoint bursts in time order. Each burst contains a boolean
`withhold_credits` and an ordered `events` array.

Every event has a `kind` and a `tick` in the capture window. Array order
resolves ties. The markers are `arm`, `recheck`, a single coalesced `hint`
after the last publication, and a `credit` before service in the replenishment
control only. Each `publish`, `service`, `complete` or permitted `fail` also
carries a `request_id` string unique to one request in the burst. Service
events occur in the measured activation's request order at its tick.
The [analyzer](../../../tools/vos/ring_bursts.py#analyze) checks the
single-drain experiment against every activation, including its request
count, queue high water and hint count. Each size runs with and without
replenishment, with the last publication before arm, between arm and recheck,
and after recheck. The [generated cases](../../../tools/tests/test_ring_measurement_bursts.py)
include a late terminal event and a missing terminal event on captures
whose activation costs fit.

The maximum reported latency covers these supplied events. The executable
producer still owes complete attribution of the ordered events to actual
requests, the admitted policy and schedule, and evidence of no extra service
or priority boost. Ordinary captures allow empty drains and spurious hints.

### Scalar executable observations

The [copy-ring trace reader](../../../tools/vos/ring_trace.py#observe_copy_ring)
reads every committed head and tail byte store for one initialized scalar copy
ring. The layout identifies the initialization and publication code, the ring
bytes, the interrupt-file send word, the recipient identity and a drain
checkpoint. It also identifies the two index load sites in the take adapter,
the fixed caller's length and request outputs and the compiled take snapshot's
instruction range. The adapter reads the head and tail in order as untagged
bytes. The reader checks the two reads against the preceding index stores and
records every take's entry, epilogue and sampled indices. Equal indices
identify an empty sampled queue. A take with unequal indices can reach the
epilogue without publishing, and a checkpoint can cover a window with no take.
Each checkpoint closes a drain interval. The report retains the queue high water,
takes and matching sends after the final checkpoint through HTIF success as a
trailing interval. Occupancy at the final checkpoint carries into this interval.
The terminal write leaves the interval without a drain checkpoint.

A completed take requires a nonempty snapshot, one untagged 64-bit length
store and one untagged 32-bit request store before the adapter publishes the
tail. The reader records the request and payload length for each completion,
queue high water and retired-instruction orders of send writes to the recipient.
Each repeated post has its own order even when the interrupt file coalesces
the pending bit. The scalar take path owns the tail publication. The reader
refuses a head publication during a take, missing or invalid index reads,
unmatched or duplicate output stores, invalid index updates, multiple send effects
under one instruction, missing initialization, an incomplete trace and a failed
HTIF exit.

The [image-bound reader](../../../tools/vos/ring_trace.py#observe_bound_copy_ring)
accepts the exact scalar ELF and raw trace against independent expected digests.
The descriptor supplies the scoped routine and checkpoint addresses, writable
ring and output addresses, notification MMIO and queue bounds. The reader checks
these extents against the loaded image, requires the trace to enter at the ELF
entry and checks every retired word against loaded code before reporting the
drains. Its focused controls include changed instruction words and changed
index reads with recomputed raw trace digests, shifted entries, and code, data
and device placement refusals.

For a timed drain, the layout supplies the composition clock's aligned 64-bit
MMIO address and names the drain checkpoint at the clock load instruction.
Each visit to that instruction must produce exactly one untagged read from the
clock word. Observed ticks must strictly increase across drain checkpoints.
The report keeps both the clock reading and the instruction order, along with
the queue and notification observations for each checkpoint. A layout without
a configured clock reports instruction order only. The full producer still
needs the installed scheduling and workload boundaries, clock frequency, and
per-request charges to emit a ring-parameter capture.

The submit argument layout enables per-request accounting on the scalar path.
The reader follows the submit adapter from entry to epilogue and reads its
generation, request ID, operation number and payload length at the named ABI
spill instructions. The stores must have the expected widths and positions in
one stack frame. The named head store instruction must publish the next
index, giving each accepted submission its publication order. A completed
take must match the request ID and payload
length of the oldest outstanding publication. Refused submits supply no
publication, and outstanding requests remain visible across checkpoints and at
termination. A request ID reused after completion receives a distinct
publication order. The operation number describes the submitted ABI argument.
Interpreting it against the installed declaration and recording the relevant
charges still require the roster capture producer.

The [focused replay](../../../tools/tests/test_ring_trace.py) checks the reader
against the [retained standalone notification run](../retained-evidence/holdfast-q25bb-standalone-runtime-20261125/manifest.json).
That run supplies instruction-order coordinates for the adapter's entry and
epilogue and a nonempty sampled queue. The observer derives the completed
request and payload length from memory effects at the caller's assembled output
addresses and matches them to the submitted arguments and head publication.
Focused controls refuse missing spills, mixed frame addresses, repeated head
publication, a missing write at the head store and a take attributed to another
request. The image-bound reader
refuses a submitted payload length that differs from the take even when the
test supplies the changed trace digest. The take, drain and terminal observations
also reproduce for both standalone development ELF replicas, using the image and
trace digests in the [notification report](../retained-evidence/holdfast-q25bb-standalone-runtime-20261125/report.json.archive.gz)
and the [archived image envelope](../retained-evidence/holdfast-q25bb-target-envelope-20261126/archived-notification-envelope.json).
The [retained fixed-package replays](boot-roster.md#fixed-package-image-observation)
supply two translated images with separate caller and copy-service executable
loads. Both layouts reproduce the queue high water, completed request,
notification orders and terminal observation. For each layout the reader
refuses a changed caller or service instruction after rehashing the raw trace.
The roster measurement still requires accepted composition identities, actual
activation boundaries and clock ticks, complete per-request charge observations
and workload captures across the roster.

#### Scalar ring capture projection

```console
python tools/run.py ring-measurement --project-scalar EVIDENCE --charges CHARGES --elf IMAGE --trace TRACE
```

The command projects one timed scalar replay into one element of the analyzer's
`rings` array. It reads separate layout and charge evidence in JSON and requires
the corresponding ELF, raw commit trace and current ring declaration. It reads
the trace without loading it in full and releases the projection only after the
terminal write and the digest of the exact bytes read match the supplied evidence.

- Both evidence objects contain `schema_version` (1), `elf_sha256`,
  `raw_trace_sha256` and `declaration_sha256`. The layout evidence also contains
  `ring_id`, `layout` and `charge_evidence_sha256`, which binds the exact charge
  evidence bytes. The charge evidence also contains `cost_unit`
  (`declaration_units`) and `activations`.
- The layout contains `ring_base`, `send_address`, `notification_identity`,
  `tohost`, `length_output`, `request_output`, `drain_checkpoint` and
  `drain_clock_address`. It supplies `initialize`, `submit`, `take` and
  `take_snapshot` as half-open address pairs with an implicit four-byte step.
  `take_index_loads` gives the ordered head and tail load addresses.
  `submit_stores` gives the ordered generation, request, operation and payload
  length spill addresses, and `submit_head_store` identifies the head publication.
  All coordinates are JSON integers.
- Each activation provides `trace_order`, `activation_overhead_cost` and
  `requests` in observed drain order. Each charged request provides
  `publication_order`, `validation_cost`, `device_service_bound`,
  `cancellation_cleanup_cost`, `completion_publication_cost`, `segment_count`
  and `notifications` in observed completion order. The evidence provider
  supplies the request charges and activation overhead in declaration units.

The projection takes ticks, high water and aggregate sends from the bound trace.
It reads each completed take's payload length and selects its operation by the
observed submit ordinal in the exact `ring_reference` declaration. Missing,
surplus or misattributed charge records, unbound bytes, and activity or
outstanding work after the last checkpoint refuse the projection. A charge that
exceeds its declared bound is preserved for the analyzer's limits verdict.

The JSON report includes the layout evidence, charge evidence, ELF, raw trace and
declaration digests, terminal instruction order and the projected `ring`. The
full capture producer still owns workload boundaries, tick frequency, accepted
roster identity and completeness across all installed rings. The evidence
provider must bind the charges to their executable sources for M7.3 acceptance.

### Timed copy visits and reclamation

```console
python tools/run.py boot measure-copy --build BUILD --ccomp CCOMP --out out/copy-visits
```

Supply the absolute focused simulator directory and qualified compiler in the
guest and choose a fresh output directory. The [producer](../../../tools/vos/copy_measurement.py#run)
lowers the [current copy handoff](../../../tools/composer/README.md#current-copy-handoff)
once and checks the complete service body and exported addresses at both
placements. Each image records the drains and a subsequent grant retirement
in one execution. Both returned HTIF 0.

The scalar caller submits bursts of one, seven and eight single-byte requests.
Within each burst the operation ordinals alternate between `read_extent` and
`write_extent`. These exercise copy and accounting only. Each policy includes
one empty drain. At both placements, handling the same 16 requests one at a
time used 17 visits totaling 5,120 CLINT ticks. An eight-request limit used
four visits totaling 4,944 ticks. Each policy issued three notifications.
The upper placement also filled the 64-element queue four times, refused
one further submission each time and wrapped both indices.

Each visit starts its clock before initializing the slot budget and ends
after checking the returned bytes. The caller debits one declaration unit of
overhead and reserves all four declared costs before each nonempty take.
The [observer](../../../tools/vos/copy_measurement.py#measure) checks the target's
read, subtraction result and write against the declaration, matches the
notification decision and device store to the publication, and joins the
FIFO delivery to its charge. The smallest remaining balance was 8,111 units.
The clock excludes submission and inter-visit time. These totals provide
neither end-to-end latency nor worst-case execution time.

The first request of each burst reads from an eight-byte grant. After the
final visit, the privileged caller saves tagged copies in two separate
blocks, sets the revocation bit, reads it back and clears registers. The
[reclamation reader](../../../tools/vos/copy_sweep.py#Observer) checks each
granule read and revoked tag clear, the surviving tag masks, zeroing and
bitmap restoration. The 16,384-byte stack and 128 bytes of explicit holders
took 513 and five ticks to scan. Both images measured 536 ticks between
the pre-retirement and post-release clock reads. Stale copies lost their
tags, adjacent live copies retained theirs and a fresh grant read zero
before its first write. The caller serializes these scans itself. Installed
holder completeness, kernel barriers, scheduled sweep capacity, allocator
quarantine and the composed workload remain open.

#### Replay both measurements from the retained images

```console
python tools/run.py ring-measurement --replay-copy --sweep-budget-ticks 518 --quarantine-bytes 8 --json
```

The [offline replay](../../../tools/vos/roster_measurements_runner.py#analyze_retained_captures)
reassembles the two images, checks the physical loads, observer sites and
separate charge records and streams each saved trace once. The retained
report supplies the expected captures independently of the replayed effects.
For this trial, the revision identifies the commit retaining the images.
The composition digest covers the profile and ring declaration digests,
layout, observation sites, visit schedule and supplied trial bounds.
Each analyzer checks its own capture digest. The two captures for a placement
must agree on the image, revision, composition and window.

Each trial period starts at the first visit's clock sample and ends at the
reuse clock. Both analyzers use ticks relative to that first reading.
The report retains the original clock coordinates. The CLINT frequency
comes from the bound profile's clock divided by its instructions per tick.
Both placements used 518 scan ticks and quarantined eight bytes for
536 ticks. The example sets both trial limits at equality. Decreasing
either by one fails the allocation comparison while the ring charges
remain within their limits. The upper run includes its additional full
queues in the analyzer and excludes them from the matched policy comparison.

The [replay controls](../../../tools/tests/test_roster_measurements_runner.py)
check the two verdicts, timing, missing service and changed charges.
The [effect controls](../../../tools/tests/test_copy_measurement.py)
check changes with recomputed trace digests and an independent scalar
projection. The standalone runs establish no scheduled background
reservation, installed allocator capacity or accepted roster identity.
[Qualified copy-service visits and reclamation on Sail](../retained-evidence/m72-m73-copy-visits-20261224/manifest.json), SHA256 `a2bf6f643fccd315cc889cb31bbd7ac44c8bc8850c38b88ffe59a4412fd09ea4`.

#### Reconstructing the two swept spans

The [holder reader](../../../tools/vos/copy_sweep.py#_HolderImage) starts
with the writable physical data loads used by the ring observer. It treats
the initial stack and saved-grant bytes as untagged. Every store into these
disjoint, block-aligned spans before retirement updates the affected bytes
and the containing granule's tag. The reader checks every granule fetched
by the post-barrier scan against this reconstruction, including untouched
bytes. The reclamation checks still require the observed tag clears, preservation
of the other values and tags, and the expected group results.

For each span, `holder_history` reports its address, checked bytes,
pre-retirement stores, distinct written granules, tags at retirement and
tag clears. The [controls](../../../tools/tests/test_copy_measurement.py#_refusals)
change loaded bytes in the scan and alter a prior store's value or tag while
preserving the reported group mask. This comparison covers the two holder
spans selected by the scalar caller. A complete roster still needs an
independent inventory of holders and the installed retirement barrier,
allocator and scheduled sweep.

#### Publication through the caller's last read

```console
python tools/run.py ring-measurement --replay-copy --sweep-budget-ticks 518 --quarantine-bytes 8 --response-budget-ticks 77880 --json
```

The [response observer](../../../tools/vos/copy_measurement.py#_Bursts)
checks the same two executions during the charge and reclamation pass.
The [adapter](../../../components/copy-service/src/atomic_target.s) arms
once per burst and rechecks two equal indices. Every submit samples the
current pair. The first successful publication consumes the armed bit and
causes one send. The atomic read, clear and register result must agree
at one instruction. Later publications see zero. A full queue still has
the refused submit's index reads. The observer requires the declared
generation and follows each publication by instruction order across
repeated request IDs and index wrap.

The response record gives the elapsed ticks from head publication to
take entry, tail publication and the caller's final read of the delivered
byte, request number and length. Each endpoint uses its zero-based
instruction order divided by the bound profile's instructions per tick,
rounded down independently. In these uninterrupted executions the
[simulator](../../../model/c_emulator/riscv_sim.cpp) ticks after each
group of retirements. Every measured CLINT sample through reuse must
match this interpretation. Wait states and other schedules require their
own timing evidence.

The [replay](../../../tools/vos/roster_measurements_runner.py#analyze_retained_captures)
compares the matched bursts and deliveries at both placements. The optional
trial budget applies through the last caller read, including the upper
image's additional full queues. A late response identifies the publication
and fails the trial independently of activation and allocation charges.
Without the option, `within_budget` is null. These runs cover publication
after recheck with no further arrivals needed after the last publication.
The other arm interleavings, credit cases, installed schedule and declared
progress bound remain open.

#### Checking the served visit for every publication

```console
python tools/run.py ring-measurement --replay-copy --monitor --sweep-budget-ticks 518 --quarantine-bytes 8 --response-budget-ticks 77880 --json
```

The [host monitor](../../../tools/vos/ipc_monitor.py#analyze) checks both
retained placements after replay. It expands the [caller's workload](../../../tools/vos/copy_measurement.py#schedule)
from the bound ring declaration, including idle visits. It matches
measured visit windows, queue depth, batch size and charged work, then
follows each publication through take entry, slot reclamation, tail
publication and the caller's last read. Request numbers repeat within
one generation. Use the publication position and placement to distinguish
them. The session remains unobserved.

The trial limit is inclusive and required for this mode. A late read
fails the trial even when the tail store is timely. The monitor preserves
failures from either placement and produces no request verdicts on malformed
input. These measurements cover the standalone caller. Its tail store
does not observe a separate completion ring.

The [short histories](../../../tools/tests/test_ipc_monitor.py#_prefixes)
exercise the [per-request checks](../../assurance/proof-reuse/systems.md#checking-each-scheduled-request)
independently. Report an illegal edge even with a missed visit. A silent
trace needs continuous coverage past the last permissible tick to
distinguish a missing visit from stalled service or a missing client read.
An unknown clock or gap leaves timing unresolved. The installed schedule,
operation deadlines and recovery intervals still need their own evidence.

#### Retired work within each visit

The [replay](../../../tools/vos/roster_measurements_runner.py#analyze_retained_captures)
reports `work` for each placement. The [instruction observer](../../../tools/vos/copy_work.py#Observer)
receives the same ordered instructions the ring reader matched against the
ELF. It checks entry from the caller's indirect call, direct calls and
continuations, both possible successors of each branch and the return to
the instruction after the external call. It counts header visits per
invocation and checks each return against the [conditional instruction
bound](../../../tools/admission/README.md#copy-loop-and-frame-costs).
Public totals include nested work once. A zero call count identifies
an unobserved routine.

Each visit begins at its first clock instruction and excludes the final
clock instruction. The observer assigns every instruction in that interval
to the caller or a take, including the empty take. It joins a nonempty
take's entry and tail store to the corresponding charged publication.
Initialization, arming, submissions and notification calls occur outside
these intervals. Full queues include the extra refused submission.
The matched visits must have identical counts at both placements.

The [prefix controls](../../../tools/tests/test_copy_work.py) exercise
an extra loop iteration, a changed return, a missing call and a shifted
charge window. Instruction counts, CLINT ticks and declaration debits
are distinct measurements. Neither workload establishes a general trip
bound, installed timing or full roster coverage.

#### Independent holder and slot coverage

Use the same instruction and effect stream as the two timed measurements.
Before accepting the finite replay, check the following against the loaded
images and the actual calls.

- Track tagged stores independently of the selected sweep ranges. Require
  every tagged destination to lie in writable loaded memory and in the
  scanned set. Track overwritten tags, including partial stores. Compare the
  surviving set at retirement against the sweep and require exact coverage
  of the retired copies at release. Decode the [capability base](../../../model/model/core/cap_common.sail#getCapBaseBits)
  and apply the [granule rule](../../../model/model/core/revocation.sail#revocation_index)
  to tagged memory and observed register writes. Refuse a live retired base
  in a register at the barrier or its reappearance before release. Preserve
  the distinction between the privileged data root and the retiring grant.
- Attribute each [slot transition](../../../components/copy-service/src/copy_service.c)
  to the actual producer or consumer call. Check all slot resets, the live
  request scan, source reads, staged bytes, reader counts, destination writes,
  terminal publication and reuse across wrap. Match each delivered slot to
  the charged head publication and the observed tail store. Refuse missing,
  extra or reordered effects, including any slot update by a refused call.
- Test both placements, changed trace bytes with fresh digests, off-base
  cursors, out-of-span tagged writes, incorrect lifecycle steps and a
  different live identifier. Keep this evidence separate from coverage of
  other cores, devices, initial tags, scheduled barriers and installed
  reservations.

The [holder inventory](../../../tools/vos/copy_sweep.py#_Inventory)
and [slot observer](../../../tools/vos/copy_slots.py#Observer) run during
the [existing replay](#publication-through-the-callers-last-read). The
report adds `holder_inventory` and `slots` at each placement.
The [slot controls](../../../tools/tests/test_copy_slots.py) change
individual effects under fresh trace digests. The [joint check](../../../tools/tests/test_roster_measurements_runner.py)
also checks the counts against both retained workloads.

#### Instruction and memory agreement on timed visits

M7.3h joins the [retired work](#retired-work-within-each-visit) and
[slot history](#independent-holder-and-slot-coverage) to independent
execution of the decoded service. Use the reconstructed workload to
supply each call's inputs. Reuse the cost reader's decoded words and
limits. Keep a shared ring across calls, a fresh private frame at each
entry and distinct symbolic source bytes. Require the predicted path
and every memory effect at its exact instruction throughout each call.
Include stack traffic, tag state, scalar bits and capability cursors.
Check both placements, empty and full refusals, wrap, notification
and the entire matched workload in the existing trace pass.

Change the observed branch path, a stack value, a tag, the instruction
carrying a memory effect and a caller result. Require a specific
disagreement even where the earlier footprint or cost checks alone
could admit the observation. Keep full capability permissions, the
caller's register derivation, multicore execution, installed scheduling
and production admission outside this bounded comparison.

The [execution observer](../../../tools/vos/copy_visit_replay.py#Observer)
predicts one invocation at a time. The `execution` section of each
[replayed placement](#replay-both-measurements-from-the-retained-images)
counts calls, instructions, scalar accesses and tagged accesses. The
[prefix controls](../../../tools/tests/test_copy_visit_replay.py)
exercise the first delivery and the stack activity leading to it.

#### Register and caller agreement on timed visits

M7.3i extends the [instruction comparison](#instruction-and-memory-agreement-on-timed-visits)
on the same two Sail traces. Compare each service entry with the
[timed caller's](../../../tools/vos/copy_measurement.py#_caller) scalar arguments,
exact grants, code target, stack cursor and return sentry. Predict every
register write from the decoded service, including integer extension,
tagged spills and reloads, nested links and the return status. Check the
whole capability encoding in registers and memory. The service has a
logical stack budget below the caller's frame. Its actual stack grant
also covers that frame.

Replay the caller from the development entry through the return from
the last visit clock. Follow its actual control transfers, argument
construction, clock reads, debits, notification decision and delivered
outputs. Use the checked profile's tick divisor and service results.
Include both policies, refusals and wrap. Check the observed instruction
and effect sequence in the existing measurement pass. Distinguish
caller and service work. Refuse a changed target, a wrong scalar or
capability argument, a changed permission with the same cursor, an
omitted or extra write, a shifted register result and an incorrect
caller branch or debit. Keep [reclamation](#reconstructing-the-two-swept-spans)
under its separate observer.

These checks cover two development images with broad reset authority.
They leave general instruction semantics, privilege separation, other
schedules and installed roster qualification open.

The [caller reader](../../../tools/vos/copy_visit_caller.py#Caller)
consumes the [service reader's](../../../tools/vos/copy_visit_replay.py#Observer)
checked register and result stores before the next caller instruction.
The `execution` section of the [shared replay](#replay-both-measurements-from-the-retained-images)
separates service scalar and capability register writes from caller
instructions, register writes and memory accesses. The sum of the two
instruction counts reaches the return following the last visit's closing
clock. [Trace controls](../../../tools/tests/test_copy_visit_replay.py)
exercise individual changes through the first delivery.

#### Response accounting across overlapping requests

M7.3j uses the [checked calls](#register-and-caller-agreement-on-timed-visits)
to explain each delay from publication to the caller's last read. Count
caller, initialization, arm, submission, notification, refusal, empty take
and successful take instructions separately. Assign every retirement
from entry through the final visit's return exactly once. For each
half-open interval, subtract the CLINT tick at the left endpoint from
the tick at the right endpoint. Check the total against the final order.

Bind each request to its burst, publication, charged visit and terminal
read. Split its wait by the work above, then count its own take through
tail publication, the return and caller observation. Check each interval
against the recorded response. Requests may wait concurrently. Keep their
overlapping costs separate from the total work. Preserve the abstract
declaration charge per request, with visit overhead counted separately.

Require agreement at both placements on matched requests. Include the
upper run's extra full queues and refused submissions in its own totals.
Check changed publication and arm identities, overlapping call intervals,
misplaced reads and a changed response duration. A small independent
instruction count must agree across shared waits and odd tick boundaries.
These finite traces supply no installed response bound.

The [shared replay](#replay-both-measurements-from-the-retained-images)
reports the exclusive totals and each response in `work.accounting`
under schema version 7. Join its `requests` to `response.deliveries`
by `publication_order` and to `work.visits` by zero-based `visit`.
The [ledger](../../../tools/vos/copy_work.py#_Ledger) subtracts the
running totals at each accepted submission from those after its take,
then adjusts for the publication and service boundaries. A missing
`wait_` field contributes zero. The
[independent count](../../../tools/tests/test_copy_work.py#_overlap)
assigns work one instruction at a time.

#### Inspecting a request offline

Reconstruct a human-readable timeline from development observations. Start
with the scheduled recovery below. Separate requests by ring, session,
generation and request number and preserve each publication's position.
Show operation names from the bound interface when known. Identify the
evidence for publication, retirement, notification, restart and outcome.
Distinguish unobserved steps from recorded refusals. Preserve the analyzer's
verdict on malformed or incomplete evidence and identify the first observed
difference when comparing runs. The view must require no production trace,
extra endpoint or retained payload. Check reuse of the same number across
restart, missing events and reordered observations. Generalize to each
installed interface as actual captures arrive.

```console
python tools/run.py ring-measurement --replay-recovery --timeline
python tools/run.py ring-measurement --replay-installed --timeline
python tools/run.py ring-measurement --replay-recovery --timeline --json > out/recovery.json
python tools/run.py ring-measurement --replay-recovery --timeline --compare out/recovery.json
```

The [viewer](../../../tools/vos/ipc_timeline.py#project) runs after the
selected measurement succeeds. In the [scheduled case](#scheduled-recovery-measurement),
follow request 7 in session 11 through retirement and one `peer_restarted`
result. Generation two reuses the number. The client refuses the old descriptor
and delayed reply before the new notification. Positions are instruction
orders. The [installed case](#installed-development-activity) numbers public
effects across the three copy calls starting at one. It records the decision
to request a wakeup and the terminal store. It supplies neither a session
number nor a notification count or client result. Its earlier supervisor
retirement does not belong to this request.

The display uses the operation ordinal fixed by the [scheduled caller](../../../tools/vos/copy_partition.py#entry)
or checked by the [installed activation reader](../../../tools/vos/roster_copy.py#inspect).
The [declaration](../../../interfaces/ring-reference.json) must match the
captured digest. A changed scheduled caller leaves the operation unknown.
The operation names describe copy requests only. The display omits data
values and keeps roster acceptance open.

Supply a prior JSON timeline for the same mode and interface to
`--compare`. It compares request identities and ordered observations,
reporting the first difference by one-based request and event position.
Exit 0 means a match, 1 a difference and 2 malformed input. The saved display
serves only as a comparison target. Both modes recheck the retained evidence.
[Timeline controls](../../../tools/tests/test_ipc_timeline.py)

Validate every saved request and event before reporting a difference,
including entries after the first disagreement. Refuse invalid identifier
types, invalid positions and malformed lists. Preserve a well-formed
change of generation, a reordered event or a different request count
as a difference.

#### Comparing supervisor decisions across images

M7.1b-ii-g checks the [scheduled recovery](#scheduled-recovery-measurement)
and [signed development activity](#installed-development-activity)
from their retained images or reports in one host invocation. Run both
measurement checks and keep the two [request views](#inspecting-a-request-offline)
separate. Bind the shared [context layout](../../../tools/vos/supervisor_context.py#layout),
supervisor and kernel lifecycle sources, ring declaration, policy and
read-only reservation. Compare the actual installed policy bytes with
the checked projection. Preserve the distinct image and capture identities.

Check initial start, retirement and restart against the
[context contract](supervisor-context.md#closed-operations-and-validation).
For each sequence compare every retained request and acknowledgment
header field shared by the two observers. Report each initial epoch
and compare increments without truncating the full epochs. Check clocks
against each image's own schedule and compare backoff delays relative
to the retirement acknowledgment. In the installed image check the
entire ordered start batches, grants and padding, the initial snapshot,
the retirement refresh and its use before restart. Count no new request
for an idle refresh. Check that each publication ends the supervisor
reaction before the timer trap. Only the installed record retains the
complete batch words and publication positions for all three requests.

Compare the static supervisor grants, the saved entry, the kernel
manifest grant and both root generations by role. Check their bounds,
cursors, permissions and sealing in both captures. Use the installed
kernel bytes to check each recorded destination register and store
offset, then the supervisor guard and publication instructions. Keep
the construction sites distinct and the dynamic holder checks separate.
Require every observed return to the installed supervisor to span the
padded boundary. Locate each acknowledgment sample within that handler's
measured work. For the two start boundaries, and separately the two idle
boundaries, compare the measured distance from sample to publication.
These checks use this execution's single-step clock and call paths.

Run the [comparison](../../../tools/vos/lifecycle_timeline.py#analyze)
with `python tools/run.py ring-measurement --replay-lifecycle`. Add
`--json` for the instruction positions, logical ticks, common grant
sites and input identities. The [timer account](../../../tools/vos/lifecycle_timeline.py#_boundaries)
counts both the [interrupt record](boot-roster.md#6-the-run-the-event-log-and-the-digests)
and the next entry. It derives the publication tick by counting back
from that entry. The [scheduled clock check](../../../tools/vos/copy_recovery_measurement.py#_schedule)
places each sample inside the measured work following the supervisor
deadline. The [controls](../../../tools/tests/test_lifecycle_timeline.py)
change each installed request, acknowledgment and preceding snapshot
word, and check the two observers against one another.

Reject incomplete observations, altered clocks, grants, sequence or
epoch, changed batch order, stale snapshots and mismatched policy or
sources before emitting either view. Keep supervisor sequences and
kernel epochs separate from ring generations. The scheduled client
observes request number reuse and delayed reply refusal. The installed
copy runs after the lifecycle and storage stages. It supplies no client
recovery or unrelated peer measurements. Neither replay supplies a
new execution or a full-roster verdict.

#### Following timed requests through slot reuse

M7.3k projects the [shared replay](#replay-both-measurements-from-the-retained-images)
onto the same timeline interface. Use the selected image, declaration,
ring and verified [charged work](#response-accounting-across-overlapping-requests).
Keep both placement verdicts. Show no timeline if either image fails
its trial limits or its evidence checks.

Identify each accepted request by publication order even when the same
number and slot recur within one generation. Include the slot transitions,
arm exchange, observed notification if sent, charged visit and final
caller read. Distinguish a suppressed hint from a missing observation.
Keep the unobserved session explicit. Exclude payloads and refused
attempts that never published. Compare the matching requests at both
placements and locate the first additional request, a missing event and
a changed operation. Reject disagreement about a publication, visit,
slot transition or notification. Reuse the existing trace pass.

```console
python tools/run.py ring-measurement --replay-copy --sweep-budget-ticks 518 --quarantine-bytes 8 --timeline lower --json > out/lower.json
python tools/run.py ring-measurement --replay-copy --sweep-budget-ticks 518 --quarantine-bytes 8 --timeline upper --compare out/lower.json
```

The [timed viewer](../../../tools/vos/ipc_timeline.py#timed) numbers slots and
visits from zero. The [paired controls](../../../tools/tests/test_roster_measurements_runner.py#_timelines)
expect the second command to exit 1 at the first request in the additional
full queues on the upper image. A trial limit failure returns the ordinary
measurement report and exits 1 before comparison. Use the same replay mode
for both displays. Positions count instructions in the standalone model.

#### Scheduled recovery measurement

Use the [scheduled client](../../../components/supervisor/README.md#client-observation-across-target-recovery)
case and its installed manifest, independently of the uninterrupted visits.
Check the two publications against retirement and restart, the sampled
queue, client outcomes and final delivery. Account for both responses,
including the interrupted request through the restart observation. Report
instruction distances separately from clock intervals. Refuse missing or
misordered endpoints, a shifted deadline, an unmatched reset or an altered
outcome. This comparison consumes retained observations. It cannot supply
unrecorded charges, a scheduled background sweep or a bound on other runs.

```console
python tools/run.py ring-measurement --replay-recovery --json
```

The [reader](../../../tools/vos/copy_recovery_measurement.py#analyze)
pins the [scheduled report](../retained-evidence/m71b-scheduled-client-20261229/manifest.json)
and compares both the policy bytes and the padded read-only reservation
with the current checked supervisor projections. It reconstructs the
[release table](../../../tools/vos/scalar_join.py#table_rows) relative
to the observed first release. It checks the lifecycle requests, backoff
and acknowledgment samples, matches the old and fresh grant sites to the
retirement bitmap and separates the continuously owned private reset.
The instruction distances sum adjacent differences in the ordered service,
timer, retirement and client observations. The interrupted path ends at
the first restart result and the fresh path at the successful delivery
result. The [controls](../../../tools/tests/test_copy_recovery_measurement.py)
change each stream and its bindings. The report preserves the producer's
image and trace digests. The original raw trace is unavailable here.

#### Installed development activity

Measure the [six-member development replay](../../../tools/composer/README.md#single-image-scalar-replay)
from one verified image and retained report. Check the protected copy calls
against the installed activation and current ring declaration. Reconstruct
the queue depth from the observed index stores. Report the per-call
[public effects](../../../tools/vos/copy_authority.py#_access), request,
byte, wake decision and terminal store. The byte totals exclude stack
accesses and ordinary reads of the first 40 ring bytes. Identify that
projection in the output. Check the retained capability counts and stack
displacement as nonnegative integers. Refuse a displacement beyond the
installed service stack grant. Independently
count successful lifecycle retirements from distinct requests, their
observed bitmap changes, owned clears and sequence-matched replies.
Distinguish the refreshed acknowledgment from another retirement. Refuse
an incomplete call, altered release, stale reply or duplicate retirement.
Keep this bounded inventory separate from complete workload charges,
installed allocation ledgers, reservation comparisons and roster acceptance.

```console
python tools/run.py ring-measurement --replay-installed --json
```

The [activity reader](../../../tools/vos/copy_installed_measurement.py#analyze)
uses the [pinned image reader](../../../tools/vos/roster_rebuild.py#_replay)
once for all three stages. It rechecks the [stage chronology](../../../tools/vos/roster_wiring.py#stages)
and [copy activation](../../../tools/vos/roster_copy.py#inspect) against
the signed sections. In the kernel stage the two instruction distances
run from publication to entry into retirement finish and from that entry
to publication of the first acknowledgment. The bitmap and owned clear
rely on the [original observations](../../../tools/vos/lifecycle_target.py#observations).
The [resident windows](../../../tools/vos/storage_resident_join.py)
give instruction distances, payload bytes and observed storage calls to
the crypto service. The account separates calls inside and outside these
windows. The copy stage reports the decision to wake the peer. It lacks
an observed notification count, scheduled drain or charge ledger.
The [controls](../../../tools/tests/test_copy_installed_measurement.py)
change the protected effects, lifecycle, releases and call counts.

### Shared target evidence

The [joined checks](../../../tools/tests/test_roster_capture.py) compare the
[protected member](../../../tools/composer/README.md#copy-service-roster-entry)
with both timed ELF loads, including the trailing breakpoint fill. They
check the protected entry bounds, the ABI addresses, the copy source
identities and the [recovery policy](../../../components/supervisor/README.md#interrupted-copy-with-the-installed-scalar-manifest)
against the current manifest bytes. The protected entry adds a leading jump.
The supervisor uses a separate image and its original projection identities.

The copy runs, interrupted recovery, crypto slot erasure and
[protected digest calls](../../../components/storage/README.md#protected-digest-calls)
share a simulator receipt. The [typed receipt exchange](../../../components/storage/resident-reads.md#typed-receipt-replay-on-purecap)
uses another development simulator. The comparison binds its compiler,
native binary and exchange identities separately. These observations support
component reuse. Full model acceptance, authenticated roster execution and
both installed measurement verdicts remain open.
[Shared focused Sail build](../retained-evidence/m8a-shared-simulator-20261224/manifest.json), SHA256 `9f4a2ca0e9031b041bf2f30953e5ef445be68020a12af9b469be4c154bd048d9`.
