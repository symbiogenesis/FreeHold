# Service authoring contracts

These contracts bind the host-authorable portions of M6.3b, M4.4, M6.6 through M6.8 and Q23d. The [requirements register](../../requirements-register.md) and the [project plan](../../../PLAN.md) remain normative. This document owns the interfaces and acceptance scope of the service source artifacts. It does not record an independent review, a target run, or completion of those checklist items.

## 1. Object router and credential handles

The namespace and live-query statement is `proofs/ObjectRouter.v`. The credential extension is additive to `proofs/CredentialHandles.v`; it must consume that file's authorization, delegation, expiry and shared-account predicates rather than introducing a competing credential policy.

R-10-005b's query input is a live session's presented namespace capability, the requested confidentiality domain, stable namespace identifier, object identity and attenuated rights. Persisted index keys contain typed data and identifiers, never capabilities; no tagged write may occur inside the declared key/index extent. Index extents must remain inside one confidentiality domain. A returned object capability must be derivable from that session's presented namespace capability. The router's namespace/rights records are logical descriptors, not claims that a hardware capability has been built or authenticated.

R-10-005c's subscription has composition-fixed result and queue bounds. Only committed transactions publish ordered add/remove deltas. Overflow transitions to a rescan-required state with exactly one marker, bounded storage and no subsequent delta until rescan. Publication and ring fullness never change the committing transaction's progress result. Reboot removes subscriptions, and re-establishment begins with rescan. Atomic agreement of stored objects and indexes remains the storage join, not a property obtained merely by setting a committed Boolean.

R-12-015a enumerates exactly these seven credential bindings: protocol role, principal, peer/origin scope, permitted operation, transcript/domain separator, use count and expiry. The extension must expose an opaque sealed-handle boundary carrying all seven, reject client export, and refuse widening protocol role, peer/origin scope and permitted operation. Logical handle constructors do not establish unforgeability of real CHERI sentries, cryptographic key custody or the concrete protocol IDL. Fresh consent and time remain the existing trusted callbacks; atomic charging and storage/ring target integration remain explicit joins.

Acceptance for the authorable scope:

- A valid namespace fixture is accepted. A tagged key, cross-domain index and widened query each have a named rejected construction.
- A publication exactly at the queue bound retains its deltas. One beyond the bound emits exactly one rescan marker; a later publication adds no delta. Two-marker, backpressure, pre-commit publication and reboot-survival constructions are rejected, and recovery begins with rescan.
- Valid opaque-handle use reaches the existing authorization operation. Raw export and each of the three requested scope widenings are rejected. The seven bindings are explicit and survive issuance/resolution unchanged.
- Native Rocq compilation, complete constant/assumption and record-witness audits, and a joint kernel recheck of the changed modules and their actual local dependencies pass. Selected mutation regions and every survivor disposition are recorded with exact scope.

### Reviewing typed routes

Use the [closed intents](../../spec.md#r-12-013a) in the listed order
starting at zero. Member listing and extraction are bounded conversions
with distinct output types or declared parameters. Reconstruct the graph
from descriptors. Group by input type, intent, output type and world.
Resolve a singleton directly. For competing edges require one explicit
default identifying a complete unique edge. Reject duplicate edges,
irrelevant or stale defaults, malformed descriptors and unknown intents.
Compare selected bounds before dispatch and never substitute a cheaper
or more privileged route. Keep the first and last selectors in
[the abstract model](../../../proofs/HandlerGraph.v) as controls.
Refinement to the policy on typed groups remains open.

For holder review, show candidates, selected owner and target, format,
authority bound, resource limit and ring depth. Compare generations by
stable package identities, including additions, removals, changed defaults
and bounds. Test order permutations, changed edges and extra or missing
choices. The host review checks the inputs and binds the choices into a
canonical object. It supplies no issuer authentication. Installation must
bind the reviewed object to the exact signed generation and independently
recompute it before use. Keep the scalar graph empty.

### Browsing a structured object

List bounded metadata from an immutable, validated projection. Select by
source version and ordinal. Treat names as display data even on duplicates.
Materialize only the selected typed member on demand, with no sibling,
directory or parent capability. Check active session, namespace, domain,
epoch, source read authority, selected route and output bounds on every
use, including hits. Scope reuse to the domain, source content address,
translator identity and version, declared parameters including the ordinal,
and output type. Bound metadata, work, expansion and storage. Release no
partial result on failure. Check duplicate labels, stale selections,
changed parameters, cross-domain attempts, exhausted budgets and revocation
after a cache hit. Test with immutable host fixtures. No new format parser
or executable metadata is admitted by a fixture.

At the storage and ring join use inventoried copy-once verified parsers,
commit output and index together and derive a fresh attenuated handoff
under current authority. Independently bind the reviewed selection to
the bytes before trusted release. Cross-domain export still requires
[one-shot consent](../../spec.md#r-12-081c).

### Resuming a live query

Use [3FS's logical page boundaries](https://github.com/deepseek-ai/3FS/blob/vnext/src/storage/chunk_engine/docs/sync-pagination.md)
with a single retained root for the entire scan. At establishment or overflow
the subscription owner takes one serialized cut with L0 publication. Consume
the outstanding marker and obsolete deltas, retain the authenticated root and
its commit position, and start capturing later committed changes privately
before another commit can intervene. Leave the public subscription unavailable
until handoff. Charge the root, result buffer, pending deltas and page work
against fixed bounds. A full queue cannot delay a commit.

Walk disjoint half-open ranges of the query's total order. Resume at the first
unexamined position, including after an exactly full page. Distinguish end,
more and failure explicitly. Never increment a maximum key or infer end from
a short read. Select the snapshot before filtering versions in the full typed
order. Check the same query, session, namespace, epoch, rights and root on
continuation and release. Cursors convey no authority. At a serialized handoff,
publish the complete result at the cut followed by exactly the ordered changes
through the handoff position, then continue live without a gap or duplicate.

On loss of continuity, a source fault or another overflow discard private work
and require one fresh rescan. Revoke or reboot invalidates the attempt. Bound
the work per attempt and refuse exhausted service without an internal retry
loop. No failed attempt releases a partial result or stale capability.

For the [host router](../../../components/router/README.md), use an immutable
sorted projection of object IDs and capabilities in one query, an explicit
root identity and contiguous publication positions supplied by the owner.
Transaction IDs alone establish no order. Exercise empty, full and multi-page
results, endpoint IDs, boundary deletion and insertion between pages, a stale
or missing publication, authority loss, reboot and repeated overflow in
`test --only test_router_c`. Compare the snapshot and subsequent deltas with
direct replay. M6.3b-ii must still establish atomic capture from the real
index, authentication, lifetime, ring delivery and the corresponding proof.

### Research handoff for the future index implementation

M6.3b's unimplemented namespace and query indexes may compare the survey's
[dynamic ordered indexes](../../background/open-math-conjectures.md#compact-static-dictionaries-and-dynamic-ordered-indexes),
[hashing](../../background/open-math-conjectures.md#hashing-beyond-the-uniform-probing-conjecture),
[BST optimality](../../background/open-math-conjectures.md#dynamic-optimality-of-binary-search-trees)
and [packed ordered arrays](../../background/open-math-conjectures.md#optimal-randomized-list-labeling)
leads only after selecting an actual bounded workload. The
[workload handoff](wasm-execution.md#mathematical-research-handoff) records their
distinct models and cost limits; it does not choose this service's representation.
A candidate here would still need a concrete index invariant and refinement of
lookup, update, deletion and exhaustion, preserving domain confinement, untagged
keys, committed publication and rescan behavior. Exercise absent and duplicate
keys, the full-capacity boundary, a refused cross-domain query and restart during
an update. Expected/amortized operations do not establish bounded service phases
or crash consistency. Immutable composer tables have the separate
[resident-producer comparison](../../performance/toolchain-residency.md#research-leads-for-bounded-resident-passes).
These are optional research inputs, with no change to this contract's acceptance
predicate, index selection or implementation scope.

## 2. Single kernel instance

`proofs/KernelInstance.v` consumes `PartitionContext.v` and `CyclicExecutive.v`. `RunAnswersM44` supplies the three trace questions with unique attempts and exact observed-write multiplicity; `QualifiedRunAnswersM44` adds the semantic barrier and sanitized-image join. Both have reference/refuting traces. The [scalar ABI contract](purecap-abi.md) and the differential corpus schema own register, primitive and target conventions.

The partition-root clause checks declared in-program derivation attempts past the partition root and every declared shared window. Refusal is the resulting cleared capability tag; the trace reader must not independently decode capability bounds. Attempt coverage, result identity and observation presence must be checked, so absence of an attempted derivation cannot pass as refusal.

The switch clause consumes the exact merged-register value/tag restoration and the profile-owned nameable CSR obligations. A roster used for enumeration must cover the owner predicate. The trace may omit architectural zero-register writes only under an explicit architectural invariant. The contract must distinguish the merged register/CSR observation clause from out-of-file capability registers and pending interrupt state, rather than treating an unobserved component as proved restored.

The revocation join must connect a barrier-sanitized saved image or the defined filtered-load result to exact restored values/tags. Completion requires the resident-register, saved-context, loan and device conditions from [revocation-qualification.md](../../assurance/revocation-qualification.md), not an epoch counter alone. A faithfully restored stale image is a negative example, not a successful revocation test.

The frame predicate reads instruction PCs against declared partition and switch extents, requires the table's sequence and exactly one occurrence of each reserved slot, rejects astray PCs and extraneous switches, and makes no runtime scheduling choice. It does not read a cycle counter or infer duration from retire order; duration is the static admitted max-path sum.

Acceptance for the authorable scope:

- A concrete valid fixture satisfies all stated decidable clauses. Missing root/window attempts and tagged over-bound results are refused.
- Truncated register restore, lost validity tag and omitted nameable CSR each fail. An epoch-only completion and a stale saved image fail the revocation clause. The supported sanitized/filtered join has a positive witness with its prerequisites explicit.
- Reordered, duplicate, missing and unreserved slot/switch sequences fail. Altering a trace's order numerals does not manufacture duration evidence.
- Focused native proof/audit/recheck and selected trace/restore mutation evidence pass. Every extra architectural or semantic premise is recorded rather than silently counted as observed.

A corpus executable requires M1.2f's backend, M1.7's target path, an agreed primitive and initial-capability interface, and M3.5's actual handoff. Unbuilt C may be authored only against those explicit interfaces and must be labelled unbuilt; neither a fixture nor this Gallina predicate closes M4.4. R2 owns the multi-instance join.

The [scalar final-restore primitive](../../../kernel/README.md#scalar-final-restore)
owns an executable C-class subset with an empty partition-nameable CSR roster.
Its setup, exact register-restore and dispatch extents are separate: MEPCC setup
and the dispatching `mret`'s `mstatus` effect are observed outside the register
restore burst. This supplies an emitter and generated target controls for that
subset. The caller's stable protected save image, semantic revocation completion,
initial capability handoff and trap/timer installation remain required inputs.
General CSR, vector and pending-state restoration retain their existing owners.

## 3. Inference descriptor and admission

`proofs/InferenceAdmission.v` owns a single common shape descriptor and session interface consumed by the residency and grant-to-rate arithmetic. A shape carries resident bytes, context length, quantization format, expert count, fixed top-k and KV bytes per token. The composition's ceiling carries those bounds/admitted formats plus the bank grant, the seven terms enumerated by R-12-085. `composition_opening` is the full admission entry point, `opening` its ceiling/resource core, and `checked_routed_work` the guarded route operation. Slot, worker identifiers, pools and session capacity are composition constants; opening a session changes occupancy or returns a typed refusal, never enlarges them.

The reference wire schema is a fixed sequence of bounded-width fields. Admissible bytes must be in byte range, consume exactly the declared schema extent and have no ignored tail or alternate normalization. Decoding is injective on accepted byte strings; re-encoding a decoded descriptor reproduces the identical input; encoding a shape satisfying field bounds decodes to that shape. The descriptor is data and gives weights no execute authority. A standalone reference codec does not itself establish the required Narcissus derivation or an executable parser join; that correspondence must be identified explicitly.

Session admission refuses malformed/noncanonical descriptors, every exceeded model ceiling, unresident experts, zero/undeclared per-token byte demand, exhausted session capacity and rates above the derived grant. Fixed top-k means a fixed number of resident expert contributions; its work function must be independent of which valid expert indices are selected. Routed storage fetch returns a typed refusal. Rate is the integer bound derived from the symbolic bank grant and declared per-token traffic, never a host timing result and never an elastic degraded rate.

Acceptance for the authorable scope:

- Round-trip, byte reproduction, decode-injectivity and fixed-schema-size theorems hold. At least one noncanonical alias/ignored-field decoder is refuted, with concrete valid and invalid descriptors.
- Every ceiling field is tested at its boundary and above it; an above-ceiling model is refused at open. Server placement/resource fields remain equal before and after both successful and refused opens.
- Every expert is resident at admission, invalid expert indices/routes are refused, and two valid fixed-top-k routes have identical work. A storage-fetching implementation and an expert-dependent work function are refuted.
- The admitted rate spends no more than the declared bank grant; an above-grant request is refused, not degraded. Session exhaustion neither overcommits nor alters other server resources.
- Focused native proof/audit/recheck and selected parser/admission arithmetic mutations pass with all survivors investigated.

All bandwidth, latency, work, format widths and residency capacities that DSE or qualification owns remain symbolic composition fields. [Inference demand](../../performance/inference-demand.md) and its manifest supply demand provenance only. Q4b owns timed target figures; these contracts claim none. Optional module qualification failure must not silently forward a request to another destination (R-12-085f).

### Executable host residency and grant interface

The authorable M6.7/M6.8 host reference uses one immutable `Shape`, `Ceiling`,
`Costs` and refusal vocabulary in
[`inference_contract.py`](../../../tools/vos/inference_contract.py), following the
records and constructors in `InferenceAdmission.v`. Numeric fields accept exact
nonnegative integers; Python booleans, negative numbers and coercions are refused.
The executable input is an already decoded shape. This interface supplies no wire
parser or Narcissus correspondence.

Every public consumer requires the exact frozen `Shape`, `Ceiling`, `Costs` or
`Server` record type it reads. Subclasses and mutable lookalikes refuse as malformed
host inputs before any record field is read, including paths that would otherwise
return an early semantic refusal. Focused controls use observable getters to
check this ordering and preserve canonical retries, independently expected routed
work and both KV placements' grant arithmetic. They establish the host record
boundary only; target correspondence and physical qualification remain open.

The residency adapter represents the total residency function by an immutable
tuple of exact booleans, with absent indices nonresident. Admission checks the
complete finite expert prefix before the `top_k <= expert_count` guard, in
`composition_opening`'s order. Route checking preserves `routing_ok`'s length and
index predicates, including repeated indices; it adds no uniqueness policy.
Checked work is the declared dense work plus one uniform declared expert cost
per routed entry. Invalid routes or incomplete residency return no work result.
Serving a nonresident index returns `RoutedFetchAcrossStorage`, never data fetched
from storage. The uniform cost is an explicit composition premise, not derived
WCET.

The grant adapter requires an explicit KV placement. The bank-resident arm spends
`resident_bytes + kv_bytes_per_token`, and the other arm spends `resident_bytes`,
matching `weights_and_cache` and `weights_only`. No context-length multiplier is
introduced. A positive declared byte demand gives the integer quotient of the
declared grant; an absent or zero demand is refused. A request above that quotient
is refused without rate degradation. An integrated host opening preserves the
declared server resources, increments only session occupancy on acceptance, and
leaves it unchanged on refusal. Its refusal order follows the finite residency
wrapper and the existing ceiling/resource core.

Focused acceptance generates finite residency maps and routes, accepts the full
resident case, catches every missing expert and invalid boundary, compares two
valid routes against independently calculated fixed work, and catches a
storage-fetching or expert-dependent alternative. Grant controls use independent
`rate * bytes <= grant` expectations at, below and above declared limits, both KV
placements, zero/absent demand and large exact integers. Integrated controls check
refusal precedence, every ceiling boundary and resource preservation. These
executable controls establish finite host behavior only. M6.7 retains concrete
residency, kernel/WCET and target joins; M6.8 retains DSE, qualified grants, KV
placement and timed target joins. Neither item gains physical admission from
these inputs. Host CI and every cold Guest CI lane retain the settled-batch
handoff.

## 4. Ensemble schedule statement and emission

`proofs/EnsembleSchedule.v` extends the existing cyclic-executive record by importing it. Per-core task admission remains `CyclicExecutive.admits`. The fourth output contains each member's link-slot views, frame length, guard bands, leap/cadence, leader-tree information, oscillator tolerances, derived skew and table digest commitments. The link contract and sharding traffic report supply symbolic inputs, not measured constants invented in the examples.

`qualified_emission_admits` checks the attested bound against the derived bound and the separately supplied qualification measurement against that bound. One emission decision checks both views of each link. A directed send/receive pair must identify matching slots and frame length, and each digest must be computed over the selected table representation. Guards cover derived skew plus link latency, and cadence times both endpoint tolerances must fit the guard. The root does not leap; every follower has exactly one leader link. A follower's leap is a kernel-owned idle window simultaneously covering every core and after the verifying crypto slot. It never retunes a clock and is not a partition's slot.

Link-hop chain cost is computed from slot period plus guard band and composed with the other declared hop terms. No supplied asserted chain magnitude can bypass that computation. Exceeding a declared chain deadline fails admission.

Acceptance for the authorable scope:

- A concrete symbolic two-member reference emission is admitted by the statement. Mismatched views/digests, too-small guard, excessive cadence, a leap missing a core, a leap before verification and an unadmitted link task are refused by name.
- The derived skew and chain bound have theorems connecting them to their operands; deadline excess is refused. Perturbing an irrelevant asserted fixture bound cannot affect the computed accepted result.
- The per-core admission record is reused, not reimplemented. Focused native proof/audit/recheck and selected guard/leap/chain mutation evidence pass with scoped verdicts.
- The statement/emission function is distinct from a production composition-tool emitter. Search the existing composition tooling before extending emission; if the required synthesizer or schema is absent, identify the missing interface and retain that integration as open rather than author a second production emitter.

The frame synthesizer is not needed to state and prove these predicates over symbolic records. It is required to close Q23d's one-production-composition-act emission and admission, with the Q23b constants, Q23e traffic, real digest binding and all four attested outputs. Independent owner decisions about units or unresolved schema interpretations remain explicit and may not be chosen merely to make a fixture pass.

## Completion capacity at saturation

For each [declared ring](../../../interfaces/ring-reference.json), check
[IDL-058](../../languages/idl-profile.md#434-capacity-notification-and-batching)
at every reachable prefix, including wrap and every member of a partial
batch. Let `C` be completion capacity. Count each published request still
owed a terminal result once, including submissions awaiting validation,
refusals awaiting publication and outstanding cleanup. Add every published
reply whose storage the producer cannot yet reuse. The sum must fit `C`.
Publication of a reply moves one obligation between those sets. It frees
no space. Check request slots, accepted work and reader and device holds
independently.

At composition exhibit distinct backing for these obligations. For example,
pair request and reply slots and withhold reuse until the client returns
the reply slot and all holders release the request slot. Check the physical
slot mapping and acquired indices against the proof even when one peer
stops draining. Keep the counts in the proof and replay. The
[fixed protocol](../../spec.md#r-12-095) has no runtime credit exchange.
Refuse a composition that relies on eventual client reads to prevent
overwrite. State the client visits required for progress separately.

Generate histories at the last slot. With `C - 1` unread replies,
publish one valid request and hold it live. Try the next submission with
malformed fields. A full request ring returns `would_block` without a
partial enqueue. Reject any history that incurs an uncovered reply.
Repeat with a malformed last publication. With `C - 2` unread replies,
publish a valid request and a duplicate of its live identifier in a
mixed batch. For each malformed publication require the direct
[Submitted to Terminal refusal](../../spec.md#r-12-094) with no device
authority or payload effect. Distinguish that reply from the original by
the actual slot and publication order. A proof-only identity cannot
resolve an ambiguous client delivery. Drain and match every result once,
then reuse the returned space. In separate test copies, release space at
terminal publication, omit a refusal or overwrite an unread reply.
Require each change to fail at its first inconsistent prefix.

Run `python tools/run.py test --only test_ring_capacity` for the
[paired-slot reference](../../../tools/vos/ring_capacity.py#CompletionWindow).
The [generated histories](../../../tools/tests/test_ring_capacity.py)
exercise the declared operations, partial batches and cancellation points
across index wrap. They distinguish an unread terminal result from a live
request resolved by teardown. Validation, quiescence and the identity of
each publication are explicit fixture inputs. The installed service still
has to establish these from actual effects.

The [copy core](../../../components/copy-service/README.md#executable-boundary)
checks the request side. Its tail store alone supplies no completion-ring
evidence. Join the generated client, parser, server and completion adapter
under [per-interface conformance](../../spec.md#r-18-037).

### Cancellation across restart

Cross the [recovery cuts](supervisor-context.md#copy-service-recovery-across-publication)
with [completion saturation](#completion-capacity-at-saturation)
and [cancellation](../../spec.md#r-12-097) on each cancellable variant.
Use the declared decision points and observed commit effect. In
uninterrupted controls cancel an unstarted submission and repeat at
each permitted point before commit. Require one `cancelled` result with
bounded cleanup. At commit and immediately afterwards while still live,
require `too_late` and normal completion. A retired target and a
non-cancellable operation each answer `not_live`. A control answer
never consumes a second data-plane reply.

Interrupt both cleanup and the interval between commit and terminal
publication. A committed effect survives as an observation even when
teardown resolves the still-live request. Never infer that the effect
was undone or may be retried. Check terminal publication before the
client reads it, including earlier unread replies, against the outcomes
observed after restart. Reissue the old generation's cancellation while
the reused ID is live. It cannot cancel fresh work. Require the
[DMA pilot's](#typed-dma-reply-pilot) quiescence
checks where applicable. Reject early reuse, repeat effects and lost
results even if the final indices agree.

## Typed DMA reply pilot

The host [DMA service](../../../components/dma-service/README.md) pilots generated
request and completion types for `ring_dma.stream_to_device` from the existing
[ring declaration](../../../interfaces/ring-reference.json). The adapter uses
the service's preallocated slots and existing validation, cancellation and
quiescence decisions. Each reaction handles one explicit input. The request
supplies segment references for the submit reaction. A successful submit
snapshots them in the ring slot, which owns the pending state until reclamation.
A full ring reports `would_block` without publishing a ticket or changing the ring.

One service owner serializes the reactions. Trusted service and device events
carry a ticket with the slot index, session generation, request ID and a
nonwrapping per-submission identity. The last field distinguishes repeated use
of a slot and request ID within one generation. An unmatched ticket has no
effect and emits no completion. Progress is monotone within the declared
positions. Cancel reads the owned progress position, yielding a cancellation
completion before commit and a `too_late` answer at or past commit. A terminal
reaction yields one typed reply. Reclamation follows ring order. A quiescent
reset must name the current generation. Successful reset retires that generation
and logically resolves its live work as `peer_restarted`. The fixture supplies
device progress, terminal status and quiescence explicitly. The local reply
carries identity and status for this pilot. [Ring lifecycle](../../spec.md#r-12-093)

The DMA host campaign reuses an ordered synthetic input sequence across builds
with the same pilot interface. Compare typed results after each reaction and
report the first divergence. Include full capacity, cancellation on both sides
of commit, same-generation slot reuse and restart, with a compiled regression
control at the affected reaction. [DbgOS reply and debugging patterns](https://www.timdbg.com/posts/dbgos-actor-model/) · [Complete-machine replay contract](replay-record.md)

M6.5b-ii varies failure suspicion independently of actual device progress,
as in the [3FS failure tests](https://github.com/deepseek-ai/3FS/blob/main/specs/DataStorage/PTst/TestDriver.p).
Declare a live peer dead while a transfer can still write, then let the old
transfer finish during restart. Also stall a peer with no failure report.
Observe fabric writes and tag effects through the last possible access.
Neither suspicion nor silence permits reuse. Require ordered completion or a
proved abort and drain before release, fail-stop at the quiescence deadline
and reject late tickets after restart.

## 5. Shared validation and status

All new proof sources need live requirement manifests, native enumerated assumption and witness audits and concrete positive/negative examples. `python tools/run.py check` runs after intended deliverables are tracked. Shared generated ledger repairs and the final combined host/proof waves belong to the integrator. A worker's narrow verification does not claim a fresh full-tree proof receipt.

These criteria add no register requirement, change no estimate and claim no checklist completion. Each original task's recovery report records the tested revision, source scope, commands, exact results, deferred owner acts and target joins.
