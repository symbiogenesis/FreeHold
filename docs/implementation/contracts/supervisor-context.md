# Supervisor lifecycle context slots

This contract fixes the transport between R-12-073's contained supervisor and
R-12-074's trusted lifecycle effects. It is an implementation of the request
surface admitted by those entries and R-07-031b. It adds neither an invocation
number nor an object, table, thread, queue or scheduled worker. M7.1b owns the
nonblocking supervisor adapter, M4.4b-i the boundary consumer and trusted effects,
and M7.1a their actual target join. The existing synchronous
[effects interface](../../../components/supervisor/include/vos_supervisor_effects.h) remains
a kernel-internal orchestration and comparison seam, not an ordinary compartment
call into privileged C.

## Placement and publication

Composition reserves a finite sequence of scalar slots inside the supervisor's
already placed partition context. Its request slots are writable only by the
supervisor and kernel; its acknowledgment and snapshot slots are writable only
by the kernel and readable by the supervisor. The capabilities exposed to the
supervisor cover exactly those respective regions with the stated permissions.
They exclude the saved context, grant roots, handler stack, other contexts and
all kernel-private lifecycle state. They contain scalar values, never supplied
kernel pointers, executable callbacks or transferred capabilities.

The kernel reads these slots only at the timer boundary ending the supervisor's
own assigned slot, with the supervisor stopped. It consumes at most one published
request. The supervisor clears the publication sequence before changing a
request, fills its scalar slots, orders those stores, and writes the nonzero
sequence last. Publication is the final act of the completed reaction; only its
fixed poll-site return follows it. A timer cut before publication supplies no
request and does not resume a partial reaction. A synchronous fault invalidates
the publication before any boundary consumption.

Sequences are nonwrapping 64-bit integers; `UINT64_MAX` is reserved and the last
admissible sequence is `UINT64_MAX - 1`. A request is fresh only when its
sequence is the kernel's last acknowledged sequence plus one; zero, repetition,
a gap or exhaustion refuses without performing an effect. The kernel publishes
no new acknowledgment for those sequence refusals and leaves its watermark
unchanged; zero means no request. A fresh but malformed request consumes its
sequence and receives a definitive refusal acknowledgment without an effect.
The kernel publishes all acknowledgment fields before their sequence. On an
empty boundary it refreshes the admitted clock and current epoch/snapshot while
retaining the last sequence, result, completed prefix and deadline. This refresh
does not acknowledge a new effect. The supervisor consumes an
acknowledgment only for its outstanding sequence. No phase retains a borrowed
stack capability, live kernel lock or continuation across a boundary.

## Closed operations and validation

The operation set is `retire` and `start`. Every request carries its sequence,
operation, full 64-bit expected epoch, ownership-closed member mask and a bounded
ordered batch of unit/grant-mask pairs. Unused slots are zero. A `retire` request
has an empty batch; a `start` request carries exactly the manifest order for its
named set. Composition fixes the slot count from the existing supervisor unit
bound. The layout generator owns offsets and widths; no C struct overlay is a
wire decoder.

The boundary consumer validates the complete scalar input before effects. It
checks the sequence, operation, widths, padding, current epoch, exact selected
set, batch bound and order, and each exact current-epoch grant mask. The initial
start selects all manifest units; retirement and restart select exactly the
manifest's declared restart set, which may be smaller.
The supervisor supplies no allocation, authority source, arbitrary victim or
successor. A stale snapshot, invented or retired grant, widened member set or
malformed batch refuses before starting a unit. Initial bring-up is permitted
once, with its eligibility consumed by the first valid start attempt even if a
later effect refuses. Retirement before that attempt refuses. Every later start
requires completed retirement and fresh-root installation for the restart set;
a failed start requires another retirement before retrying. The kernel publishes
the post-installation snapshot with the retirement acknowledgment.

Retirement stops the exact admitted set and must satisfy the existing semantic
completion predicate over actual bitmap publication, epoch advancement, resident
roots, saved contexts, loans and device boundaries. Its eager clearing covers
every owned stack, staging span, ring, saved capability and live protected frame.
An incomplete result leaves the set unavailable and cannot authorize a start.
Fresh authority is installed only through R-12-074's checked re-instantiation of
the manifest. Reusing an address or clearing a revocation bit without the required
sweep and zeroization is not a re-grant; a new epoch number alone is insufficient.

Backoff is a deadline measured from acknowledged completion with the admitted
clock, sampled after clearing and fresh-root installation. Its attempts and delay
are checked against kernel-retained lifecycle
state and the manifest. Waiting consists of later complete supervisor reactions
in its existing slots. The boundary consumer neither spins to await the deadline
nor runs the supervisor on another partition's behalf. It refuses an early start.

For an accepted start batch the kernel holds its existing dispatch exclusion
from current snapshot acquisition through the final start acknowledgment. Each
start receives exactly the checked manifest roots for the current generation;
a failed start publishes the acknowledged prefix and performs no later start.
The acknowledgment names its sequence, status, full epoch, completed prefix and
current snapshot. A refusal does not pretend that an earlier acknowledged prefix
was rolled back. The supervisor handles that result in its next complete reaction.

## Timing, faults and acceptance

The composition declares a finite upper bound for the entire boundary consumer,
including validation, bounded clearing and effect execution. That work must fit
R-07-040's admitted padded boundary constant for this composition. Both the empty
and occupied request paths release the successor at the same fixed instant. A
composition without this bound is refused. Requests change no table slot, width,
tenant, grant to another label or successor-selection rule. This handler is part
of the existing boundary path, not a third background task under R-07-020.

The nonblocking adapter preserves the existing manifest, start/restart plans,
backoff and generated lifecycle fixtures. It has explicit publish, await-ack,
backoff and refused states; a pending acknowledgment is not a successful callback.
Faults between phases restart from the kernel's last acknowledged sequence and
current snapshot, never from a saved partial callback continuation.

Acceptance requires actual non-ASR supervisor publication and kernel boundary
consumption on the target. Generated plan comparisons cover accepted and refused
lifecycle cases. Target controls additionally cover partial publication, replay,
sequence exhaustion, stale epoch, incomplete retirement, early backoff, wrong
batch order, failed-start prefix and faults between phases. Trace checks establish
the request-region permissions, absence of an extra syscall, bounded handler,
fixed successor release and fresh entry after a cut. The first payload/notification
and fault/restart join remains the
[scalar integration checkpoint](boot-roster.md#2a-scalar-integration-and-producer-joins).
Host callbacks, a writable acknowledgment region, a fabricated completion bit or
an ASR-enabled supervisor fail this contract.

## Copy service recovery across publication

VioletOS's [service restart probes](https://github.com/Immortal-Protocols/VioletOS/blob/9dd12980b26fe04e2988a78fe897cfa14e92ebfc/targets/qemu/test_system.py#L574-L590)
check what happens to the interrupted request and the next call. The
[scalar checkpoint](boot-roster.md#2a-scalar-integration-and-producer-joins)
already exercises a payload *before* a fault. M7.1b-ii-b must follow one
session through a fault during service, teardown, re-grant and the first
successful new transfer in the installed roster.

Run a successful control and separate recoverable compartment faults at
the following cuts. Identify each cut by the executed instruction and
observed memory effects in the [copy protocol](../../../components/copy-service/README.md#executable-boundary).
Keep the supervisor request sequence, kernel epoch and ring generation
distinct. Correlate the client and server by session, generation and request
identifier, tracking each publication separately across identifier reuse.
Observe the client's own result and the target writes that justify it.
The [standalone fault handler](boot-roster.md#terminal-copy-service-cleanup)
terminates without exercising re-entry.

* After staging but before publishing the producer index, the bytes remain
  private. The consumer sees no submission and no completion is owed for
  the unpublished attempt.
* After publication but before signaling, the index establishes submission.
  Exercise a separate cut after acceptance and before terminal publication.
  For each still-live request, observe revocation and the generation change
  that give the client exactly one logical [`peer_restarted` result](../../spec.md#r-12-093).
  A timeout, notification or synthetic reply cannot stand in for teardown.
* After terminal publication, retain that outcome in the observed history.
  The restart cannot turn it into a second result or repeat its effect.
  Check the actual result bytes and counts. A terminal status alone cannot
  establish delivery.

At retirement check that new submissions stop and both endpoints quiesce
before reset. Observe the [containment and reuse barriers](../../assurance/revocation-qualification.md#completion-and-reuse-predicates)
on the affected resources, the exact cleared footprint and the acknowledged
backoff. Distinguish a continuously owned [private reset span](roster-measurement.md#scalar-retirement-observations)
from a retired allocation. Verify that the new generation fits the ring
field without truncation and the indices and armed word are initialized
before reopening. Submit a distinct payload under fresh authority, reusing
the old numeric identifier. While it is live, present the old descriptor
and a delayed old completion. Neither can complete the new request or
modify its destination. Check exactly one delivery to the right client with
the new bytes and generation. [Restart never implies retry](../../spec.md#r-12-099).

Compare the start and stop sets with the installed manifest. Exercise a
composition with a scheduled peer outside the restart set. Its independent
work must retain its state and fixed release times. Withhold restart on
incomplete retirement or a stale grant. Reject traces that drop the first
new request, reuse a stale result, reset an extra unit or delay a peer.
Keep [kernel fail-stop](../../spec.md#r-15-073b) outside the service
recovery claim.

Cross these cuts with [completion saturation](service-authoring.md#completion-capacity-at-saturation)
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
[DMA pilot's](service-authoring.md#typed-dma-reply-pilot) quiescence
checks where applicable. Reject early reuse, repeat effects and lost
results even if the final indices agree.

Q49e-ii checks the [scheduled response bound](../../assurance/proof-reuse/systems.md#sys-guarded-refinement-and-scheduled-completion)
against the same cuts, charging actual visits, cleanup and backoff. Remove
the only timely visit and require the response premise to fail. The safety
checks still apply. A terminal-only harness, a restart log or a run cut
short before the client observes recovery leaves the joined case open.
