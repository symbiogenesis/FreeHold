# Pool and heap reference

A pool grants a chunk to a member. The member can give that chunk to one
child heap, which allocates within the same bytes. Both levels enforce the
[same handoff rule](../spec.md#r-08-047b). Live allocations are disjoint,
bounds are exact, the recipient gets zeroed bytes, and reuse waits for
containment and a subsequent full sweep.

## Admission and allocation

The [host reference](../../tools/vos/elastic_pool.py) snapshots the pool and
launch maps at admission. Each member uses its launch island's pool for the
requested memory class. The bindings are immutable. Allocation state stays
mutable, and the reference trusts the plans and parent links. Public indices,
numeric grant fields and byte operands require exact nonnegative integers. Invalid
operands leave identities, memory, history and retirement state unchanged.

All islands share [one physical address space](../spec.md#r-15-002).
Reserve whole arenas, including gaps. Independently revocable arenas and
sibling slots must also occupy disjoint [bitmap granules](../spec.md#r-08-005a).
Otherwise revoking one would invalidate authority to a live neighbor.
Small classes can leave gaps to meet this rule. The quarantine allowance
covers every slot.

The host calls `vos.memplan.representable_granule` at admission. Allocation
selects a fixed slot of the requested class. Exhaustion leaves larger slots
untouched. There is no compaction or splitting. The [C service](../../components/pool/README.md)
also supports narrowing a positive request to the next class granule within
its slot, leaving an aligned request unchanged. The
[exactness rule](../spec.md#r-15-007k) excludes runtime capability rounding.

A child owns its chunk exclusively for writes. Allocation, data access and
retirement check the live grant at every ancestor. Releasing any ancestor disables
the old subtree even if that slot is reallocated. The C walk must reach the
root within its [fixed bound](../../components/pool/README.md). The Python
walk rejects cycles without a depth limit. Python issuer identities model
trusted handles. They establish no hardware tag or object isolation.

## When a slot can return to service

The finite allocator tracks each slot through
`free → live → pending → barrier → sweeping → free`.

- Release publishes revocation and ends the payload charge. Backing remains
  occupied. An epoch change alone cannot establish containment.
- The [barrier](../spec.md#r-08-006) advances pending slots together. A
  retained live register can block the whole transition.
- A sweep takes exactly the slots already past the barrier when it begins.
  Only those slots become free at its end. A release during the pass needs a
  later pass even if its barrier completes before the current pass ends.
- Every grant zeroes its bytes, including the first grant and reuse inside
  a heap. Narrowing alone would still allow a prior occupant's bytes to leak.

The [revocation fixture](../../tools/vos/revocation.py) models a live register,
a filtered saved context and a stored copy outside the allocation. The
[holder proof](../../proofs/ElasticPool.v) separately considers an uncleared
holder of each kind. M4.4/R2 must still connect the complete holder inventory,
including loans, proxies and devices, to real registers, storage and transfers.

## What the proofs cover

[ElasticDomain.v](../../proofs/ElasticDomain.v) states the
[observable contract](contracts/elastic-domain.md).
[ElasticPool.v](../../proofs/ElasticPool.v) establishes it at two boundaries.

- The history producer checks only the new event. Appending an event cannot
  invalidate an earlier grant. This argument takes barrier and sweep events
  as observations. It cannot detect a false completion or bound the cost of
  storing history.
- The metadata machine operates without that filter. `meta_step_preserves_inv`
  gives the induction step for arbitrary operations on admitted layouts.
  `PoolGuarantees` covers the service. `HeapGuarantees` combines
  `HeapNarrows` with `HeapZeroedAtHandoff`. The single-level layout premise
  uses byte separation. Host slot admission additionally checks granules,
  and the island proof establishes both forms of separation between arenas.

`LinkedMetaState` connects holder changes to the barrier. `NestedHeapState`
checks the parent slot and generation for each child action. The
[Gallina results and refusal witnesses](completion-log.md#q34c-i-prove-pool-size-class-island-barrier-and-descendant-lifetime-refinements-in-gallina)
cover both extensions, exact lengths, island binding and class exhaustion.

## Replay and remaining work

The [campaign](../../tools/vos/elastic_pool_campaign.py) executes every
four-command word, repeated reuse in both classes and both barrier orderings
during a pass. The generator accepts exact depths from zero through five.
The independent host observer keeps outstanding releases in order. A barrier
covers a prefix, sweep start snapshots its length, and sweep completion
removes just that prefix. A new grant overlapping any remaining release
fails the reuse check.

Each distinct history goes directly to `PoolGuarantees` in
[ElasticPoolCampaign.v](../../proofs/ElasticPoolCampaign.v). Both observers
start with nonzero memory (byte 19). The [focused controls](../../tools/tests/test_elastic_pool.py)
check that each negative history fails exactly its intended guarantee and
that the generated bytes match. Run `python tools/run.py test --only elastic_pool`.
K-88 checks the generated source and `check --fix` repairs it.

Histories are local to a pool level. Descendant writes change shared bytes
without adding ancestor events. The top-level campaign leaves composition
of those observations with real initial memory open. The
[native host harness](completion-log.md#q34c-ii-a-author-gc-free-c17-pool-service-heap-library-and-m44-holder-barrier)
supplies differential, sanitizer and mutation evidence. Q34c-ii-b still
requires purecap lowering, the runtime sweep and bitmap, and hosted acceptance.
The [matched comparisons](static-memory/literature.md#compiled-pool-geometry-and-prepared-slots)
supply no desktop fragmentation, latency or target capacity verdict.
