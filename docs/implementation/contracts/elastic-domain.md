# Elastic-domain contract

Q34a's [ElasticDomain.v](../../../proofs/ElasticDomain.v) states the contract for
kernel dispatch and pool-service refinement. The [crown-jewel inventory](../../assurance/crown-jewels.md)
records current proof coverage under `CJ-ELASTIC`. R-07-037e through R-07-037i,
R-08-047a through R-08-047c, R-11-006c and R-15-007k define the main properties.
R-07-031b defines invocation (iii)'s tentative flag, R-07-027a places dispatch
state in partition-context fields, and R-07-032 limits runtime choices. [Requirements register](../../requirements-register.md)

Q34e handles R-08-047d's exhaustion ladder, R-11-006c's focus dispatch bound
and the minimum-share admission under R-07-037g and R-11-006c. The dispatch
and share checks use the admissible load and composition constants.

The artifact extends the existing vocabularies by `Require` rather than copying them. [PartitionContext.v](../../../proofs/PartitionContext.v)'s `Rotation`, `Action` and `constants_paid` define and price the intra-slot step. [CyclicExecutive.v](../../../proofs/CyclicExecutive.v)'s `Slot`, `Frame` and `slot_index_at` are the envelope's geometry. [MemoryPlan.v](../../../proofs/MemoryPlan.v)'s `MemClass` indexes the pool extents and its `representable_granule` decides whether a size class narrows exactly.

## What is stated and what is proved

A statement is a definition that a later proof must meet. A proved result is a theorem the artifact proves of that definition, at the contract level only: no kernel, pool service, heap library or toolchain pass is proved against the contract here.

| Statement | Register source | Stated as | Proved here | Consumed by |
| --- | --- | --- | --- | --- |
| The envelope | R-07-037e, R-07-037f, R-08-047a | `Domain`, `Manifest`, `envelope_admits`, `EveryMemberCarriesTheLabel`, `NoMemberIsFixedTier`, for one island | an admitted envelope has one label and no fixed-tier member | Q34e composes a domain that `envelope_admits` accepts |
| Launch by activation | R-07-037i | `launch_ok`, `ActivatesOnlyPlaced` | `launch_ok` activates only placed dormant contexts | Q34b's launch, close and focus request cell |
| Confinement of the runtime choices | R-07-037e, R-07-037g, R-07-032 | `Global`, `ReadsOnlyItsLabel`, `MovesNothingOutside` | `select` reads only the domain's own state | Q34b's label-internal unwinding case |
| The dispatch rule | R-07-037g, R-07-027a, R-07-031b | `PcFields`, `DState`, `Decl`, `Selects`, `select`, `reply`, `charge`, `rebalance`, `Run`, `RunConforms` | `select` chooses exactly the earliest eligible virtual deadline and idles only when nothing is eligible | Q34b refines `select` and `reply` over partition-context fields and proves the revised accounting rules |
| The boundary rule | R-07-037g, R-11-006c | `boundary_need`, `boundary_ok`, `NeverCuts`, `decl_admits` | a conforming dispatch ends, sink and step included, before the slot boundary; the backstop alone bounds an unchecked sink | Q34b's intra-slot step; Q34e's admission |
| The intra-slot step | R-07-037g, R-07-037d, R-07-014c | `ElasticStep`, `elastic_performs`, `step_between`, `decl_enumerates` | a step between members of different applications clears the zeroize class, leaves no residue and costs one `vmclear`; a step inside one application is the rotation; the clearing step is satisfiable at every machine | Q34b's inter-application `vmclear` |
| The share bound | R-07-037g | `Stint` (served, step and idle), `lag`, `LagBounded`, `ShortfallBounded`, `ShareBound`, `register_lag_bound` | an instant lag bound implies the interval shortfall bound | Q34b proves the revised share bound in `ElasticDispatch.v` |
| The yield-bound obligation | R-07-037h | `Cfg`, `Reaction`, `ExitReaction`, `ReactionsWithin`, `SinksYieldWithinOneReaction`, `YieldBoundAdmits`, `invocation_gaps` | the counter protocol keeps every path between invocations within the call bound | Q34d's yield-point pass, sink lowering and cost check |
| The pool service's guarantees | R-08-047b, R-08-006, R-08-007a, R-15-007k | `Arena`, `AllocEvent`, `LiveChunksDisjoint`, `BoundedExactly`, `ZeroedAtHandoff`, `ReusedOnlyAfterTheSweep`, `PoolGuarantees`, `class_exact` | each guarantee's meaning over bytes, bounds and positions, and that an exact grant needs no rounding | Q34c's chunk service refinement and size-class table |
| The heap library's narrowing | R-08-047b, R-15-007k | `HeapNarrows` over a member's chunk as the arena | n/a (stated, with witnesses) | Q34c's heap library refinement |
| Capability confinement | R-08-047c, R-12-007 | `EdgeKind`, `carries`, `leaves`, `edges_confine`, `PoolConfined`, `Transfer`, `Reach` | no sequence of transfers along the declared edges puts a pool-derived capability outside the domain when no edge leaving it carries one | Q34c, and the composition's check of its capability distribution |

The [proof ledger](../../../tools/generated/proof-ledger.md) records the declared
R-07-037g claims. `ElasticDomain.v` states the contract and exhibits the limits of
the original share-bound reading. [ElasticDispatch.v](../../../proofs/ElasticDispatch.v)
proves the revised cooperative share bound.

## Refutations

Each refutation is a concrete construction the statement rejects. The pool refutations break exactly one guarantee each, and the artifact proves the other guarantees of the same history.

| Refutation the item names | Construction | Rejected by |
| --- | --- | --- |
| A dispatch reading outside state | `leaky_choice` defers to another label's activity | `ReadsOnlyItsLabel` |
| A member cut by the boundary | a call-bound-only test (`thin_boundary`), no test (`no_boundary`), and the backstop standing in for the checked sink | `NeverCuts` |
| Two live chunks sharing a byte | `shared_history` | `LiveChunksDisjoint` |
| A chunk wider than its allocation | `wide_history`, and at the heap level `wider_allocation` and `chunk_wide_allocation` | `BoundedExactly`, `HeapNarrows` |
| A chunk handed out unzeroed | `unzeroed_history` | `ZeroedAtHandoff` |
| A chunk reused ahead of the sweep | `early_history`, and `presweep_history` with a sweep begun before the barrier | `ReusedOnlyAfterTheSweep` |
| A pool capability held outside the domain | `slotted_distribution` with a capability-slot endpoint and `storable_surface` with a store-permitted window | `edges_confine`, `PoolConfined` |

The artifact also refutes:

- a runtime slot-width choice, which moves an instant another tenant owns;
- a second label, a device-holding member and a shared extent inside one envelope;
- a launch that creates a member;
- a rotation that leaves vector state standing between applications, and a kernel that saves it;
- an unpolled back-edge, which no yield bound admits;
- a reaction above the declared bound;
- an exit block whose cost puts its reaction above every smaller bound;
- a sink that returns to a tentative poll site without yielding, which passes every other conjunct of `YieldBoundAdmits`;
- a miscompiled counter;
- an allocation outside the size-class table;
- a table class whose length or alignment would round.

The positive instances are:

- an admitted envelope and a placed launch;
- a step between two members of different applications;
- the conforming traces;
- a polled loop with its sink and real yield;
- a counter at a declaration;
- the pool and heap histories;
- a sealed distribution with an inbound capability-carrying edge.

## Readings

The artifact's header states each reading in full. In summary:

- Virtual time uses exact rational EEVDF arithmetic, the published algorithm's own arithmetic. A fixed-point kernel refines this rule only if Q34b's proof covers the rounding.
- The fixed tie order is the member enumeration order, and every fixed order is some enumeration order.
- A request lasts while the service since the dispatch is below the effective request. The kernel answers at the virtual time that service has reached. "An earlier virtual deadline" is strictly earlier, so a tie does not end the running member's request.
- A run is one dispatch: invocations at most one call bound apart, each answered continue until the last, which is either the member's own real yield or a switch-requested reply followed by the sink.
- The original model uses service lag and accumulates entitlement only while a member competes. Its `charge` and `rebalance` omit virtual-time adjustment at a leave, join or reweight. The current R-07-037g bound uses accounting lag and the published EEVDF rules, as proved in `ElasticDispatch.v`.
- The share bound's time base is a parameter. `ServedTime` counts only served stretches. `SlotTime` counts all of the domain's slot time: served stretches, intra-slot steps and idle tails.
- The zeroize class is PartitionContext.v's zeroized CSR class.
- A poll site on a back-edge sits at the edge's target. A reaction ending at a poll site excludes that block, and one ending at an exit includes the exit block. A real yield is a marked poll site, and a switch-requested return enters a marked sink block along an edge from the invoking poll site.
- The pool guarantees are stated over an observable history of grants, releases, stores, zeroing, barrier completions and sweep passes.
- An edge is listed in the direction a capability can travel, and R-08-047c constrains the edges leaving the domain.

## Findings

R-07-037g resolves these original Q34a findings, and Q34b proves its revised
bound. The [findings register](../../assurance/findings-register.md) records
the dispositions under F-430 through F-433.

- **F1 (F-430), sink cost.** `the_register_s_lag_bound_is_refuted` exhibits two
  members with served-time lag magnitude 22/5 against the original bound of 4.
  The current bound includes the maximum request, the call bound and one yield
  bound for the sink.
- **F2 (F-431), time base.** `the_slot_time_reading_is_refuted` exhibits a member
  at lag 18 against a bound of 4 after receiving 6 units of service across two
  12-unit slots. The current share bound uses served time. The domain still
  pays for its intra-slot steps and idle tails under R-11-006c and R-17-007b.
- **F3 (F-432), leave accounting.** Omitting EEVDF's published virtual-time leave
  adjustment can starve a member whose service lag remains within the original
  bound. The current rule preserves zero-sum accounting lag with the published
  adjustment and bounds service shortfall over intervals.
- **F4 (F-433), competing members.** The current rule counts an enumerated
  member while it is live with work pending.

## What each successor consumes

- **Q34b** refines `select`, `reply` and the intra-slot step over R-07-027a's
  partition-context fields. It proves the request-cell restriction,
  label-internal unwinding and the revised accounting-lag and service-shortfall
  bounds. [Elastic dispatch proof](../elastic-dispatch-proof.md)
- **Q34c** refines `PoolGuarantees` for the chunk service and combines `HeapNarrows` with eager zeroing in `HeapGuarantees` for the default heap library. The [pool and heap reference](../elastic-pool-reference.md) covers exact size classes, per-island pools, quarantine and generated histories of allocation, release and reuse.
- **Q34d** produces the control-flow graphs, sink and yield markings and counters that `YieldBoundAdmits` and `invocation_gaps` read. It lowers the sink before the real yield on *switch-requested*, and adds the per-function cost triple for a reaction crossing a call.
- **Q34e-i** proves the exhaustion ladder, focus dispatch bound and minimum-share
  admission over the bounded model. Q34e-ii still owes the composed-target
  measurements and live exhaustion campaign. [Desktop admission proof](../../../proofs/DesktopAdmission.v)

## Evidence and its limits

### Research handoff for movable storage

The survey's [memory-reallocation advance](../../background/open-math-conjectures.md#optimal-copying-overhead-for-memory-reallocation)
is a non-normative lead for an explicitly movable representation inside one label.
It does not replace Q34c's chunk-service or heap refinement. Its cost is one plus
moved volume divided by update size, with a worst-case expected bound against an
oblivious adversary; neither CPU time, adaptive-request behavior nor a per-yield
deadline follows. The same entry's partial-compaction lower bounds show that a
movement budget capped at a fraction of allocated volume leaves a constant-factor
heap blowup in the worst case, so a per-yield copy budget inherits that space cost.

If that branch is selected, its missing proof connects logical object identities
and every reference to the relocated bytes, preserving `PoolGuarantees`,
`HeapGuarantees` and capability confinement. It also accounts for simultaneous old
and new backing, reference-update authority, quarantine, zeroization and Q34d's
bounded yields. Native capabilities and Wasm offsets require separate reference
disciplines. Useful witnesses include a successful move with all users accounted
for, a retained alias or device access blocking reuse, insufficient staging space,
and a copy within the volume budget that exceeds a yield or slot bound. The
remaining asymptotic gap and implementation question stay open; no moving
allocator or change to fixed-tier backing is selected here.

### Existing statement evidence

The proof gate compiles the contract and runs the exact assumption audit,
witness scan and kernel recheck. Each declared record has a named
`witness_<Record>` definition. The automated scan counts records quantified by
type-ascribed binders, so its count is a lower bound on the witnesses in the
file. Composition qualification and independent R-05-150 review remain open. [Current `CJ-ELASTIC` status](../../assurance/crown-jewels.md)
