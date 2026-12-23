# Static-memory literature adoption

This document covers the static-memory findings in the supplied research review.
Its catalog, compiled with a literature cutoff of 13 September 2026, supplies the
entry numbers below.
The scope includes allocation, optimization certificates, bounded resource
contracts, reclamation, and the timing or representation premises that determine
when physical storage can be reused. General language design, proof automation,
cryptography and compiler construction are outside this work.

The implementation dispositions belong to Q5b's [static-memory research comparison](../../background/static-memory-research.md)
and Q22's reuse qualification. Source qualification and terms remain in the
[foundations](../../assurance/proof-reuse/foundations.md) and
[systems](../../assurance/proof-reuse/systems.md) records. Q27 owns the certified-search
policy disposition and the assignment of newly qualified sources to consumers.
This table neither completes Q27 nor changes the requirements register.

The portable LRAT experiment is evidence-producing machinery under R-05-011b:
its external verdict grounds no admitted placement, infeasibility or refinement
claim. R-05-015 and R-05-016 require a kernel-rechecked term for such acceptance;
this experiment produces no Rocq term for its serialized LRAT instance. Q27a's
refusal of an imported admission checker therefore remains in force, alongside
R-05-020's anchor conditions and R-05-065/R-05-066's existing-checker condition.
R-05-104 and R-05-105 also continue to govern production optimizer admission.

**Integrated artifact** means an actual upstream implementation is invoked in the
portable research tools, with no production admission implied. **Adapted idea** means this repository implements the
specified technique and owns its new proof obligations; it does not mean an
upstream proof has been imported. **Existing experiment** identifies executable
or mechanized work already in this tree. **Alternative** is a concrete substitute
for the portable experiment, not an admitted dependency or a candidate waiting to
be installed. The foundation record and Q27a decide its production disposition.
**Deferred** names
the missing semantic or deployment premise and the work that would establish it.
No entry inherits a paper's theorem merely because the table cites it.

## Allocation and certificate decisions

| Review entry and primary source | Disposition and concrete use | Remaining condition or reason for another path |
| --- | --- | --- |
| 1. [DRCP / FznDrcpCheck](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.CP.2026.24) | Alternative to the selected [LRAT certificate path](certificates.md). The adopted architecture separates untrusted search, feasible layout checking and exclusion of every better encoded layout. | A FlatZinc encoding and its two directions, supported constraint rules and an exact Rocq/extraction endpoint would be additional integration work. The finite Boolean path does not require a second certificate ecosystem. |
| 2. [VeriPB / CakePB](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.CP.2025.21) | Alternative arithmetic certificate path. Objective and proof identity are explicit in [certificate evidence](certificates.md). | A pseudo-Boolean encoding and HOL4/CakeML or Rocq proof transport are separate artifacts. No CakePB binary theorem is claimed for the selected checker. |
| 3. [LeanCSP](https://arxiv.org/html/2607.28459v1) | Adapted encoding discipline: a legal better placement must map to a satisfying assignment, as well as assignments decoding to legal placements. [Encoding model](../../../proofs/MemoryPlannerCertificates.v). | The Lean framework is not imported. Python encoding, serialization and correspondence to the finite Rocq model retain the exact limits stated by the certificate implementation. No unproved symmetry reduction is used to exclude layouts. |
| 4. [PBLean](https://arxiv.org/html/2602.08692v2) | Alternative theorem-import route. The [certificate endpoint](certificates.md) distinguishes external validation from a theorem imported into the project's prover. | There is no Lean consumer or pseudo-Boolean certificate in this path. Introducing both merely to transport the same bounded verdict adds an unclosed bridge. |
| 5. [SCIP exact optimization](https://arxiv.org/html/2511.18580v1) | Alternative search engine for a future coupled problem. Exact integer layout decisions are already separated from candidate generation. | No mixed-integer dependency is introduced. Q5b needs a coupled workload justifying the larger encoding; production adoption additionally needs the explicit R-05-104 policy decision. Ordinary floating-point solver success would not be accepted as exact evidence. |
| 6. [Certified dynamic-programming transitions](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.CP.2024.9) | Deferred for a memory-specific recurrence. [Structural experiments](structure.md) provide the current decomposition cases; LRAT independently checks bounded final allocation queries. | Reusing the paper's knapsack or interval recurrence does not prove the repository's weighted storage recurrence. A transition proof and objective-preserving reduction must precede a specialized certifying dynamic program. |
| 7. [Certified graph coloring](https://aoertel.de/pdf/paper/ColoringProofLogging.pdf) | Adapted conflict-graph boundary, with storage size and alignment retained in [portable placement](../portable-memory-planner.md). | General weighted contiguous allocation is not reduced to ordinary coloring. A dedicated equal-sized-slot reduction can use a coloring backend only after proving that restricted reduction; the general Boolean encoding already covers these finite cases. |
| 8. [Certified projected enumeration](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.CP.2026.43) | Alternative completeness certificates for enumerated interfaces. [Contract extraction](../portable-memory-planner.md#optimization-evidence-and-extraction) currently expands all supported bounded alternatives and refuses an incomplete expansion. | Projected certificate import is not implemented. It becomes useful when a concrete contract summary has auxiliary-state duplication large enough to justify the reduction; source-path coverage remains a separate premise. |
| 9. [Pseudo-Boolean proof trimming](https://aoertel.de/pdf/paper/TrimmingPBProofs.pdf) | Alternative for a pseudo-Boolean backend. Any future trimming stays untrusted and its output must pass the selected checker again. | The selected artifact is LRAT rather than VeriPB. No incompatible trimmer is inserted and no proof-size savings are claimed without a measured certificate corpus. |
| 10. [SMTCoq](https://smtcoq.github.io/) | Alternative Rocq-side certificate consumer. The [selected interface](certificates.md) records precisely where native validation stops. | A supported solver/theory importer and a memory encoding bridge are required for kernel-side consumption. This work does not label an external checker verdict a Rocq proof of the serialized instance. |
| 11. [cvc5 / Alethe](https://cvc5.github.io/docs/latest/proofs/output_alethe.html) | Alternative producer for constraints needing supported SMT theories. | Current finite placements use Boolean variables and LRAT. Adding an Alethe producer without an admitted importer would not close any proof boundary. |
| 12. [LRAT](https://arxiv.org/abs/1612.02353) | Integrated portable research certificate standard through the [pinned native checker and generator](certificates.md). The memory query excludes every better objective within explicit finite pool limits; malformed evidence is rejected. | This is the MIT-licensed Isabelle-LLVM `lrat_isa` artifact, distinct from the original Rocq tarball with unread terms at F08. Its external verdict grounds no admitted claim. See the implementation for the encoding theorem and native boundary. A certificate concerns the encoded instance, not unproved source lifetimes or physical-device completion. |
| 13. [Streaming LRAT theorem import](https://arxiv.org/abs/2607.00815v2) | Alternative for proof streaming, resumption and Lean theorem import. The chosen checker consumes standard LRAT rather than inventing a new certificate format. | No resumable theorem importer is implemented. The current path bounds certificate and process resources and reports incomplete work; a large-certificate consumer and an explicit Lean/Rocq bridge would justify this extension. |
| 14. [OPT versus LOAD](https://epubs.siam.org/doi/10.1137/S0097539703423941) | Existing [span/load experiments](experiments.md#what-comparison-decides) and adapted [portable objectives](../portable-memory-planner.md). Peak payload, legal span and established lower bounds remain separate. | Alignment, reservations, allowed pools and delayed reuse can increase legal span. No equality with live load is assumed and no single-pool bound is silently summed across optional pool assignments. |
| 15. [Constant-bounded allocation](https://arxiv.org/abs/2608.14471) | Deferred relocating profile. Existing [laminar construction](baseline.md) uses bounded structure without moving live objects. | The paper's defragmentation and swapping premises differ from immutable-address storage. Q22 would need handle/authority updates, temporary backing and target work bounds before importing its stronger space guarantee. |
| 16. [Aggregate request fragmentation](https://arxiv.org/abs/2608.28462) | Existing [bounded-chunk service experiments](transformations.md) study an explicitly changed representation and charge its metadata. | The online competitive bound is not a theorem for this static contiguous interface. A segmented API must expose aggregate fragment limits and access costs; no arbitrary splitting is hidden inside placement. |
| 17. [Memory reallocation](https://arxiv.org/abs/2602.15417) | Deferred movable arena. Its allocation profile is a deliberate alternative to the portable fixed-address instance. | Relocation, slack and expected movement costs do not establish deterministic reuse deadlines. Q22 needs relocation authority, outstanding-device handling and a worst-case cost argument. |
| 18. [idealloc](https://arxiv.org/abs/2504.04874) | Integrated as a pinned untrusted [candidate generator](candidates.md), behind original-instance checking and retained-baseline selection. | The adapter's supported interval/pool model, stochastic search, process limit and actual corpus results are explicit. No heuristic success is promoted to global optimality or a target-memory benchmark. |
| 19. [OLLA / published MODeL](../../background/static-memory-research.md#certified-offline-placement-and-joint-scheduling) | Adapted separation between changing lifetimes and changing offsets. Existing [service transformations](transformations.md) compare schedules and storage representations under a shared functional model. | OLLA's joint ILP implementation is not integrated. The portable instance accepts fixed coexistence; joint search needs a supplied effect-preserving dataflow frontend, schedule cost model and the Q5b/R-05-104 decision. A better offset assignment alone does not discharge those conditions. |
| 20. [TVM USMP](https://discuss.tvm.apache.org/t/rfc-unified-static-memory-planning/10099) | The [portable model](../portable-memory-planner.md#portable-model-and-checked-selection) represents sizes, explicit conflicts, alignment and allowed pools independently of framework syntax. | TVM ABI adaptation and proof of TVM conflict extraction remain outside the model. ArenaPlan's framework adapters retain their separately pinned contracts. |
| 21. [CAMS / checkpointing](https://doi.org/10.1016/j.jocs.2022.101913) | Existing [pure recomputation variants and functional proofs](transformations.md#mechanized-equivalence) expose the storage/work trade. | The service is not an adjoint multistage computation with CAMS's checkpoint costs, so its recurrence and optimum theorem are not imported. A matching replayable pipeline can add that backend; irreversible I/O is not replayable merely because it saves memory. |

## Resource contracts and physical reuse

| Review entry and primary source | Disposition and concrete use | Remaining condition or reason for another path |
| --- | --- | --- |
| 22. [Spegion](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ECOOP.2025.15) | Adapted nonlexical release in [bounded contracts](resource-contracts.md); release may precede safe reuse and a region's charge remains until the barrier. | No Spegion typing derivation is imported. Static source-region inference, splitting and source-to-backing refinement remain frontend work. |
| 23. [RaRust](https://arxiv.org/abs/2502.19810) | Adapted explicit resource potential and borrowed-buffer obligations in [resource accounting](resource-contracts.md). | The finite contract checker does not infer bounds from arbitrary Rust or HoldFast source. Its units are stated; allocation volume, peak backing and time are not interchangeable potentials. |
| 24. [RaML](https://www.raml.co/about/) | Adapted compositional credit accounting over bounded event traces, with [resource-model theorems](../../../proofs/MemoryPlannerResources.v). | Automatic potential inference and a source cost semantics are not implemented. R-05-105 also requires a demonstrated yield beyond tightening an already sound production bound. |
| 25. [FP2](https://www.microsoft.com/en-us/research/wp-content/uploads/2023/05/fbip.pdf) | Existing [in-place service model](transformations.md#mechanized-equivalence); adapted requirement that exclusive reuse follows the checked ownership/barrier protocol. | There is no FP2 compiler or general constant-stack theorem in this repository. The service's finite proof is cited at its actual endpoint. |
| 26. [Perceus / Koka](https://www.microsoft.com/en-us/research/project/koka/) | Adapted static reuse and explicit holder accounting in [contracts](resource-contracts.md). | Runtime reference counting is not added. Holder events are supplied contracts, not a proved Perceus insertion pass or source uniqueness inference. |
| 27. [IrisFit](https://iris-project.org/pdfs/2025-toplas-willitfit.pdf) | Adapted distinction between logically released storage and reusable backing; [resource reports](resource-contracts.md) retain quarantine charges and release obligations. | The paper's garbage-collector, polling and protected-section premises are not imported. Its space and allocation-time results require an adequacy proof for this target's actual reclamation mechanism. |
| 49. [Leaf](https://arxiv.org/abs/2309.04851) | Adapted named temporary holders and recovery of exclusive reuse in [the bounded contract API](resource-contracts.md). | This is not an imported Iris sharing proof. Device participants must establish the modeled completion events; the checker cannot force a borrower to finish. |
| 50. [Nextgen](https://iris-project.org/pdfs/2025-cpp-nextgen.pdf) | A relevant semantic alternative for generation changes. The current contract admits reuse only after the old lease's full barrier. | No Nextgen resource algebra is imported; SYS-NEXTGEN records no source-code grant, which must be resolved before any artifact reuse. A logical epoch advance cannot substitute for physical revocation, removal of stale capabilities and completion of accepted device work. |
| 51. [Actris](https://iris-project.org/pdfs/2022-lmcs-actris2-final.pdf) | Deferred channel-protocol refinement. The [resource contract](resource-contracts.md) exposes outstanding operation obligations and bounded slots as the consumer boundary. | There is no session-typed source channel frontend here. It would need to extract complete outstanding-message bounds and connect message completion to the actual holder protocol. |
| 52. [Mixtris](https://iris-project.org/pdfs/2026-oopsla-mixtris.pdf) | Deferred mixed communication proof for capacity-sensitive protocols, using the same explicit contract boundary. | SYS-MIXTRIS records unread mechanization terms. Mixing communication disciplines is not an allocator improvement by itself. A concrete protocol and its bounded queue/holder theorem are needed before taking the logic as a dependency. |
| 53. [The Next 700 Memory Models](https://arxiv.org/abs/2508.15576) | Model-applicability guard. [Reuse proofs](../../../proofs/MemoryPlannerContracts.v) state modeled event facts rather than deriving them from unspecified memory ordering. | No weak-memory semantics is silently borrowed. The target compiler and device ordering must establish the same observable completion/revocation facts before the finite model applies. |
| 54. [Prosa](https://prosa.mpi-sws.org/) | Deferred scheduler instantiation; existing [reclamation schedules](reclamation.md) and [release envelopes](envelope.md) expose the numerical service premises that feed storage retention. | Arrival limits, execution budgets and scheduling policy need an actual admitted service. A library theorem does not supply missing hardware rates. Q22 owns that qualification. |
| 55. [RefinedProsa](https://plv.mpi-sws.org/refinedprosa/) | Deferred scheduler-to-cost refinement; [resource deadlines](resource-contracts.md) remain expressly conditional on event-cost bounds. | Its supported interrupt-free implementation theorem is not a proof of this platform's scheduler, interrupts or device completion. The corresponding target refinement remains Q22 work. |
| 56. [Parcas](https://iris-project.org/pdfs/2026-icfp-parcas.pdf) | Model distinction retained: work, critical-path span and simultaneous backing are different resources. [Independent-slot accounting](resource-contracts.md) charges coexisting storage rather than taking an unjustified maximum. | No Parcas fork/join logic is imported and no work/span-to-cycle theorem is claimed. A concrete concurrent frontend and scheduler premises are required. |
| 57. [Wait-freedom](https://iris-project.org/pdfs/2026-ecoop-wfree.pdf) | Adapted requirement for explicit numeric operation/release bounds in [resource contracts](resource-contracts.md), not a progress adjective. | General higher-order wait-free verification is outside this finite protocol. Own-step bounds still need a scheduling argument to become elapsed deadlines. |
| 58. [Lawyer](https://iris-project.org/pdfs/2026-oopsla-lawyer.pdf) | Adapted explicit cleanup obligations across normal, exceptional, cancelled and timed-out paths in [the extractor](../portable-memory-planner.md#optimization-evidence-and-extraction). | Fair termination alone cannot establish a bounded retained-memory window. The supplied event costs and release deadlines remain visible, and the general Iris liveness logic is not imported. |
| 59. [Lilo](https://iris-project.org/pdfs/2025-oopsla-lilo.pdf) | Adapted service boundary: each bounded request slot must drain while the service may continue accepting future requests. [Resource contracts](resource-contracts.md). | SYS-LILO records unread artifact terms. No relational concurrent liveness theorem is claimed for the whole running service. Repeated request admission requires the stated concurrency and slot-return premises. |
| 60. [Weak-memory reclamation](https://iris-project.org/pdfs/2025-pldi-weak-smr.pdf) | Adapted separate retirement, outstanding users and final reuse. [Barrier model](../../../proofs/MemoryPlannerContracts.v) keeps these facts distinct. | There is no imported RCU implementation or weak-memory proof. Target ordering, exact holder coverage and physical revocation/scrub remain separate premises. |
| 61. [Hazard pointers](https://iris-project.org/pdfs/2025-pldi-hp-revisited.pdf) | Adapted precise accounting of outstanding retained holders in [bounded contracts](resource-contracts.md), with negative cases for premature reuse. | No hazard-pointer algorithm is shipped. Its registration/scanning and memory-order proof would be required before replacing the chosen capability/device reuse protocol. |
| 62. [Iron](https://iris-project.org/pdfs/2019-popl-iron-final.pdf) | Adapted explicit obligations that cannot disappear at exceptional exit: terminal paths drain all leases and resource traces expose the remaining charge. [Resource model](../../../proofs/MemoryPlannerResources.v). | SYS-IRON records unread artifact terms. A finite obligation checker is not the imported general separation logic. Full source-language exception and cancellation coverage remains an extraction theorem. |
| 76. [Sepref / Isabelle-LLVM](https://github.com/lammich/isabelle_llvm/tree/4ef1921bf1fed2c8a5dd640f2a61c6db70d9ce0a) | Indirect research artifact reuse through the selected [native LRAT checker](certificates.md), whose upstream development refines checking to LLVM. | The original Isabelle development is not rebuilt or imported into Rocq here. The authored I/O harness, native compiler/retargeting and runtime remain explicit executable assumptions. This row concerns the memory certificate consumer, not a new HoldFast compilation route. |
| 100. [Cogent / Dargent](https://people.eng.unimelb.edu.au/rizkallahc/publications/dargent.pdf) | Existing representation checks; deferred general layout refinement. [Portable layouts](../portable-memory-planner.md) and [representability experiments](representability.md) keep bytes, alignment, aliases and capability constraints visible. | Dargent's Isabelle layout compiler is not imported. A general source-type-to-capability-layout proof needs the actual HoldFast type/representation frontend, outside this static planner pass. |
| 101. [StarMalloc](https://arxiv.org/html/2403.09435v1) | Alternative hosted allocator, not the runtime behind fixed backing. The strong library-interface idea informs [resource contracts](resource-contracts.md). | Guard pages, virtual memory and online concurrent allocator machinery do not match this target. No StarMalloc code or F*/Steel proof is imported or credited as a static placement theorem. |
| 102. [Verified Sequential Malloc/Free](https://www.cs.princeton.edu/~appel/papers/memmgr.pdf) | Adapted strong resource-aware versus weaker client interface. [Guaranteed-success contracts](resource-contracts.md) pair credit accounting with independently checked fixed backing. | Scalar free bytes cannot establish that a suitable block exists; the paper's resource vector and this interface's concrete backing are essential. No sequential bin allocator or VST proof is imported, and source/target adequacy remains explicit. |

For device-mediated release, the
[interactive machine-code timing comparison](../../assurance/proof-reuse/systems.md#sys-interactive-timing-event-bounds-at-machine-code)
is a candidate for [qualifying elapsed bounds](resource-contracts.md#existing-accounting-and-refinement-boundary)
from matching machine events and admitted hardware and service costs.


## Compiled pool geometry and prepared slots

Two later papers supply candidates for the elastic pool. The standing service
uses a composition-fixed class and slot table. Its allocation path selects a
free slot in the requested class, zeroes it and issues the grant. Compare under
the same domain, island, memory class, holder obligations and extent.
[Pool service and member heap](../../../components/pool/README.md) ·
[R-08-047b](../../spec.md#r-08-047b) · [R-08-047e](../../spec.md#r-08-047e)

### jwmalloc as a placement candidate generator

jwmalloc's closed sibling tree subdivides a range so that every node and every
contiguous run of siblings has a length in the allocator's size-class set.
Uniform slabs allow the donor to reformat an empty slab for another small-object
class. Sections 3.2 and 4.2 give the class and splitting rules, and section 5
reports bounded checking under weak memory. [OSDI 2026 paper](https://www.usenix.org/system/files/osdi26-wang-jiawei.pdf#page=6)

Use the split rule offline to propose divisions of a single composed pool into
legal fixed slots. For each input, compare its proposed class mix and bases
with the standing class mix and ordinary [Q5 placement](../placement-search.md)
under the same request envelope. For every offered slot, check the actual base
and length, class alignment, exact representability, island and bank binding,
and separation at the revocation granule. A sum of legal lengths can fail
when its starting address cannot carry exact capability bounds. Emit only the
immutable class and slot table that the checker accepts, and charge its layout
gaps, internal slack and metadata. Retain the standing table if a candidate
omits a required class or the split is unsupported.
[Representability model](representability.md#1-the-model)

Keep slot classes fixed at runtime. A research comparison with several
predeclared layouts for one extent must first supply a public selection and
transition contract. For every successor start, prove that all predecessor
slots whose bytes intersect the successor have completed holder discharge,
sweep and zeroization. A live small allocation can pin a slab and a released
allocation can still pin it through a saved context or a delayed completion.
Account for both cases across the phase boundary. The standing pool validator
requires disjoint slots in one table. The public-phase experiment identifies
the additional premises for any later comparison of overlapping tables.
[Public-phase reuse premises](phases.md#the-surviving-conjecture)

### CapBuddy as a prepared-slot candidate

CapBuddy's seL4 prototype materializes frame capabilities in batches and makes
each completed batch visible atomically. Its allocator distinguishes free and
allocated materialized blocks from backing that it has yet to materialize.
The multi-client burst experiment observed stock misses and a large
tail-latency increase. [November 2026 preprint](https://arxiv.org/html/2611.13036v1#S4) ·
[Burst results](https://arxiv.org/html/2611.13036v1#S6.SS3)

Compare preparation of already assigned slots with on-request zeroization.
Use the same class and slot table for both runs so the result measures
preparation. In the candidate, the pool's existing owner zeroes eligible fixed
slots only during its reserved background budget. Publish a slot index to its
class's ready set after the complete reuse gate and zero pass. The pool owner
keeps exclusive access until it consumes the index and issues the existing
exact, fresh grant. The ready set records that a slot is current and fully
zeroed, with every holder from its previous allocation discharged. Charge
capacity and work for unprepared free slots and in-progress batches.
On a miss, exercise the declared bounded exhaustion path. If the comparison
allows on-request preparation, charge its full worst-case cost within the
existing request budget. Class-local stock comes from the assigned backing.
CapBuddy's external refill, frame retype, locks and reclaim across allocators
belong to its seL4 setting. [Pool confinement](../../spec.md#r-08-047c) ·
[Exhaustion](../../spec.md#r-08-047d)

For every class at each request boundary, count initial ready stock and
publications ordered before that request, then subtract earlier grants.
Evaluate the least ready stock over admitted prefixes with the earliest
eligible requests, latest permitted publication and longest permitted holder
delay. A ready slot tied with a request counts only if the schedule and proof
place publication first. Use the existing release envelope and charge service
and reserve at every phase, including busy phases that carry backlog into the
next frame. Refuse a guarantee of timely success if a required request can
find zero stock. Check that refill lag, repeated misses and readiness-dependent
completion or refusal remain within the declared timing and observation
contract. [Reclamation envelope](envelope.md#the-bounds-and-the-argument-for-each)

### Matched comparison and acceptance

- Start with the [size-class, alignment and arena witnesses](corpus.md#geometric-fit-and-typed-refusals).
  The fixed-class witness isolates class stranding while enough contiguous free
  backing exists. The existing allocator campaign supplies the standing grant,
  exact-bound and holder behavior. These replays establish their bounded fixture
  outcomes.
- Replay alternating class demand, a partly live slab with adjacent free slots,
  fragmented space that fits only at an illegal base, and a request for a full
  extent with one retained granule. For prepared stock, include exhaustion one
  request before the next publication, simultaneous client bursts, a reset or
  incomplete zero pass, and delayed completion by each holder kind present in
  the roster. A premature publication, stale or duplicate grant, outward bound,
  cross-domain slot, unfinished work dropped at frame wrap, or missed declared
  deadline rejects the candidate.
- On M7.1's accepted roster, hold demand, policy and the nonallocator workload
  fixed, and record each variant's image and configuration. Report per class
  and island the accepted request envelope, class refusals and pool misses,
  reserved span, metadata, peak quarantine and in-preparation backing, sweep
  and zero bytes, minimum ready stock and worst
  request and release-to-reuse bounds. A geometry candidate must improve the
  admitted demand or reserved span. A preparation candidate must improve the
  declared request bound or the demand it serves within that bound. In either
  case retain the standing choice unless all class, reuse, isolation and peer
  service guarantees hold and the complete composition fits its existing
  resource and schedule limits.

#### Bounded host geometry comparison

[The offline comparator](../../../tools/vos/pool_geometry.py) compares two
immutable tables in the same admitted host pool envelope using the same finite
class-request and held-extent snapshots. It calls the existing pool-plan
validator for alignment, representability, arena, allowance and revocation
granule separation. Its optional packing proposal fixes one class order; it
does not search for or certify an optimum. The comparator refuses class-table
or envelope changes, omitted demanded classes and changes that discard a held
extent. A live extent retains its exact class, base and length. A retained
fragment blocks the containing slot through its revocation granule. Neither
case authorizes a transition between tables.

The output separates the occupied table span, slot bytes, layout gaps and
unused arena tail. Each snapshot reports per-class slots, blocked slots,
requests, geometric fits, misses, and slack of the fitting requests in their
given class-local order. It marks a fixture improvement only when no class
loses a fit and the table span does not increase, with at least one improved
fit or a shorter span. A smaller table span does not release the independently
fixed arena reservation, and a geometric fit does not constitute a grant.

Run `python tools/run.py test --only pool_geometry` for the alternating class
demands, partly live slab, illegal-base fragmentation, retained-granule
refusal and matched-span comparison in [the focused
cases](../../../tools/tests/test_pool_geometry.py). They exercise the existing
host class geometry and compare byte and granule counts against an independent
finite oracle. The reports describe bounded synthetic snapshots, not actual
bank placement, metadata or timing; they do not establish that any held extent
may be released.

#### Bounded host prepared-stock comparison

[The offline replay](../../../tools/vos/pool_prepared_stock.py) consumes the
standing host allocator's ordered zero/grant pairs, writes and retirement
observations. Both arms retain the same fixed plan and observed grant extents;
moving a grant would change the identity of its later retirement. The candidate
starts without prepared backing. Explicit preparation and publication actions
precede an atomic request boundary. Publication requires a fully zeroed free
slot; a released slot remains ineligible until the observed barrier and the
sweep that included it have both completed. Partial preparation carries across
frame boundaries in the reserved slot. A comparison reset discards preparation
and readiness without discarding work already charged or manufacturing a
retirement completion.

Each frame has a declared background zero-byte work budget. At every request,
the replay counts class-local readiness before the grant, checks the published
stock against its prefix credits and debits, and compares the full eager zero
charge with a zero charge for a ready matched slot. An unprepared slot is a
miss; explicitly enabled eager fallback charges the full extent, even when
partial preparation already consumed background work. Both arms compare these
charges with the same declared request-work ceiling. The report preserves full
reserved backing, per-class slot and byte charges, minimum stock at requests,
publication/consumption/reset counts and peak in-preparation backing. If the
candidate misses, later observations still describe the standing counterfactual,
not an executed candidate grant.

`python tools/run.py test --only pool_prepared_stock` replays actual finite
[host allocator campaign histories](../../../tools/vos/elastic_pool_campaign.py)
and exercises a matched burst, delayed retirement, two-generation sweep,
partial zeroing across frames, reset, same-boundary ordering and budget refusal.
An independent finite set-accounting oracle compares request prefixes and work
charges. An idealized schedule preparing each observed slot immediately before
its request is a feasibility witness in the declared host comparison only;
it is not a schedule derived from a target workload. Successful observations
alone supply neither attempted-but-refused requests nor a complete machine
holder census. The zero-byte budgets and request ceilings are declared units,
not cycles, measured WCET or a product benefit. The real prepared-stock and
compiled geometry qualification still require the accepted roster, actual
schedule and holder inputs under the matched target predicate above.

Q5b owns the comparison of candidate geometry. Q22a's holder and schedule
contract and the M4.4/R2 join own the reuse evidence. Q32's workflow pilots
supply workspace transitions, their peak overlap, hibernation costs and
failure paths. M7.2 owns the real allocation and retirement capture. Verify
compiled operation bounds and all required observations on the target before
crediting a candidate with a product gain. [Plan](../../../PLAN.md#static-memory-research) ·
[Holder coverage](reclamation.md#holder-coverage-and-what-it-is-coverage-of) ·
[Workflow qualification](../workflow-profiles.md#qualification-sequence) ·
[Allocation churn](../contracts/roster-measurement.md#allocation-churn)

## What acceptance means

The [candidate adapter](candidates.md), [certificate path](certificates.md)
and [resource contract](resource-contracts.md) each own their replay
commands, supported inputs, source identities, negative cases and remaining proof
boundary. These artifacts carry the measurements; this table does not copy their
changing result counts or spans. The [portable planner guide](../portable-memory-planner.md)
remains the common model and ordinary placement interface.

The contract-to-instance relation, layout feasibility, objective exclusion and
target reuse are separate obligations. An external UNSAT certificate cannot prove
that the frontend supplied every real program path. A modeled bounded release
trace cannot prove a device's worst-case completion time. The absence of those
joins is a concrete reason to retain the source and target qualification work,
not a reason to reimplement a generic solver or claim that a tested example
closes a production requirement.

Q5b owns comparison against the actual composed roster and compiled service
contracts. Q22 owns physical holder coverage, completion, revocation and safe
reuse. Broader HoldFast ownership/effect/metatheory and compiler papers remain in the
[language verification strategy](https://github.com/symbiogenesis/HoldFast/blob/main/docs/assurance/verification-strategy.md); this
static-memory disposition does not pronounce those independent integrations done.
