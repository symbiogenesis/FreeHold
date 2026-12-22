# Static memory without an MMU: capacity limits and a research agenda

> Non-normative research companion. The [requirements register](../requirements-register.md) remains authoritative. This document identifies limits, surveys research, and proposes experiments; it changes no admission criterion or architectural exclusion. Literature status is checked through 13 September 2026. Proposed conjectures below are this document's research questions, not established results or claims made by the cited authors.

Static allocation makes memory use explicit and bounds interference. It does not make every unused byte available to every request. A useful research objective is to **increase the workload a fixed physical memory budget can admit, while retaining bounded execution, capability isolation, and no address translation**. Zero waste is too broad a target: some reservation is the cost of an unconditional service guarantee, some is required for safe reuse, and some is avoidable layout or representation overhead.

The most promising first work is offline: improve physical placement, change object lifetimes and representations, and jointly schedule computation and reclamation. More flexible sharing and movement deserve separate experiments with their changed assumptions visible. Neither a new allocator nor a new MMU is a prerequisite for studying the first group.

The production laptop gives each desktop principal and concurrent guest activation a separate resource envelope. A profile's general domain may serve one predesignated principal. Each domain has a pool of fixed extent for each memory class on each island it occupies. Runtime allocation, fragmentation and quarantine consume that extent, and sweeps use the domain's reserved time. The static-placement experiments below apply outside these pools and to the placement of the pool extents themselves. [Desktop placement](../spec.md#r-14-011c) · [Principal isolation](../spec.md#r-14-011d) · [Pool contract](../spec.md#r-08-047a)

## What remains valuable

The [static memory plan](../spec.md#r-08-010) gives every object a bounded home before execution. The [capacity contract](../spec.md#r-08-045) refuses an image whose physical reservations do not fit; runtime occupancy remains variable, and a [full pool](../spec.md#r-08-047) can decline service. This is a useful separation of admission from operation, even when utilization is poor.

The design's retained advantages have different causes. Removing online placement removes its search, allocator state, and synchronization costs. Fixed ownership prevents one compartment's burst from consuming another's reservation. CHERI bounds supply access control without page translation; the absence of page tables, TLBs, faults for demand paging, and shootdowns removes their state and proof obligations. The fixed memory classes and fabric schedule support timing analysis. Exact slot plans expose initialization, revocation, and capacity costs to checking before deployment. No single one of these properties establishes all the others: in particular, an MMU-free system can have a dynamic allocator, and a statically allocated system can have wasted space.

Keeping these advantages is the baseline for comparison. A capacity gain is useful only after charging its additional instructions, metadata, zeroization, reclamation, memory traffic, deadlines, and proof obligations.

## What fragmentation and stranded capacity mean here

"Free" needs an owner, a size, a location, a time, and permission to reuse. A byte holding no useful payload can still be unavailable to the request under consideration. This is usually **stranded capacity**, not a lost-pointer memory leak. Safe revocation deliberately makes old authority unusable; eventual reuse is a separate property.

| Cause | How capacity becomes unavailable | What could improve it |
| --- | --- | --- |
| Physical packing gaps | Contiguous objects with overlapping lifetimes constrain where other objects fit, even in an offline plan | Better packing; a different schedule or object representation |
| Alignment and bounds granularity | Object bases and extents satisfy native access, tag, and exactly representable capability bounds | Layout and representation changes with exact narrowing retained |
| Fixed size classes | A small payload occupies a larger slot; one class fills while another is empty | Compose different classes; bounded segmented representations |
| Peak reservation | Backing remains reserved while a pool is below its admitted peak | Prove mutually exclusive use, stream state, or change the promised service |
| Ownership and placement restrictions | A different island, pool, memory class, or bank has space the requester cannot use | Recompose ownership or placement; runtime borrowing needs a different contract |
| Extended retention | A region, saved state, alias, or asynchronous operation keeps storage unavailable after its last useful computation | More precise ownership transitions; smaller regions; earlier completion |
| Quarantine and recovery | Retired objects await containment, sweep and initialization; restart workspaces require room during failure | Jointly budget retirement bursts, sweep service and recovery overlap |
| Duplicate contents | Independently owned mutable state happens to contain the same data | Statically justified sharing or recomputation; value-based runtime deduplication changes assumptions |

These categories are diagnostic, not an additive accounting formula. A quarantined slot can also contain alignment padding. A measurement needs a disjoint byte ledger and may attach several explanations to the same byte; adding independent estimates double-counts it.

Consider a deliberately synthetic composition with two owners, each holding a pool of four 64-byte slots. If one pool is full and the other empty, a fifth request to the first owner fails despite idle backing at the second. No online allocator has created a hole, and no pointer is lost. The existing no-borrowing rule makes the unused capacity unreachable to that request. More accurate placement within either pool cannot fix this example.

Likewise, two free 32-byte extents separated by a pinned live object do not satisfy one contiguous 64-byte request. This is an example of a particular layout, not proof that the best offline layout must have that gap. The distinction between a poor assignment and an unavoidable optimum matters.

### Live payload is a lower bound, not a placement theorem

For one fixed execution schedule and one allocatable address arena, let each object have size `s_i` and lifetime `[b_i, e_i)`. Define:

```text
L = max_t sum of s_i over objects live at t
OPT = minimum span of a legal, fixed, contiguous placement
P = span of the particular legal placement emitted by a planner

L <= OPT <= P
```

The inequalities assume the same objects, lifetime endpoints, and legal constraints in all comparisons. `OPT - L` is the unavoidable gap for that model; `P - OPT` is planner suboptimality. Neither equals total platform overhead. Apply the model separately to physically distinct arenas; adding capacities from different memory classes does not make their bytes interchangeable. For a real image, lifetimes extend through safe reuse, and metadata and recovery reservations belong in the charged model.

General offline dynamic storage allocation can require `OPT > L`. Buchsbaum, Karloff, Kenyon, Reingold and Thorup study precisely this separation and provide approximation results, including a polynomial-time `(2 + epsilon)` approximation in the general problem. That result assumes the paper's rectangle/interval model; it is neither equality with live load nor a guarantee for an arbitrary greedy planner with added CHERI, island, and bank constraints. [*OPT Versus LOAD in Dynamic Storage Allocation*, SIAM Journal on Computing, 2004](https://epubs.siam.org/doi/10.1137/S0097539703423941)

### What the classical approximation frontier can bound

The classical DSA instance has known sizes and fixed time intervals, one unbounded address strip and freely chosen contiguous bases. Its hardness and approximation frontier matter here because extra reserved span consumes physical capacity, but a capacity ratio becomes die area only after the selected memory macro, metadata, redundancy and layout costs are accounted for. The paper also bounds `OPT/L` as `1 + O((h_max/L)^(1/7))`, with `h_max` the largest object; that asymptotic relation is distinct from an algorithm's approximation ratio against `OPT`. Neither is a numerical tapeout allowance without the theorem's constants, instance premises and an admissible construction.

Two questions must stay separate: how closely a polynomial-time algorithm can approach `OPT`, including the general PTAS question, and the extremal gap between `OPT` and live load. The [2020 packing-problems lecture](https://people.iith.ac.in/caldam2020/talks/school-arindam.pdf) lists breaking DSA's factor-two approximation barrier as open. This research tracks that frontier; it adopts no general PTAS or tight universal `OPT/L` value.

The [structural analysis](../implementation/static-memory/structure.md) measures distance from laminar lifetimes by minimum deletion number `k`. Even with every base freely chosen, load attainment is NP-complete for binary extents at `k = 2`, or at `k = 3` when crossings are triangle-free. Both proofs use the crossing graph, which excludes nested pairs even when they interfere. The triangle reduction distinguishes optima differing by one cell, leaving the general approximation question open.

For Q5b comparisons, record the exact theorem model beside any theoretical ceiling. Removing platform constraints gives a relaxation and hence a lower bound on the constrained optimum; a placement or upper bound in that relaxation is not an upper bound for the real image. Charge alignment and representability rounding explicitly, retain separate arenas and owner/bank restrictions, and check each emitted candidate through the existing placement checks. A theoretical reference and measured heuristic spans answer different questions; neither replaces the other's evidence. No new optimizer or checker is authorized by citing an approximation theorem.

Bin packing is adjacent but also has a different objective: minimizing the number of identical bins for a list of items. Hoberg and Rothvoss give a randomized expected-polynomial algorithm within `O(log OPT_f)` bins of the Gilmore-Gomory fractional optimum; the [mathematical survey](open-math-conjectures.md#modified-integer-round-up-property-for-bin-packing) records the later claim of an unbounded additive LP gap and constant-additive approximation hardness, with its proof-review limits. That line does not directly bound R-08-018b's rounding waste inside fixed size-class slots: bins may mix item sizes, while this platform also fixes class reservations, lifetimes and ownership. Any transfer needs an explicit reduction preserving those constraints and must distinguish the integral-optimum additive-algorithm question from the LP integrality-gap question. [*A Logarithmic Additive Integrality Gap for Bin Packing*, SODA 2017](https://arxiv.org/abs/1503.08796)

### Exact special cases and quantifier scope

A useful exact special case is a fixed family of laminar object lifetimes: any two are disjoint or one contains the other. With fixed sizes, one arena, and no extra alignment or pinning restrictions, placing each object above its ancestors achieves the maximum simultaneous load. This elementary stack argument concerns those object lifetimes. Nested region scopes do not establish that all objects inside them die at their last use, and changing arbitrary lifetimes into nested ones can increase retention. Tofte and Talpin's region calculus establishes a safe region discipline with runtime allocation into regions; it does not establish a fixed physical slot and a tight whole-program capacity bound for every allocation. [*Region-Based Memory Management*, 1997](https://www.sciencedirect.com/science/article/pii/S0890540196926139)

Ownership alone also does not determine exact sizes, allocation multiplicity, or elapsed lifetime. An exclusively owned list can grow with input; an exclusively owned buffer can remain live until an external response. A composition needs explicit bounds and checked control-flow or protocol premises. A workload trace can suggest useful transformations, but one trace is not evidence that two reservations never overlap on any admitted execution.

There is another gap between one trace and all inputs. Suppose `N` unit-sized object identities each have one immutable offset, and the allowed modes activate any pair but never three. Every mode's peak payload is two units, yet every pair needs distinct offsets because it coexists in some mode. One layout valid for every mode therefore needs `N` units. This elementary example does not describe every possible pool implementation: generic reusable slots or different precomputed bindings can avoid its fixed-identity premise. It shows why the research must specify whether it optimizes one known trace, a conservative interference graph over all executions, or a finite family of checked bindings.

### Requirement scope and the remaining joins

R-08-012 distinguishes the absence of online packing from static placement gaps and states charged peak as a lower bound on legal span. Equality needs R-08-013's laminar, common-alignment and unrestricted-base premises or a checked placement with a matching lower bound. R-08-011 requires exported reservation intervals to cover every admitted execution, including authorized reuse; ownership and region names alone supply no such theorem. R-08-018's equal-slot pool has no variable-sized holes *within that pool*; R-08-018b accounts for size-class waste, R-08-019 for peak-versus-average capacity, and R-15-007k for quantized placement. All of these charges remain visible in the capacity report.

The [baseline](../implementation/static-memory/baseline.md) states the proof assumptions and counterexamples for these distinctions. The [memory-plan specification](../../proofs/MemoryPlan.v) checks interference against exported endpoints; sound extraction of those endpoints remains a compiler or composition-exporter obligation. The [placement-search contract](../implementation/placement-search.md) distinguishes live footprint from address span and padding, and refuses a footprint-gain claim from moving bases alone. Its witness plan is not a measured product roster.

[R-08-014's interference predicate](../implementation/placement-search.md#4-the-constraints-and-who-decides-them) requires physical disjointness when reservation lifetimes overlap. Disjoint lifetimes may share backing after the complete reuse gate. The feasibility check does not establish that gate or planner optimality.

## Application lifecycle and workflow profiles

The [workflow and hibernation contract](../implementation/workflow-profiles.md) owns the workflow literature comparison and Q32's qualification scope. Frozen residency saves execution but retains memory. Semantic checkpoint, complete authority retirement and sanitization can release an app's private working set into a prechecked slate binding; immutable code, checkpoint storage, services, quarantine and transition scratch remain charged. Joint optimization must include every transition and repeated mode changes, not only endpoint peaks. The revocation mechanism remains required. Desktop members use the elastic heap and hibernation ladder; slate bindings remain available for non-members and compositions without an elastic domain ([R-14-011c](../spec.md#r-14-011c)).

## Research with a plausible path to this design

The sources below supply methods and counterexamples. Their measured gains belong to their workloads and machines; this document transfers none of those percentages to FreeHold.

### Certified offline placement and joint scheduling

**Established method, unfinished integration.** OLLA jointly optimizes tensor lifetimes and physical locations using an integer program. Its useful lesson is that changing execution order can reduce live load while moving addresses alone cannot. Applying this to FreeHold requires preserving data dependencies, observable I/O order, functional results, and each admitted slot bound; training-graph freedom is not permission to reorder arbitrary operating-system effects. This work carries two names: the arXiv posting is the OLLA preprint, and the peer-reviewed version is *MODeL: Memory Optimizations for Deep Learning*, ICML 2023, PMLR 202:32618-32632, so a claim resting on review cites the latter. Nothing in either is machine-checked, and optimality holds only against the authors' own integer-program encoding and only where the solver proves it. The implementation the preprint names was renamed and is archived read-only by its owner: it is a readable MIT-licensed reference, not a maintained tool. [Steiner, Elhoushi, Kahn and Hegarty, *OLLA* preprint](https://arxiv.org/abs/2210.12924), [the MODel_opt implementation](https://github.com/facebookresearch/MODel_opt)

**Recent empirical candidate.** Lamprakos et al.'s *Futureproof Static Memory Planning* develops idealloc for large offline instances, including difficult cases beyond small tensor examples. The April 2025 version is a preprint submitted to TOPLAS, still at v1 with no journal reference, so it remains a preprint and not a reviewed result. It motivates scalable heuristics and a harder benchmark corpus, but its empirical success does not certify optimality or the feasibility of a FreeHold placement. The implementation is MIT-licensed and is not maintained: its last push is July 2025, and its own README disclaims both peer review and code quality. The preprint text is separately CC BY-NC-ND 4.0, a no-derivatives licence, so it may be cited and linked but not adapted; any description of the algorithm this project writes is written independently of that text. [Lamprakos, Xanthopoulos, Katsaragakis, Xydis, Soudris and Catthoor, *Futureproof Static Memory Planning*](https://arxiv.org/abs/2504.04874), [the pinned idealloc implementation](https://github.com/pxanthopoulos/idealloc/tree/3b7eb67f234905ebccb90e252b220189770c9dcb)

The first experiment reuses Q5's exporter and independent candidate checks. Compare existing enumeration with deterministic heuristics, then consider a solver only for a demonstrated coupled problem. An untrusted search can emit a checkable placement; proving optimality additionally needs a lower bound or an independently checkable infeasibility argument. Solver timeout means the search is unfinished. The current objective still preserves footprint before locality and changes no island assignment. Q5 conditionally discusses a solver, while R-05-104's criterion says no ILP machinery exists in the toolchain; any proposed solver integration needs that scope tension resolved first.

The candidate certificate systems have different checked subjects and trust bases:

- **FznDrcpCheck** checks DRCP proofs against FlatZinc models. Its Rocq soundness proof trusts the FlatZinc grammar, OCaml extraction and compiler; the DRCP parser is outside that trusted base. It is peer-reviewed and MIT-licensed.
- **CakePB** checks elaborated kernel-format pseudo-Boolean proofs. It is proved sound in HOL4, compiled by verified CakeML and BSD 3-Clause. VeriPB's format and elaborator feed it but are unverified; the two checkers are not interchangeable.
- **LeanCSP and PBLean** check in Lean and remain preprints. PBLean's scalable path trusts Lean's compiled-code axiom; its kernel-only path does not scale.
- **LRAT** has certified Coq and ACL2 checkers. The ACL2 checker declares 3-clause BSD in its file headers. The Coq checker's university-hosted tarball states no licence on its download page; its terms remain unread until the archive is inspected or the authors respond. The recent Lean import route is a preprint whose default mode also trusts the compiled-code axiom.
- **SCIP exact mode** solves rational mixed-integer linear programs and emits VIPR certificates for branch-and-bound, excluding presolving. SCIP is unverified and its 10.0 report is an unrefereed preprint.

The verified checkers establish unsatisfiability or a bound for an accepted proof. They verify neither the solver nor its algorithm. Sources: [FznDrcpCheck, CP 2026](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.CP.2026.24), [CakePB, CP 2025](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.CP.2025.21), [LeanCSP](https://arxiv.org/abs/2607.28459), [PBLean](https://arxiv.org/abs/2602.08692), [Lean LRAT import](https://arxiv.org/abs/2607.00815), [certified RAT verification, CADE-26](https://doi.org/10.1007/978-3-319-63046-5_14), [SCIP 10.0](https://arxiv.org/abs/2511.18580).

The register permits aggressive untrusted placement search **using existing checks**, not a new certificate checker. R-05-065 rejects a new verified artifact whose only benefit is performance on an already correct, leak-free path. R-05-066 permits an untrusted optimizer only when an existing checker decides its output. The [scaling experiment](../implementation/static-memory/scaling.md) and [placement-search contract](../implementation/placement-search.md) already supply feasibility, representability and lower-bound checks; searching harder needs no import.

Importing any candidate above would add a checker and fail R-05-066. R-05-104 separately excludes ILP machinery. R-05-105 rejects a new verified tool used only to tighten an already sound bound, such as certifying a smaller layout span; R-05-106 applies the same rule to artifacts. This does not restrict untrusted search whose outputs existing checks decide (R-05-066). Any surviving proposal would also need R-05-020's three demonstrations: a Coq-native result or mechanical bridge, no duplicate semantic anchor, and retirement of the interim it replaces. CakePB's HOL4 and the Lean candidates lack that bridge, and none of these candidates retires an interim.

A checked infeasibility certificate would establish a new verdict: no legal placement exists in the declared arena under the declared constraints. That is stronger than an unsuccessful search, so the no-tightening rules R-05-105 and R-05-106 do not reject it. R-05-066 still does: the proposed route adds a checker for an untrusted search. Adoption would require amending that criterion and meeting all three R-05-020 conditions.

FznDrcpCheck and the Coq LRAT checker are Coq-native candidates. The LRAT checker's unread licence blocks an incorporation decision. FznDrcpCheck has reviewed terms, venue and trust base, but importing it would trust its FlatZinc grammar, Rocq-to-OCaml extraction and compiler at the capacity-refusal boundary. The current route therefore remains untrusted search evaluated by existing checks.

R-08-012b also excludes sampled profiles, learned weights, and runtime feedback from placement. Research traces may evaluate a candidate but cannot silently become production placement inputs. R-08-018b separately permits a workload size histogram to inform the composition-fixed size-class set; that is a distinct input with a distinct purpose.

The optional [portable LRAT experiment](../implementation/static-memory/certificates.md) invokes a separately licensed Isabelle-LLVM checker as evidence-producing machinery under R-05-011b and R-15-094. Its external verdict grounds no admitted placement, infeasibility or refinement claim and supplies no instance-specific Rocq term. It does not meet the [placement disposition](architectural-alternatives.md#certified-placement-and-infeasibility-no-new-certificate-machinery)'s reopening conditions; the production refusal remains unchanged.

Q5's present enumerator ranks span and then padding while holding lifetimes fixed. Joint scheduling is a proposed extension that changes the emitted artifact and its live load; it is not a capability of that base enumerator.

TensorFlow Lite Micro is a useful engineering control: its documented arena distinguishes reusable head buffers, temporary storage, and persistent tail allocations. Measure all of them when reproducing its approach. A planned tensor head alone is not a whole operating system's memory budget. [TFLM memory-management documentation](https://github.com/tensorflow/tflite-micro/blob/main/tensorflow/lite/micro/docs/memory_management.md)

Apache TVM's unified static memory planning is a second engineering control, and what it offers is an interface rather than an algorithm. Its accepted RFC reduces every allocation across a whole program to a buffer size, a conflict set, an alignment and a set of candidate pools, then rewrites allocations into offsets in named workspace and constant pools; the planner behind that interface is one of three heuristics, selected by a pass configuration and opt-in. It states no optimality theorem and no non-overlap argument of any kind, which is precisely why it is a shape for an exporter interface and not evidence about a bound. It is also version-dependent: it shipped in the ahead-of-time executor path, and it fell with that path's C++ components, present at v0.19.0 and gone from v0.20.0 onward, so this reading is of the accepted RFC and of the v0.19.0 tree. Compare it with Q5's exporter for what a planner is told, not for what a planner concludes. [The Unified Static Memory Planning RFC](https://github.com/apache/tvm-rfcs/blob/main/rfcs/0009_Unified_Static_Memory_Planning.md)

### Regions, resource types, and explicit phase structure

**Published language research.** Spegion supplies implicit non-lexical, splittable regions, sized allocations, and a type-safety result. It offers a concrete basis for studying earlier region release and bounded subregions. Less lexical retention may improve capacity while making lifetimes less laminar and physical placement harder; both effects need measurement. Its source-language theorem does not supply CHERI-TAL lowering, quarantine, DMA ownership, or whole-image reservations. Its progress and preservation proofs are pen-and-paper, in no proof assistant, and it ships no implementation and no artifact, so it is a calculus to read and adapt rather than a component to reuse. [Hughes, Vollmer and Batty, *Spegion*, ECOOP 2025](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ECOOP.2025.15)

**Published resource analysis.** RaRust uses resource-aware types and prophecy potentials to infer linear resource bounds through Rust borrowing. This is evidence that ownership and quantitative resource reasoning can be combined, not that ordinary ownership already proves a bound. A transfer needs a cost semantics that counts peak resident storage and delayed reuse, not merely accumulated allocation or abstract ticks. Its own soundness proof is on paper, its inference is incomplete, and its bounds are linear and in a user-chosen tick metric. The same amortized-analysis line has a longer implementation record in Resource Aware ML, which is no more mechanized: no proof-assistant development connects that tool to its paper theorems, its newest release is a 2020 tarball rather than a repository, and the tarball bundles example code under the INRIA Non-Commercial License and an OCaml compiler front end under the Q Public License, so RaML's own files being BSD 2-Clause does not describe what vendoring the distribution would import. [Lian and Wang, *Automatic Linear Resource Bound Analysis for Rust via Prophecy Potentials*, OOPSLA 2025](https://stonebuddha.github.io/publication/lianw25/), [Resource Aware ML](https://www.raml.co/about/)

**Published mechanized space bounds, idealized models.** Two Coq developments mark the difference between a proved space guarantee and an inferred one. IrisFit is a separation logic with space credits, built on Iris for a concurrent calculus with a tracing collector, and its machine-checked results are that a verified program cannot exceed a fixed heap-space limit and that, given enough polling points, every allocation request is satisfied within a bounded number of steps. Those bounds are the ones a user states and proves, the collector and the calculus are idealized, and only heap space is measured: stack and time are not. memmgr is the closest published analogue here to an unconditional allocation guarantee, being a sequential malloc and free verified in VST against a separation-logic specification, with a resource-aware specification saying when allocation succeeds rather than permitting a null return at will, and a proof that the resource-aware specification implies the resource-oblivious one. It is sequential, its memory source is axiomatized at the boundary, and its guarantee is stated over CompCert C semantics. Both results come from a premise someone discharged, which is the same boundary the resource-type reading draws: a guarantee is proved, never implied by ownership. memmgr's terms are LGPLv3 from the repository it actually lives in, not the permissive terms of the toolchain it is usually attributed to, which decides reuse of its code and not reading of its specification. [Moine, Charguéraud and Pottier, *Will it Fit? Verifying Heap Space Bounds of Concurrent Programs under Garbage Collection*, TOPLAS 47(1), Article 3, 2025](https://doi.org/10.1145/3716312), [Appel and Naumann, *Verified sequential Malloc/Free*, ISMM 2020](https://doi.org/10.1145/3381898.3397211)

There is a local policy boundary: R-05-105 rejects a verified tool whose only yield is tightening an already sound bound. A research analyzer can diagnose retention and guide transformations. Admission of a new analysis requires another demonstrated yield or an explicit policy revision; a tighter inferred number alone is not an adopted lever. Under the current rules, prioritize changing the program into bounded phases whose existing certificate exposes the improvement.

### Recomputation, streaming, and representation changes

**Established optimization, workload-dependent transfer.** Checkmate formulates tensor rematerialization as a computation-versus-memory optimization and emits a static schedule. Adapt its method to pure computations whose inputs remain available: recompute an intermediate, tile a frame, stream a parser, or fuse adjacent stages so less data stays resident. Keep irreversible I/O, nonce consumption, and mutable observations outside replay unless a functional proof permits it. Use admitted worst-case costs and traffic, not the paper's profiled accelerator costs. [Jain et al., *Checkmate*, MLSys 2020](https://proceedings.mlsys.org/paper_files/paper/2020/hash/0b816ae8f06f8dd3543dc3d9ef196cab-Abstract.html)

**Published structural optimality, no solver.** Where the recomputation problem carries enough structure, an optimal schedule follows from dynamic programming and no solver is involved. CAMS derives checkpointing schedules for the discrete adjoints of multistage time-stepping schemes and argues optimality, fewest recomputations for a fixed step count and a fixed number of checkpoint slots, in a cost model counting recomputations and stage stores rather than wall-clock time; the argument is pen-and-paper, neither the argument nor the library implementing the schedules is machine-checked, and the reported speedups are measured. The transferable part is the shape of that result and not its schedule: an exactly optimal recomputation plan exists for a problem whose structure is fixed in advance, which is the regime admitted frames and declared phases impose here, so a structural restriction is what to look for before any exactness claim is reached for. [Zhang and Constantinescu, *Optimal Checkpointing for Adjoint Multistage Time-Stepping Schemes*, Journal of Computational Science 66:101913, 2023](https://doi.org/10.1016/j.jocs.2022.101913)

R-08-019e already admits recomputation and changes to the committed occupancy limit. The research contribution is a checked transformation and a useful frontier of bytes, cycles, bandwidth, code size, and energy. Repeatedly streaming weights from another machine changes the resident-inference contract; it is not an uncharged version of local recomputation. Reducing an occupancy promise or evicting state is a service change, reported separately from an equivalent implementation's capacity gain.

### Bounded pieces instead of mandatory contiguity

**Online allocation with split requests.** Bender et al.'s August 2026 submission studies *request fragmentation*, meaning deliberately splitting an allocation into pieces. For constant aggregate factor `k > 1`, it reports an optimal online ratio `Theta(log log Mbar)` when the actual peak live volume is unknown and bounded above by `Mbar`. The budget compares all-time peak simultaneous fragments with all-time peak simultaneous requests. A fixed small segment limit per object is a different model and does not inherit that result; knowing the actual peak volume also changes the bounds. The cited edition is a preprint. It is about online allocation, not a theorem for fixed offline slots. [Bender, Conway, Farach-Colton, Komlós, Kuszmaul and Wein, *Tight Bounds for Memory Allocation With and Without Request Fragmentation*](https://arxiv.org/abs/2608.28462)

The plausible local experiment is narrower: compile selected arrays, queues, or object collections into a bounded set of fixed chunks within one owner. Each chunk has its own valid capability and declared slot; no page-table translation is necessary. Bound descriptor count, tail slack, indexing, tag traffic, revocation, and DMA/vector access costs. A contiguous external ABI can force copying and erase the saving. Allowing the runtime to choose arbitrary chunks from a shared free set would add online placement and needs a separate architecture decision. The paper motivates exploring representation freedom; it supplies neither this implementation nor its proof.

### Reclamation as a capacity scheduling problem

**Existing mechanism, open composed cost.** CHERIoT's documented heap quarantine illustrates why logical deallocation and physical reuse differ. Its allocator and revoker are not implementations of this repository's software sweep and fixed schedule. Here the controlling obligations are [containment and reuse](../spec.md#r-08-007a), [bounded sweep service](../spec.md#r-08-007), and [the unmeasured teardown rate](../spec.md#r-08-008a). [CHERIoT memory guide](https://cheriot.org/book/memory.html)

A research model can describe release arrivals by a worst-case envelope `alpha(T)`, the maximum charged physical extents entering release-to-reuse in any interval of length `T`, including slot padding. If every release becomes reusable within a proved bound `T_reuse`, unreusable released storage is bounded by `alpha(T_reuse)` after the initial backlog clears, with a declared order for events at the same timestamp. Count Quiescing retention before containment as well as quarantine after it. Derive `T_reuse` from containment, outstanding authority, complete sweep coverage, and initialization service; do not substitute an average free rate. Optimize sweep slots and reserved capacity together, accounting for their feedback and each pool's service guarantees. A faster sweep is not free memory if it removes bandwidth required by the admitted workload.

## Exploratory branches that change assumptions

| Branch | Potential benefit | Boundary and decisive experiment |
| --- | --- | --- |
| Public, predeclared phase overlays | Reuse the same addresses for different objects when the earlier phase is completely dead | Same-owner reuse with proved non-overlap is already available under R-08-018a. Extending it to new runtime modes or owners needs transition, residency and authority proofs; inactivity alone does not kill saved application state |
| Bounded handle-based relocation | Compact movable state without an MMU by resolving a stable typed handle through bounded software metadata | R-08-020 forbids runtime relocation. Measure metadata, copy workspace and worst-case pause, and account for every direct capability, interior pointer, saved register, sentry and device loan; a handle indirection alone does not revoke escaped pointers |
| Cross-owner capacity lending | Use slack where another owner needs it | R-08-012c and R-08-047 forbid moving island boundaries and borrowing. Prove a new ownership transition, reserve return capacity, and specify whether denial or timing reveals the lender's private demand |
| Runtime value deduplication or compression | Recover capacity that static contents and occupancy analysis cannot predict | R-08-019a names this residue. Charge equality checks, labels, dictionaries, expansion reserves and worst-case decode; cross-owner equality and success can disclose data |
| Recomposition at reboot | Redistribute reservations for a different installed workload | Fits the generation model; quantify downtime and migration workspace. It cannot rescue the current generation's full pool during execution |

The phase experiments concern data. [Executable overlays](architectural-alternatives.md#static-code-overlays-a-deterministic-instruction-scratchpad-deferred-until-a-measured-resident-image-fails-the-capacity-budget) have their own deferral under R-15-100b and reopen loader and executable-memory obligations. Likewise, the existing [compression and deduplication disposition](architectural-alternatives.md#transparent-variable-rate-memory-compression-and-runtime-deduplication-declined) governs that table's exploratory branch; naming its potential gain does not admit it.

Two outside comparators sharpen the boundary. Mesh uses virtual-memory operations to compact physical backing while preserving C/C++ addresses, so importing its central mechanism would undo the no-MMU choice. Recent reallocation theory studies space and expected normalized movement cost with live-object relocation allowed; that does not establish a worst-case pause for a fixed-slot machine. Jin's published improvement sharpens that line to worst-case expected overhead `polylog(1/epsilon)` per update, and the parameter is the boundary: the model holds live objects to at most a `1 - epsilon` fraction of memory, so the guarantee weakens exactly as the arena fills, a gap to the `Omega(log 1/epsilon)` lower bound remains, and the paper separately proves that a polylogarithmic worst-case bound holding with high probability is unattainable. The guarantee is therefore an expectation in a model that may move live objects, the movement R-08-020 forbids. A better expected movement cost is not a shorter worst-case pause, and this design charges the pause. [Powers et al., *Mesh*, PLDI 2019](https://people.cs.umass.edu/~mcgregor/papers/19-pldi.pdf), [Farach-Colton et al., *A Nearly Quadratic Improvement for Memory Reallocation*, SPAA 2024](https://arxiv.org/abs/2405.12152), [Jin, *Memory Reallocation with Polylogarithmic Overhead*, STOC 2026](https://doi.org/10.1145/3798129.3800822)

A third comparator is nearer still, and its attraction is exactly what disqualifies it. Silva et al. prove on paper that a constant-bounded program, one whose execution length is syntactically limited for every input, can be allocated a stack of at most its maximum live memory, the `L` of the model above, plus a defragmentation scratch region bounded by the size of its largest variable, computed in polynomial time by treating control flow as a tree and scanning it; equality with that maximum holds only where in-place swaps are available. Both the scratch region and the equality case rest on moving objects during execution, which R-08-020 forbids, so the bound shares the changed assumption of the handle-based relocation branch above and is not an offline placement result. The bound also holds only after loop unrolling, treeification and dead-code elimination, and its defragmentation can expand code exponentially in branch count; the reported stack reductions are measurements on eBPF and bounded MLIR workloads rather than proved quantities. It is a preprint with no venue, nothing in it is mechanized, and the implementation it pins is the eBPF compiler it extends, under GPLv3: decisive for any reuse of that code, and not for reading the theorem. [Silva, Soares, Costa and Quintao Pereira, *Memory Allocation for Constant-Bounded Programs*](https://arxiv.org/abs/2608.14471)

The absence of an MMU is not the reason every movable design fails. Software handles, copying, and typed reconstruction are possible design choices. They add runtime work and authority transitions which the present design excludes. Study their cost explicitly if the offline approaches leave a demonstrated capacity failure.

## Open questions and falsifiable hypotheses

**A lower bound to keep honest.** Suppose `n` owners each require an unconditional reservation of `B` bytes, reservations cannot move between owners, and any owner may be selected to run. Each owner still needs its own `B` even if an external service rule permits only one active owner at once. Total reservation is at least `n * B`, whereas that rule's peak active payload is `B`. This is an elementary consequence of those premises, not an open conjecture. Fixed public phases with reusable ownership, weaker service guarantees, or runtime transfer change a premise. An optimizer cannot remove this cost while claiming all premises unchanged.

**Hypothesis: restricted lifetime structure can make exact planning practical.** For one arena, unit alignment and unrestricted bases, [hardness at two deletions](../implementation/static-memory/structure.md#load-attainment-is-np-complete-at-deletion-number-two) excludes exact `f(k) * poly(input length)` time unless `P = NP`. Can a producer exploit small numerical extents or recognize further tractable crossing graphs in actual reservation traces? Non-unit alignment, restricted positions, owner and bank constraints need separately stated variants and input encodings.

**Hypothesis: bounded segmentation buys useful capacity after its costs.** For at least one representative service with variable-sized state, an equivalent implementation using a composition-fixed segment limit admits a strictly larger demand envelope at the same physical capacity and no worse admitted deadlines than its contiguous baseline. Falsify the hypothesis for the selected workload if descriptors, padding, copy staging, code growth or bank traffic consume the improvement. This is an empirical claim about an identified service, not a universal approximation theorem.

**Open proof problem: compositional reuse under public phases.** Can per-component phase certificates establish global non-overlap and bounded reuse without enumerating every combination of component states? A useful theorem would compose fixed phase schedules with asynchronous completion, retained state, and the complete authority-revocation barrier. A counterexample in which a late device completion crosses a reuse boundary refutes a proposed rule. Secret-dependent phase selection additionally needs an explicit leakage model; public labels alone do not prove non-interference.

**Open tradeoff: useful slack versus private demand.** State a relational model in which a borrower's acceptance and completion time are observations, while another owner's occupancy is secret. Compare identical borrower requests under different lender demand. A lending policy whose observed result differs violates that model. Determine the minimal reserved headroom, padding, public release rule or deliberate declassification needed for useful sharing. No universal impossibility result is asserted here: the answer depends on which service guarantees and observations are required.

**Hypothesis: reclamation-aware scheduling outperforms placement alone.** On a bursty but bounded service, jointly choosing retirement phases, sweep slots and quarantine reservation admits more useful state than optimizing placement with reclamation costs fixed, at unchanged external service guarantees. Refute it on that workload if the required sweep traffic or worst-case arrival envelope removes the gain. A result showing that quarantine dominates packing is valuable even when no transformation wins.

## Research screened without an implementation workstream

These dispositions concern the present consumers and do not claim that the
underlying mathematics has no other application. Reopening one requires a
specific register obligation and a premise-preserving connection to it.

| Topic | Disposition and reason |
| --- | --- |
| P versus NP | Declined as a replacement security premise. Worst-case `P != NP` is not known to imply the average-case hardness required of cryptographic one-way functions. `P = NP` would defeat their asymptotic definition, even if its first algorithm were impractical at deployed sizes; practical break cost would still need a concrete analysis. Neither outcome is the present per-primitive assumption ledger. [Goldreich, *Computational Complexity*, chapter 7](https://www.wisdom.weizmann.ac.il/~/oded/CC/r3.pdf) |
| Williams' time-to-space simulation | No current implementation workstream. The theorem simulates a time-`t` multitape Turing machine in `O(sqrt(t log t))` space; it supplies no target WCET, CHERI refinement or affordable slowdown for an admitted service. The design permits separately admitted recomputation, so the reason is the missing bounded target implementation, not a blanket refusal of time/space tradeoffs. [Williams, STOC 2025](https://arxiv.org/abs/2502.17779) |
| Hilbert's tenth problem over number-field integer rings | No additional consumer identified. The number-field extension concerns solvability of unbounded polynomial equations over those rings; it does not supply a decision method or a stronger applicable limit for the platform's finite admission arithmetic. Integer-fragment restrictions belong to CHERI-TAL's own contract. [Alpöge, Bhargava, Ho and Shnidman, 2025 preprint](https://arxiv.org/abs/2501.18774) |
| Sensitivity conjecture | Declined for this scope. The proved relation concerns Boolean-function complexity; no reduction from a placement, entropy or admission obligation is supplied. [Huang, 2019](https://arxiv.org/abs/1907.00847) |
| Bunkbed disproof | Declined for this scope. A counterexample to a percolation conjecture supplies no correction or independence theorem for this machine's fault model. [Gladkov, Pak and Zimin, 2024](https://arxiv.org/abs/2410.02545) |
| Erdős-Faber-Lovász | Declined for this scope. The theorem for sufficiently large linear hypergraphs does not establish contiguous weighted placement, timing admission or their small-instance guarantees. [Kang, Kelly, Kühn, Methuku and Osthus](https://arxiv.org/abs/2101.04698) |
| Good locally testable codes | Watch list only. Constant rate, distance and local testability do not qualify a concrete fixed-latency correction datapath or its detection/fail-stop scope. Any proposal must identify code length, error model, decoder and timing before changing the ECC contract. [Dinur, Evra, Livne, Lubotzky and Mozes](https://arxiv.org/abs/2111.04808), [Panteleev and Kalachev](https://arxiv.org/abs/2111.03654) |
| Reed-Solomon list-decoding capacity | Watch list only. Capacity results for randomly punctured codes are combinatorial guarantees; they do not supply the platform's bounded decoder, a unique authenticated result, or an admitted worst-case latency. [Alrabiah, Guruswami and Li](https://arxiv.org/abs/2304.09445) |

## Desktop planner integration

The [portable planner](../implementation/portable-memory-planner.md) implements a
host boundary for fixed-instance placement with independently checked candidates,
a retained valid baseline, deterministic search budgets and separate evidence.
It covers bounded services as well as tensor workloads and records the exact
scope of its MiniMalloc, ExecuTorch and TFLite Micro adapters. Model compatibility,
API compatibility and acceptable deployment cost are distinct claims. Its
contract extractor strengthens the modeled coexistence relation; connecting
that relation to admitted HoldFast programs and actual device completion remains a
compiler and qualification obligation. Q5b owns the real-workload comparison,
Q22 the reuse boundaries and Q10 the product judgment.

The [static-memory literature disposition](../implementation/static-memory/literature.md)
evaluates allocation, certification and reusable-capacity donors entry by entry.
It links actual upstream candidate/checker integrations separately from adapted
resource-contract ideas, existing experiments and alternatives whose premises do
not match fixed backing. A cited theorem is credited only at its stated endpoint;
Q5b and Q22 retain the source, target and workload joins.

## Survey handoff to unfinished proofs

The [open-problem survey](open-math-conjectures.md) supplies research inputs, not
additional implementation commitments. Its allocation and scheduling findings
are consumed at the proof boundaries that would have to make them usable:
[placement reductions](../implementation/placement-search.md#8-research-handoff-for-future-placement-proofs),
[schedule synthesis](../implementation/contracts/schedule-record.md#research-handoff-for-schedule-synthesis),
[movable elastic storage](../implementation/contracts/elastic-domain.md#research-handoff-for-movable-storage),
and [prefix accounting and legal ordering](../implementation/static-memory/resource-contracts.md#research-handoff-for-ordering-and-prefix-bounds).
Those owners preserve the distinction between final balance, intermediate demand,
fixed backing and permitted relocation, and identify positive and negative cases
for any proposed theorem-to-implementation bridge.

The project-specific questions remain with the
[structural proofs](../implementation/static-memory/structure.md#research-handoff-for-the-open-structural-proofs),
[public-phase composition](../implementation/static-memory/phases.md#boundary-and-remaining-work),
[private-demand comparison](../implementation/static-memory/lending.md#checks-and-remaining-work),
[transformation refinement](../implementation/static-memory/transformations.md#research-handoff-for-remaining-transformation-proofs),
and [reclamation envelope](../implementation/static-memory/envelope.md#research-handoff-for-reclamation-aware-scheduling).
Their completed finite results remain available, and their all-executions,
compiler, physical and measured-workload joins remain open. No conjecture or
external proof package becomes an assumption of the existing proofs through
these links.

## Research todo list

The research deliverables, status and acceptance conditions are maintained in
[PLAN.md](../../PLAN.md#static-memory-research). This companion owns the analysis
and literature that inform those tasks.
