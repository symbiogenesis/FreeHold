# Schedule record and symbolic admission

This is the U-05 statement slice of [the prerequisite map](../../assurance/unassigned-proof-map.md). [ScheduleRecord.v](../../../proofs/ScheduleRecord.v) extends [CyclicExecutive.v](../../../proofs/CyclicExecutive.v)'s existing `Composition` and `Frame` vocabulary with the three outputs required by R-11-017. R-11-006 supplies the interval-arithmetic admission boundary. The artifact is an executable Gallina statement over composition inputs. It supplies no measured timing values, machine refinement, or deployed composition.

## Inputs and outputs

`ModeSchedule` carries the existing per-core frames, a finite operating-point catalog, the visit declarations, a partition-to-point assignment, the NoC grants, the watchdog windows, and a target re-entry window. A visit identifies an existing core and slot by index. It does not copy its slot geometry. Every frame slot has exactly one visit; missing, duplicate and out-of-range visits fail admission. All cores have one positive major-frame period and a phase smaller than that period.

The three outputs are fields of this single record:

| Output | Representation and decision |
| --- | --- |
| OPP assignment | `opp_assignment` maps a frame's existing tenant to an index in `schedule_points`. Repeated visits of one tenant therefore select one point. The record carries a decidable equality with proof for the tenant type. Admission checks the selected point against every visit and compares its speed order with every point satisfying all visits of that same tenant. |
| TDM NoC table | `schedule_noc` identifies a visit, a fabric resource, an absolute offset, width and work bound per grant. A grant fits its owner's slot, fits the common period and covers its bound. Grants on one resource cannot overlap. The sum of granted work for a visit covers its declared demand. A missing owner or unserved demand is refused. |
| Watchdog windows | `schedule_watchdogs` carries exactly one window per declared visit. The window opens by the slot's start, covers its full padded width and closes by the visit's deadline. Missing, duplicate, out-of-range and prematurely closing windows are refused. |

The NoC declaration permits simultaneous grants on distinct resources. The resource identifiers and the demand terms are composition declarations. U-03 must bind those identifiers and grants to the arbiter model; this statement does not establish NoC delivery, route consistency or timing noninterference. Watchdog windows state scheduled observation intervals; detector failure domains and the implementation of monitoring remain separate obligations.

## Bounds and operating points

Each visit has one `WorkBound` for every point in the mode's catalog, including points of another class. Only points matching the visit's declared execution class can qualify. Each row declares its non-memory execution time and read/write counts in each of M0.14's two memory classes. `work_time` adds that execution time and each count multiplied by the corresponding point's declared memory latency. Fetch accesses belong in the read count of their assigned class. The table's derivation from code and the model belongs to the WCET workstream.

All durations use one common composition-selected spine-time unit. Bounds derived in another clock domain must be converted conservatively before constructing these inputs. `speed_order` is the catalog's declared order within an execution class, with lower values slower. Its correspondence to physical operating points, catalog completeness, and the qualification of both memory classes' latencies are external input obligations. The statement does not turn ordinal ranks into frequencies or treat a witness number as measured. The existing `Composition` boundary cost must safely bound switching at every candidate point in the catalog.

For a selected point, the calculated work bound must equal the existing slot's declared bound, and that bound plus the full boundary cost must fit the slot and its declared deadline. The old frame admission also runs, preserving its harmonic-period and non-overlap checks. Candidate points are compared against those same slot widths, deadlines and boundary cost. `admitted_visit_selects_slowest_partition_point` proves that an accepted selection is no faster than any candidate satisfying every visit of its tenant. A faster point needed by one visit remains admissible when another visit alone would fit a slower one.

## Modes, re-entry and the transition boundary

`ModeCatalog` contains a nonempty list of independently admitted complete schedules. `every_catalog_mode_is_admitted` gives the per-mode result. The target re-entry declaration carries an offset, a positive reserved width and a work bound. Admission checks that the work fits and that the interval is inside, and disjoint from all partition slots of, every target core's frame. It reuses Q23d's interval geometry without assigning link-leap semantics to a mode entry. An occupied or undersized re-entry window fails admission.

This is the target-side re-entry seam of U-05. R-11-018 additionally requires directed transition certificates, runtime guards, old-to-new service-chain bounds, bounded pending requests, dwell/service bounds, checkpoint and restore accounting, revocation and zeroization service, peak-memory bounds, recovery destinations, and invariance under arbitrary permitted sequences. Those certificates and the RoT-attested transition implementation are not constructed here. Endpoint admission and an idle target entry window do not authorize a mode change. The workflow combinations required by R-11-018a also remain outside this slice.

## Ensemble compatibility

`FourOutputSchedule` carries `ModeSchedule` as its first three outputs and Q23d's existing `LinkTable` values as a further field. `ensemble_projection` constructs Q23d's existing `MemberSchedule` directly from the first three outputs' frames, preserving every frame by construction. `fourth_output_preserves_frames` states this relation. The existing Q23d emission checker still owns link agreement, guards, leap scheduling and ensemble admission; carrying a link table in this wrapper does not discharge those checks.

## Acceptance evidence

### Research handoff for schedule synthesis

The following non-normative research inputs belong to U-05's future producer and
its join with U-03's resource model and code-derived WCET. The
[survey](../../background/open-math-conjectures.md#allocation-fragmentation-and-scheduling)
owns their status and sources. A usable proof first maps the selected workload to
the theorem's job or transfer model, then maps its schedule into `ModeSchedule`
while preserving the existing admission checks. No synthesis result supplies
physical bounds, transitions, a new deadline or the target implementation proof.

| Research input | Remaining bridge and discriminating examples |
| --- | --- |
| [Reported ETH refutation](../../background/open-math-conjectures.md#exponential-time-hypothesis-and-strong-exponential-time-hypothesis) | A SAT-based producer needs a bounded-width encoding preserving visit timing, dependencies, common periods and every fabric conflict. Count auxiliary variables and encoding bytes, charge finite search workspace and time, and decode the assignment through the existing admission checks. Compare a valid decoded schedule with an assignment omitting a grant conflict; solver success alone supplies no schedule theorem, and search exhaustion supplies no infeasibility certificate. The reported result removes ETH/SETH-based barriers without selecting a producer. |
| [Strongly polynomial LP and superpolynomial polytope diameter](../../background/open-math-conjectures.md#strongly-polynomial-linear-programming) | If bounded search leaves a candidate frame period undecided, consider a rational relaxation into which every legal schedule for that period and workload maps. A Farkas certificate verified in exact arithmetic rules out the period once that mapping is established. A fractional assignment that splits an indivisible visit across two slots is a negative control. A proposed schedule still needs a discrete `ModeSchedule` that passes the [R-11-006 admission check](../../spec.md#r-11-006). Compare elapsed time, peak workspace and certificate size on the same workload. Budget edge pivots explicitly. The diameter result rules out a general polynomial bound on edge moves from an arbitrary starting vertex to an optimum. |
| [Three identical processors](../../background/open-math-conjectures.md#three-identical-processors-with-unit-jobs-and-precedence) | Recognize exactly three identical processors and indivisible unit jobs before evaluating the subexponential algorithm or the claimed polynomial-time construction. Prove precedence and slot preservation, and measure the actual producer: the supplied Lean polynomial bound has exponent 150020, while Jansen's December preprint reduces the fixed-machine-count exponent to `17.575 + epsilon` for `m = 3` (still restricted to unit jobs on identical machines). A varying-WCET job or a split requiring forbidden preemption rejects the reduction. The survey records the external proof's review and replay status. |
| [Unrelated-machine makespan](../../background/open-math-conjectures.md#unrelated-machine-makespan-approximation) | Derive finite compatible-core costs from admitted bounds, retaining dependencies, labels, communication and slot deadlines in the decoded schedule. A low-makespan assignment that misses a dependency or fabric grant is a negative witness. A general approximation or prediction-assisted result gives no full-platform ratio without this bridge. |
| [Few-type high-multiplicity scheduling](../../background/open-math-conjectures.md#asymptotic-rank-conjecture-and-exact-bin-packing) | Count job and machine types in the actual finite workload before considering the October constructive uniform/unrelated-machine makespan or `l_q`-load result. Bind each type's processing-time vector and multiplicity to admitted WCET and compatibility. Its aggregate assignment model does not supply precedence, frame-wrap, confidentiality or fabric grants: prove these survive decoding or reject the reduction. Exercise equal processing-time vectors with different dependencies or permitted slots; sharing a type cannot erase the distinction. Charge generator reconstruction and the parameter dependence before selecting a producer. |
| [Pinwheel certificates/complexity](../../background/open-math-conjectures.md#pinwheel-scheduling-certificates-and-complexity) and [5/6 theorem/relaxed synthesis](../../background/open-math-conjectures.md#pinwheel-scheduling-the-56-theorem-and-relaxed-synthesis) | Include the whole service and overhead in each unit slot and prove every recurring window, including frame wrap. The published density theorem proposes candidates; density above 5/6 is not a refusal. An EPTAS schedule for relaxed periods must still meet the original periods before admission. Exercise a wraparound miss, overhead overrun and forbidden relaxation. Dense NP-completeness does not supply short certificates for general feasibility. Capping periods at `2^(k-1)` before search keeps any produced schedule valid but is incomplete: `(3,4,5,20,22,36)` is schedulable while no stricter instance with largest period at most `32` is, so a refusal after capping is not evidence of infeasibility. A compact schedule representation still needs bounded expansion or a correspondence proof to this explicit record. |
| [List edge coloring](../../background/open-math-conjectures.md#list-edge-coloring-conjecture) and [Goldberg-Seymour](../../background/open-math-conjectures.md#goldberg-seymour-and-the-number-of-transfer-rounds) | Prove conflicts are exactly shared endpoints for unit transfers, with repeated transfers as parallel edges; bind colors and permitted lists to actual grants. The ordinary coloring theorem and the disputed constructive preprints offer a round bound and candidate algorithms whose colorings remain directly checkable, not a list-coloring theorem. Use solved bipartite or stated prime-order special cases only after recognition. Check endpoint conflicts, a forbidden listed slot, an extra routed-resource conflict and unequal durations before claiming the model fits. |
| [Unique-machine precedence scheduling](../../background/open-math-conjectures.md#unique-machine-precedence-scheduling-and-communication-delays) | Model fixed-core visits with cross-core dependencies as this problem, and fabric latency as a communication delay, only after proving grant conflicts are absent or separately scheduled. The constant-factor hardness allows unbounded machine counts. For fixed `m`, serial topological order gives an `m`-approximation in the basic model. Check deadlines and grants separately. A duplicated job, an omitted grant conflict or a cyclic frame treated as one acyclic instance rejects the reduction. |

The [real-period pinwheel results](../../background/open-math-conjectures.md#pinwheel-scheduling-the-56-theorem-and-relaxed-synthesis)
offer periodic candidates. The general 5/6 and minimum-period-four 17/20
bounds allow exponentially long words. The 13/15 result requires a minimum
period of five and at most four distinct values. Check the actual frame
size and every task after expanding batches. For rational inputs the
[finite word test](../../background/pinwheel-evidence/README.md#rational-service-windows)
checks at least `ell` executions in every `ceil(ell*a_i)` slots for all
positive `ell`. Matching mean rates or rounding each period once is
insufficient. Dual covering enforces minimum rest between
executions; a covering schedule that misses a replenishment deadline is a
negative witness, even when it satisfies the covering density threshold.
The [HYM004 replay](../../background/pinwheel-evidence/README.md#a-cover-that-misses-a-service-deadline)
provides such a witness. A grant in every slot leaves task 7 unserved in
slots 30 through 36. Even a different assignment cannot fit the required
number of services in the frame.

The [phase-service extraction boundary](../phase-service/prerequisite-contract.md#schedule-and-resource-extraction)
still requires all joint traffic alternatives, refresh and completion occupancy.
A matching-round schedule can pass endpoint coloring while failing that boundary;
this is a useful negative comparison for a proposed transfer reduction.

For [streaming weighted matching](../../background/open-math-conjectures.md#streaming-weighted-matching),
count each input pass and the storage for retained edges and the output; Farhadi's
December Lean-verified `Omega(1/sqrt(epsilon))` pass lower bound confirms that
polynomial-in-`1/epsilon` pass overhead is inherent in adversarial-order semi-streaming.
Use a round with disjoint edges of weights one and zero, both required.
Returning just the first attains the optimal weight but fails admission.
Check required transfers and their windows separately from weight.

### No-wait synthesis for line topologies

Li et al. encode each path along a daisy chain as an interval of directed egress
ports. A color is a start-time layer. Replicas of a periodic stream have
restricted colors so each period receives its required visit. The efficient
construction assumes uniform forwarding steps and equal or power-of-two
periods. [No-wait TSN scheduling preprint](https://arxiv.org/html/2602.23700v1)

Q23d can use this as an offline candidate producer for a declared line segment
whose forwarding and periods meet those hypotheses. Decode each candidate to
the signed link tables and check both ends, encode/decode and crypto service,
shared grants, clock skew, guard bands and the leap ordering under R-11-017a.
One useful refusal is a conflict-free coloring whose decoded receive loses a
guard band or overlaps a crypto-core grant. A branched route, unequal forwarding
cost or unsupported period returns the workload to the existing search. The
coloring supplies no target timing or ensemble admission by itself.

### Existing finite statement evidence

The closed witnesses inhabit every new record. Conversion proves an accepted three-output mode, a two-mode catalog, and a partition with two visits whose joint deadline constraints require the faster point. The refusal witnesses include a slot overrun, a fitting OPP that is not the slowest, an incomplete bound table, a wrong execution class, duplicate or uncovered visits, missing or early watchdogs, overlapping NoC grants, unserved NoC demand, occupied or overrun re-entry, and a catalog containing a rejected mode. `schedule_decidable` exposes the executable yes/no verdict over the supplied finite bounds.

The focused check compiles the new module and its dependency closure with the pinned Rocq toolchain, audits assumptions, and independently kernel-checks the compiled module in the assigned native lane. The integrated `python tools/run.py proofs` receipt supplies the corpus count and final evidence. Host metadata, generated requirement fingerprints and the implementation landing record are integrated with that receipt; no witness establishes a release timing floor.
