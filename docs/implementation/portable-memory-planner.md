# Portable static-memory planning

FreeHold uses [ArenaPlan](https://github.com/symbiogenesis/ArenaPlan/tree/f8c5a7f979dcdf1d7261a6f75799c97b59a02252) for
native first fit. For an unreserved pool with a single half-open lifetime
per positive-sized buffer, no aliases, fixed offsets or explicit conflicts,
the [search](../../tools/vos/planner/_search.py) sends one batch of
`(size, alignment, start, end)` tuples to `arenaplan.place`. It maps offsets
back to buffer IDs in input order. The [checker](../../tools/vos/planner/core.py#check_placement)
validates each proposal against the original instance. Failure to place a
batch leaves feasibility open. FreeHold handles richer constraints locally
and retains a checked baseline when a candidate fails.

The [pin](../../tools/memory-planner/arenaplan.json) identifies the native
revision and source hashes. FreeHold [builds the extension](../../tools/README.md#updating-arenaplan)
outside the tracked source tree. Receipts bind the builder, binary, source
files, local policy and proof inputs. The [FreeHold command](../../tools/vos/cli/memory_planner.py)
owns input validation, selection and replay. FreeHold also owns the
[guest builds and dependency pins](../../tools/README.md#updating-arenaplan),
local proof requirement manifests, [physical placement checks](contracts/protected-placement.md)
and admission decisions.

HoldFast's [bounded event exporter](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/docs/assurance/arena-lifetimes.md)
produces an ordinary single-pool instance. Its [placement checker](https://github.com/symbiogenesis/HoldFast/blob/4396493280e7a85b9b16ce11cc636bf7fb37e1dd/docs/assurance/arena-placement.md)
can independently check the returned placement and generate a fixed-storage
C11 consumer. Neither command is required by the planner. The caller still
owes coverage of actual program uses and device quiescence. The
[HoldFast adoption decision](../../PLAN.md#holdfast-adoption-decision) governs
deployment in FreeHold.

This is an optional host research interface for bounded components. It implements
the placement and adapter work proposed in the desktop integration assessment.
The [requirements register](../requirements-register.md) governs FreeHold
admission; this library supplies no new production admission path. Q5b owns the
comparison on an actual composed workload, and Q22 owns qualified reuse evidence.

## HoldFast placement interchange trial

Use the pinned lifetime exporter's two-scenario example to test the JSON
boundary in both directions. FreeHold must accept the original instance and
ArenaPlan proposal, bind placements by buffer ID regardless of row order,
and preserve the source digest and quiescence assumption through evidence
replay. HoldFast must accept the placement array selected by FreeHold for
the same instance. Run this development trial in temporary storage with
independent builds of the pinned extension.

Cancellation at tick 2 leaves the device grant on `b0` active through
the release tick 4. The conservative interval across both scenarios is
`[0, 5)`. The checkers must allow `b2` to reuse its four bytes at tick 5
and reject that same layout if reuse starts at tick 4. The concurrent
buffer `b1` needs separate space. This trial covers declared intervals
and placement feasibility only. Actual device drain, workload coverage,
target lowering and admission remain separate obligations.

To repeat the trial, run each command through the corresponding checkout's
`tools/run.py` and use the same temporary directory for exchanging files.

1. In HoldFast, run `arena-lifetimes examples/arena_lifetimes.hf --plan ARENAPLAN PROPOSAL`
   with the local ArenaPlan clone. Save stdout as `INSTANCE` and compare
   its event digest with the source file's SHA256.
2. In FreeHold, run `memory-planner check --instance INSTANCE --candidate PROPOSAL`.
   Independently run `memory-planner solve --instance INSTANCE --work-budget 1 --json`
   and save stdout as `RESULT`. Run
   `memory-planner verify --instance INSTANCE --evidence RESULT --json`
   and check both caller assumptions. Save just the `placement` array from
   `RESULT` as `SELECTED`.
3. In HoldFast, run `arena-placement INSTANCE SELECTED`. Both directions
   must report `checked feasible`. Repeat both placement checks with
   `SELECTED` and a copy of `INSTANCE` changing only the start of `b2` to 4.
   Both must report a conflict between `b0` and `b2`.

FreeHold's [offline cases](../../tools/tests/test_memory_planner_arena.py)
use a local example with the same timing constraints and require no
HoldFast checkout. Run `python tools/run.py test --only test_memory_planner_arena`
to exercise placement row permutations, contract binding and an independent
byte occupancy check at both reuse ticks.

## Scope and planning horizon

A fixed memory plan can serve unpredictable requests when the number of concurrent
requests, their sizes and retention are bounded. The request contents and pool
occupancy can vary while the backing remains fixed. The planner therefore accepts
an allocation instance rather than requiring a tensor graph, HoldFast source or CHERI
capabilities. Its placement guarantee is conditional on the supplied instance
describing every permitted use.

Compile-time planning assigns backing from program structure and bounds.
Configuration-time planning specializes a bounded component before activation.
Repeatedly planning a new graph immediately before execution is another possible
desktop use, but does not satisfy FreeHold's prohibition on runtime placement.
The same algorithm must run at the horizon its deployment permits.

Useful non-ML boundaries include bounded service workspaces, parser and codec
scratch, packet queues, task frames, audio processing chains and render resources.
LLVM's [stack coloring](https://llvm.org/doxygen/StackColoring_8cpp_source.html),
Unreal's [render graph](https://dev.epicgames.com/documentation/en-us/unreal-engine/render-dependency-graph-in-unreal-engine),
JACK's [callback restrictions](https://jackaudio.org/api/group__ClientCallbacks.html)
and Linux's [memory allocation interfaces](https://docs.kernel.org/core-api/memory-allocation.html)
identify relevant existing boundaries. These are motivation, not implemented
adapters or evidence that every object in those systems can share storage. GPU
completion, escaped stack pointers and kernel allocation guarantees each require
their own integration argument.

The executable service example reserves independent worker slots and overlays
scratch only between exclusive phases of the same worker. Explicit conflicts
allow different workers to progress independently. Its reported reduction is
constructed arithmetic, not a measured application result. A late device user or
retained alias invalidates that overlay until the reuse contract permits it.

Arbitrary process growth, unconstrained browser state and variable file caches
remain online allocation problems on conventional desktops. Permanently
coexisting objects cannot overlap, and a private idle reservation cannot be lent
merely by improving placement. A virtual arena's span, committed pages, physical
residency and whole-system memory use are different quantities.

## Portable model and checked selection

Run these commands from the repository root with the
[pinned ArenaPlan extension](../../tools/README.md#updating-arenaplan).

```console
python tools/run.py memory-planner demo --json
python tools/run.py memory-planner contracts --json
python tools/run.py memory-planner resources --json
python tools/run.py memory-planner resources --resource-budget resources.json --json
python tools/run.py memory-planner resource-proof --resource-budget resources.json --json
python tools/run.py memory-planner plan --instance instance.json --baseline baseline.json --candidate candidate.json --work-budget 10000 --json
python tools/run.py memory-planner plan --instance instance.json --baseline baseline.json --two-stack --two-stack-max-objects 512 --json
python tools/run.py memory-planner structure-corpus --two-stack-max-objects 512 --json
python tools/run.py memory-planner check --instance instance.json --candidate candidate.json --json
python tools/run.py memory-planner solve --instance instance.json --work-budget 10000 --certify --json
python tools/run.py memory-planner verify --instance instance.json --evidence result.json --json
python tools/run.py memory-planner demo-tflm --json
```

`--instance` names a JSON object with `name`, `pools` and `buffers`. Each pool has
an `id`, `capacity` and optional `reserved` half-open byte ranges. Each buffer has
an `id`, `size`, `allowed_pools` and optional `alignment`, `intervals`,
`fixed_pool`, `fixed_offset`, `alias_of` and `alias_offset`. Optional `conflicts`
adds object-id pairs; `assumptions` records the caller's premises. Unknown fields
are rejected. Placement files contain an array of `{id, pool, offset}` objects.
`demo --json` supplies a complete constructed instance and baseline to inspect.
The result's `placement` array is the ordinary return value; preserve the complete
result separately when replaying its evidence with `verify`.

The command refuses explicitly supplied input files and controls that its selected
action cannot use, including a budget set to its usual default. For example,
`check --certify` is refused rather than returning feasibility evidence for a
requested optimality check. Refusal happens before input files are opened.

The [FreeHold planner](../../tools/vos/planner/core.py) models fixed-size objects, explicit
active intervals and conflicts, alignment, permitted pools, reserved ranges,
fixed locations and declared views. Instances and results preserve object
identity. Unsupported inputs fail explicitly; callers must not erase a field
to obtain acceptance. An inclusive lifetime adapter must check endpoint overflow
before converting to half-open intervals. Zero-size objects, integer ranges,
alignment and alias bounds belong to the contract rather than to solver guesses.
A conservative interval conversion can preserve safety while losing packing
opportunities from a richer branch or asynchronous conflict relation. Its
optimum applies to the converted instance, not automatically to that richer
behavior.

The ordinary result is a list of pool/offset assignments. A separate evidence
record binds the instance, checker, selected objective, assumptions and proof
endpoint. Evidence distinguishes checked feasible, checked optimal, checked
infeasible and unknown/unsupported. A timeout supplies no infeasibility or
optimality conclusion. A legacy adapter can expose fewer ordinary statuses only
while retaining the richer diagnostic record separately.

FreeHold's `plan` command first checks and retains the supplied baseline.
It checks every candidate independently and accepts an improvement only
when each pool stays within its baseline limit. It reports the objective
and uses a stable tie-break. A positive `--work-budget` enables bounded search
for `plan` and `solve`. With `--two-stack`, `plan` runs the requested candidate
after checking the baseline. Failure or exhaustion leaves the checked
incumbent available.
An invalid baseline is refused, since it cannot establish the non-regression
premise.

The deterministic work limit covers the planner's finite search and replay.
Optional synchronous candidate callbacks are caller code and must impose their
own resource limit; the library isolates their input data and catches failures,
but cannot preempt arbitrary Python computation. Production integrations should
run heavyweight generators off-device with their own bounded execution policy.

For unchanged instance `I`, valid baseline `P0` and declared objective `J`, this
selection rule establishes `Valid(I, result)` and `J(result) <= J(P0)`. It does not
establish shorter compilation, lower host memory, better cache behavior, fewer
bank conflicts or faster target execution. A smaller sum of pool heights can
worsen a scarce pool, hence the componentwise guard. Alignment, metadata,
representability and runtime evidence storage must be charged in any deployment
that requires them.

Scheduling changes, recomputation, splitting, movement and changed revocation
rules alter the feasible instance. They remain separate opt-in transformations
in the [existing research experiments](static-memory/experiments.md), rather than
transparent offset substitutions.

## Recognized bipartite-crossing candidate

The optional `--two-stack` candidate uses FreeHold's
[two-laminar-stack construction](../../tools/vos/static_memory_structure.py#two_stack_placement)
under Q5b's comparison boundary. Its supported subset has one pool,
one nonempty half-open lifetime per positive-size buffer, and no reserved
ranges, fixed locations, aliases or explicit extra conflicts. Every alignment
must divide every buffer size. The construction preserves alignment because
each offset is a sum or difference of whole sizes. Object identities and
endpoint semantics survive conversion. A non-bipartite crossing
graph or an unsupported field is a diagnosed refusal, never a reason to erase
a constraint. A declared object-count bound limits recognition and construction;
the candidate does not invoke the research module's exponential fallback.

`plan` and `demo` accept `--two-stack` only with an explicitly supplied positive
`--two-stack-max-objects`. The result's `two_stack_candidate` records recognition,
the common size divisor in `unit_bytes`, the peak live load and checked pool
heights on success. On refusal it records the reason. The service demo's
explicit cross-worker conflicts trigger refusal while the command retains its
usual checked result. `structure-corpus` uses FreeHold's
[synthetic comparison corpus](../../tools/vos/planner/_corpus.py)
and the same explicit bound to report recognized cases and selected byte spans.
It performs no elapsed-time measurements. Result source hashes bind the adapter,
structural constructor and corpus owner. Unsupported controls are refused before
any input file is opened.

Acceptance requires that supported nested, crossing and adjacent-endpoint cases
produce independently checked placements at peak live load; small cases agree
with exhaustive optimum evidence. Unsupported and over-budget cases preserve
the checked supplied baseline. Candidate corruption must be rejected by the
ordinary checker. CLI controls are explicit, cannot be silently ignored by
other actions, and bind the candidate implementation's source identity to the
result. A structural producer's optimum label supplies no new admission theorem:
the existing finite certification endpoint remains separate. Corpus reporting
records eligibility and span, with no elapsed-time benchmark or product-capacity
credit. Q5b still requires the actual roster and target constraints.

## Compatibility boundaries

The [TFLite Micro demonstration](../../tools/vos/planner/adapters.py)
uses [pinned headers](../../tools/memory-planner/native/interfaces.json).
Model compatibility preserves the feasible instance. API/file
compatibility additionally preserves names, ordering, types and errors.
Operational compatibility additionally covers initialization resources,
execution cost and deployment behavior. An adapter demonstration establishes
only the boundary its tests exercise.

MiniMalloc illustrates a separate interchange format. Its rich representation includes
inactive gaps, fixed offsets, alignment and advisory hints; its simple CSV does
not express the whole model. A feasible solution below a supplied capacity is
not itself a global minimum. Any adapter must check the placement independently of the candidate generator.

ExecuTorch's algorithm suite already selects among planners. The additional work
here is candidate validation, retained fallback and scoped evidence. The adapter
must preserve the pinned callback's result structure, pool sizes, aliases/views,
bounded shapes and graph input/output policies. It cannot infer those conventions
from an older tutorial.

TFLite Micro supplies a replaceable planner interface. The demonstration exercises
its initialization, statuses, buffer identity, maximum extent and fixed-offset
conventions. Heavy search belongs on the development host; a small runtime plan
consumer does not eliminate persistent objects, weights or temporary allocations.
Tensor preservation and alignment are part of its caller contract.

The [idealloc candidate integration](static-memory/candidates.md) supplies an
optional research comparator behind the original checker and retained baseline.
TVM v0.18.0 USMP supplies useful pool/conflict prior art. XLA heap simulation and IREE Stream layout have additional
compiler-specific semantics. None is represented as a shipped universal allocator
ABI or as a current-main compatibility promise.

## Optimization evidence and extraction

FreeHold can certify a placement by matching a checked lower bound or by
exhaustive replay of the finite address domain. The result must identify whether
optimality is global for that domain or restricted by the retained baseline's
pool limits. Incomplete replay cannot certify an optimum. Independent candidate
feasibility and exclusion of every better placement are separate obligations.

The [LRAT certificate experiment](static-memory/certificates.md) uses a pinned external
checker for a bounded Boolean encoding. Its verdict is portable research evidence
under R-05-011b and grounds no admitted placement or infeasibility claim. It does
not produce the instance-specific Rocq term R-05-015 requires, and it does not
complete Q27a or override that item's refusal of an imported admission checker.
DRCP and CakePB are comparison ecosystems with their own encoding and execution boundaries. Decoding
solver solutions to legal placements establishes only one direction: excluding
all better layouts additionally requires every legal better layout to have an
encoded witness. No external certificate dependency is admitted merely by naming
one of these systems. The [literature adoption map](static-memory/literature.md)
states each relevant donor's disposition and the evidence for adopted techniques.

The [contract extractor](../../tools/vos/planner/contracts.py) models bounded
control flow, exceptional outcomes, retained authority and device completion.
Its conflicts cover the permitted paths and independent request slots. Its proof
states the relation between those modeled hazards, the reuse gate and a legal
placement. The remaining compiler obligation is to show that an actual program
refines this contract; a caller-supplied completion time does not prove that a
physical device has finished. [MemoryPlannerContracts.v](../../proofs/MemoryPlannerContracts.v)
proves conflict-graph separation, the conjunction required by the reuse barrier,
and checked-selection non-regression. Temporal ordering of interpreter events is
an executable check; its refinement to that mathematical model is not proved.

The [resource-aware contract layer](static-memory/resource-contracts.md) ties
bounded credits and release obligations to independently checked fixed backing.
Free-byte totals alone do not establish a suitably shaped allocation. Its finite
proofs and executable evidence preserve the source and target refinement boundary.
`resources` preserves the replayable report under `resource_contract`, alongside
the command's input-file and source hashes. `resource-proof` additionally emits
`holdfast_source` for the finite backing, credit and deadline facts. A refused
contract must yield no proof source. Acceptance requires replay of the emitted
client against the pinned HoldFast model. `--replay-budget` bounds resource analysis.

R-05-104 excludes ILP machinery from the required toolchain; R-05-105 restricts
admitted verified analyses whose only yield is bound tightening. This optional
host library uses bounded finite search and introduces no ILP dependency. It does
not reconcile those rules by silently expanding their exceptions. A future
production solver or verified optimizer requires an explicit register decision.
R-08-012b continues to exclude sampled profiles and runtime feedback from
production placement inputs.

Q5b still needs measured savings and planning cost on the real roster, and the
product gate needs target timing, physical capacity and service qualification.
The fast checked baseline remains available while an expensive offline mode is
evaluated. Those measurements address costs the non-regression argument does
not establish; they are not a vote on the argument itself.

The [placement research handoff](placement-search.md#8-research-handoff-for-future-placement-proofs)
maps the survey's DSA, bin-packing, discrepancy and LP advances to the unfinished
reduction and decoding proofs. A portable producer must additionally preserve
this instance's aliases, fixed ranges and componentwise pool guard. This is a
research route through the existing independent check, not a new solver choice,
an optimality claim or permission to erase unsupported constraints.
