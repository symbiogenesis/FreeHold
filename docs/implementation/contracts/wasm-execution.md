# Wasm execution and optimization contract

Status: **minimal complete engine selected; acceleration deferred until after MVP; executable interpreter, proofs and target measurements open**.
R-14-013h in the [requirements register](../../requirements-register.md) owns
the execution profile. The [application-host contract](application-host.md)
owns activation, authority, replacement and resource failure. Q34g implements
the minimal complete engine and proves every shipping path; Q34f qualifies
the complete application path; Q34h produces its guest bundles. Q34j owns
conditional acceleration after the minimum viable phase. These are implementation
owners, not completed work or additional engines.

## Minimum viable phase

Complete M8a's software MVP and the minimal full Core 3.0 engine, resident
producer and same-session application workflow under Q34f/Q34g/Q34h before
commissioning performance mechanisms. This checkpoint requires complete
language behavior, both engine theorems, bounded native stacks and work,
GC roots, exact traps and resumption, host confinement, cancellation and
resource failure. It records performance as passed, failed or undecided
against the unchanged declared product targets. A measured miss can then
select acceleration; the checkpoint supplies no final-release waiver.

The software path consumes no RTL acceptance and adds no M8b wait. A later
measurement that requires RTL consumes M8b's accepted artifact at that evidence
tier. Ordinary typed imports, required interpreter/arena placement, full SIMD
language coverage through exact scalar fallbacks, and every product floor
retain their existing contracts. Register/slot translation, accumulators,
register windows and hot locals, handler variants, fusion, propagation,
check removal, caches/reuse, optional vector acceleration, batching/locality
tuning, whole-loop handlers and specialization belong to Q34j's post-MVP
selection gate below. No unselected mechanism requires an implementation,
comparison build or dedicated proof campaign.

## Research selection

The primary sources below are design and experimental references. The
[host import replay](#host-import-replay) uses an external WAH header for
one comparison. No surveyed runtime enters the image or grants admission.
At incorporation, read the selected revision's own licence closure and
record it in [THIRD-PARTY.md](../../../THIRD-PARTY.md).

| Source | Useful result | Decision under this platform's requirements |
| --- | --- | --- |
| [Wasmi 2.0 engineering, 2026-09-01](https://wasmi-labs.github.io/blog/posts/wasmi-v2.0/) and [tagged changelog](https://github.com/wasmi-labs/wasmi/blob/v2.0.0/CHANGELOG.md) | Accumulators, compact value storage and simpler instance access reduce work; execution gains were measured on conventional processors | Post-MVP representation candidates under Q34j, with any shipped transformation proved by Q34g. The [bring-up reading](../userspace-porting.md#the-bring-up-wasm-interim-the-pin-and-what-its-ranking-reads-as-here) already pins this release; selecting it again earns no extra speedup. Do not copy its defaults, pointer calling convention or validation-disable option. |
| [WAMR fast-interpreter design, 2021](https://www.intel.com/content/www/us/en/developer/articles/technical/webassembly-interpreter-design-wasm-micro-runtime.html) and [WasmKit register-machine design](https://github.com/swiftwasm/WasmKit/blob/main/Documentation/RegisterMachine.md) | Translating stack operands into slots removes provider dispatches; local overwrites and branch joins need preservation moves | Conditional post-MVP translation needs bounded preparation and explicit alias/join cases in the same interpreter's refinement. An upstream implementation's test results do not prove it. |
| [Pulley accepted RFC](https://github.com/bytecodealliance/rfcs/blob/main/accepted/pulley.md) | Register bytecode, compact operands and superinstructions trade preparation cost for execution cost | Retain data-format principles as post-MVP candidates. Do not import Cranelift as a trusted translator, deserialize an unchecked executable artifact or claim its proposed startup time. Preparation and any selected reused launch remain separate measurements. |
| [Titzer, A Fast In-Place Interpreter for WebAssembly, OOPSLA 2022](https://arxiv.org/abs/2205.01183) | Direct execution with side metadata can reduce preparation and representation space | Keep as a startup/space comparison. A second shipping interpreter would conflict with the single-engine scope and add proof work; no automatic tier or extra production engine is selected. |
| [Kashiwa et al., Unute, 2026](https://arxiv.org/abs/2612.42643v1) | Relates a Wasm 1.0 instance to generated CompCert C across repeated calls and proves isolation separately | Use the [session comparison](#unute-session-comparison) and [proof obligations](../../assurance/proof-reuse/parsers.md#unute-session-refinement-and-isolation). The [native boundary](../../spec.md#r-05-085) excludes guest compilation on device. The paper's native timings supply no interpreter estimate. |
| [Lowther, Jacob and Singer, CHERI Performance Enhancement for a Bytecode Interpreter, 2023](https://arxiv.org/abs/2308.05076) | Pointer-size assumptions can create large interpreter overhead on Morello | Audit numeric cells, metadata and capability traffic on the actual purecap lowering. Morello's measurements are not this ISA's forecast. Never compress authority into an integer to recover space. |
| [Silverfir-nano source and feature matrix](https://github.com/mbbill/Silverfir-nano) | A current project offers separate interpreter and native-code engines with different feature coverage | Its native-code results cannot price pure interpretation; its interpreter excludes SIMD and GC. Retain fixed register-window/local-cache and fusion ideas for post-MVP selection, with no upstream runtime substitution or transferred JIT score. |
| [weval, Partial Evaluation, Whole-Program Compilation, PLDI 2025](https://cfallin.org/pubs/pldi2025_weval.pdf) and [producer interface](https://github.com/bytecodealliance/weval) | Specialization removes an inner interpreter by producing Wasm from Wasm | Conditional Q34h candidate under the selection gate below: specialize guest-language interpreters into ordinary validated Wasm, still executed by the one pure platform engine. Its reported SpiderMonkey gains use a different outer engine and are not this target's forecast. No guest-to-native output or new verified specialization tool is admitted. |
| [Wasm 3.0 release](https://webassembly.org/news/2025-09-17-wasm-3.0/), [standard profiles](https://webassembly.github.io/spec/core/appendix/profiles.html) and [implementation limits](https://webassembly.github.io/spec/core/appendix/implementation.html) | Typed references, tail calls and managed guest objects can avoid emulated language machinery; the standard permits implementation resource limits | Require the full Core 3.0 binary language. Standard quantitative limits and explicit imports preserve the host boundary; missing proofs block release, not features in the advertised language. |
| [Denis, Performance of WebAssembly runtimes in 2026](https://00f.net/2026/06/23/webassembly-runtimes-2026/) | Reproducible workload comparisons distinguish runtime modes and enabled language features | The WAMR result uses AOT and some variants use features outside the freeze. Neither is a pure-interpreter target estimate; use the comparison discipline, not its numbers. |
| [Kiln at `b4a0b2d8`](https://github.com/pulseengine/kiln/tree/b4a0b2d86e48713b715bdec27c90d6ab58c01269) | A `no_std` Rust runtime with bounded collections, fuel and memory limits, aimed at Component Model and WASI 0.2 execution. Its README rests correctness on the official spec suite and on Kani harnesses over selected components, and claims no proof of the interpreter, decoder or instruction core | No representation result this contract lacks. The Component Model and WASI lie outside R-14-013b's Core 3.0 compatibility, R-14-013 lets no WASI runtime supply ambient authority, and Wasmi remains the [bring-up interim](../userspace-porting.md#the-bring-up-wasm-interim-the-pin-and-what-its-ranking-reads-as-here). No runtime substitution or source import. |

This design spends engineering on the already required interpreter's
representation, host binding and proof. It does not add a trusted optimizer,
new equivalence checker, prover or admission path to obtain speed. If a candidate
needs such an artifact solely for performance, R-05-065 excludes it. R-14-013b
requires the complete Core 3.0 binary language. The [proof-reuse assessment](../../assurance/proof-reuse/parsers.md#wasmcert-coq-type-safety-and-interpreter-refinement-with-concrete-boundaries)
still owns the parser, numeric/SIMD, GC and host-proof gaps; they block completion.

## Mathematical research handoff

The [mathematical survey](../../background/open-math-conjectures.md#computational-performance-and-wasm-workloads)
supplies candidate algorithms and conditional limits for future Q34f/Q34h workload
selection. It supplies no interpreter theorem or throughput credit. The leads below
are deferred unless a frozen application or producer workload contains the named
operation and profiling exposes its cost. They add no feature or proof obligation
to the selected Core 3.0 engine. If a candidate enters the existing engine,
Q34g's refinement covers it; a native service retains its own refinement owner
and Q34d's applicable yield evidence. A guest-library change remains ordinary
validated Wasm and claims no source correspondence without its own evidence.

| Research input | Prospective use and missing connection |
| --- | --- |
| [Reported ETH refutation and SETH consequence](../../background/open-math-conjectures.md#exponential-time-hypothesis-and-strong-exponential-time-hypothesis) | Reassess ETH/SETH-conditional search limits in light of the reported deterministic fixed-width SAT result. A selected guest or producer workload needs a reduction preserving bounded clause width, encoding length and all variables including auxiliaries, plus decoded outputs checked at the existing boundary. Polynomial tape space supplies no resident pool bound or practical speedup. Compare finite time and memory, including preprocessing, refusal, cancellation and poll intervals; a failed or exhausted search supplies no checked infeasibility certificate. |
| [Orthogonal Vectors](../../background/open-math-conjectures.md#orthogonal-vectors-conjecture), [weighted APSP](../../background/open-math-conjectures.md#weighted-all-pairs-shortest-paths-hypothesis) and [3SUM](../../background/open-math-conjectures.md#modern-3sum-conjecture) | For a selected string, graph or geometry workload, freeze dimension, weight/number representation, approximation tolerance and actual reduction. OnlineOV and preprocessed-universe 3SUM have separate preprocessing/query models; the August 3SUM tradeoff improves reusable storage/query costs while retaining quadratic preprocessing. The November deterministic real-RAM reductions for 3SUM and APSP, along with the mid-December additive real-RAM bounds, require a representation preserving comparisons and arithmetic over guest inputs, and Xu's real-register coefficient growth explicitly does not transfer to `O(log n)`-bit word RAM. Charge construction and resident storage across the declared query count. Prediction-assisted APSP also needs prediction-production cost and the worst permitted error; good predictions supply no unconditional deadline. Ordinary matrix products do not supply min-plus APSP. No matching workload or general interpreter lower bound is established here. |
| [Online Boolean matrix-vector multiplication](../../background/open-math-conjectures.md#online-boolean-matrix-vector-multiplication-conjecture) | A bounded-VC-dimension dynamic graph is a possible restricted consumer. Establish that dimension bound, Boolean-semiring semantics and output-before-next-input order; charge preprocessing, total work and worst per-operation poll interval separately. Numerical inference and a fully known composition do not satisfy the same online problem. |
| [Dynamic BST optimality](../../background/open-math-conjectures.md#dynamic-optimality-of-binary-search-trees) | Compare a bounded in-label map only after freezing the access sequence model and initial state. A competitive or amortized result leaves individual traversal/rebalance costs, resumability, exhaustion and native yields unproved. The persistent storage index has different costs and is not selected for replacement. |
| [Randomized list labeling](../../background/open-math-conjectures.md#optimal-randomized-list-labeling) | A packed sorted array is a candidate for a bounded in-label ordered map or rescannable index. Bender et al.'s December preprint closes the amortized expected bound to `O(log n)` against an oblivious adversary. Freeze slack, element size and the adversary model; charge every moved element and its reference or capability update. Amortized expected moves still supply no poll bound, so a phase bound rests on a worst-case component. History independence matters only where the layout is observable outside its owner. |
| [Hashing advances](../../background/open-math-conjectures.md#hashing-beyond-the-uniform-probing-conjecture) | For a fixed-capacity application table, separate successful/unsuccessful search, insertion, deletion, tombstones, resizing and rebuilding. The relaxed probe-order theorem and the `opthash-rs` implementation have different scopes; deletion and resizing bounds come only from the results that state them, and the tiny-pointer implementation's fixed tables grow internally on overflow. A qualified implementation still needs a representation invariant, complete operation semantics, finite backing and worst-case bounded chunks; expected probes supply no native WCET. |
| [Static dictionaries and dynamic ordered indexes](../../background/open-math-conjectures.md#compact-static-dictionaries-and-dynamic-ordered-indexes) | Immutable prepared metadata is a possible static consumer; a clustered guest index is a separate dynamic one. Establish the word width, universe, payload and density/gap-entropy premises, and include construction workspace, randomized seeds and auxiliary tables. Prove decoded lookup/update correctness and charge purecap representations. Worst-case word-RAM static lookup, the October preprint's deterministic worst-case dynamic rank/select bounds for `n = w^O(1)` keys, Hu et al.'s December deterministic linear-space `(lg lg n)^{1+o(1)}` worst-case dictionary (and matching `Omega(lg lg n)` lower bound), and expected amortized dynamic operations each still need target costs and poll bounds; `O(n)` words differs from succinct bit budgets, and lookup tables and largest-address space measures need the same accounting. |
| [Dynamic entropy-encoded arrays](../../background/open-math-conjectures.md#dynamic-entropy-encoded-arrays) | The FOCS 2026 accepted result is a candidate for a selected compressible symbol array, with a proved encode/decode/update relation and qualification of its resizable-buffer simulation over finite physical backing. Charge the alphabet support separately from the empirical entropy. Exercise a constant array and an array of distinct symbols drawn from a much larger alphabet. Include metadata, capabilities, initialization, failure and cancellation in the cost. Expose content-dependent size only inside the authorized observation model. High-probability bounds do not establish deterministic capacity or per-phase time, and hardware virtual memory is not itself a prerequisite. |
| [Directed shortest paths](../../background/open-math-conjectures.md#directed-shortest-paths-below-the-sorting-barrier) | For an identified nonnegative-weight SSSP kernel, compare concrete sizes before importing a construction. A measured implementation of the STOC 2025 algorithm stayed 3 to 4 times slower than Dijkstra up to 10 million vertices, and a pass consuming distance order has Dijkstra with a working-set heap, universally time-optimal in the cited comparison model, as its baseline. Universal comparison optimality also needs the algorithmic extensions in the cited work. Hajiaghayi and Mittal's December Las Vegas `O(m log log log n)` expected-time word-RAM SSSP for nonnegative integer arc lengths is separate from the deterministic real comparison-addition model and likewise leaves Dijkstra as the baseline until measured. A local proof would connect encoded weights and overflow, graph representation, every density/fallback branch, scratch and charged operations to executable behavior. The C-HD Lean artifact's formal density branch and exact-real RAM model do not establish its broader paper range, linear space, target cycles or a local Rocq theorem; supplied replay records are not local acceptance. |
| [Deterministic linear-time MST](../../background/open-math-conjectures.md#deterministic-linear-time-minimum-spanning-tree) | For a selected undirected graph workload computing a minimum spanning tree or forest, keep Kruskal, Prim and Borůvka as the practical baselines until concrete graph sizes and costs show otherwise. The November preprint obtains deterministic `O(m)` time through Pettie and Ramachandran's optimal-decision-tree reduction rather than a measured implementation, with no Lean/Rocq proof or finite-size crossover. A candidate guest or service kernel must still specify weight encoding, deterministic tie-breaking, scratch backing, maximum work between polls and, where needed, independent cycle-property verification; union–find lower bounds remain unchanged. |
| [Catalytic memory](../../background/open-math-conjectures.md#the-power-of-catalytic-memory) and [graph/sequence algorithms](../../background/open-math-conjectures.md#catalytic-graph-and-sequence-algorithms) | Compiler graphs, including general-graph maximum matching, or text processing are potential private-region experiments. Freeze clean and catalytic storage, input replay count and the selected algorithm's field/program model. A useful local refinement covers exact restoration, capability tags and object invariants, quiescence, cancellation/fault behavior and all restoration work. Polynomial-time catalytic matching does not remove the catalyst's physical capacity charge; multi-pass results give no one-pass space saving. The withdrawn tree-evaluation claim supplies no premise. No region is lent or physical capacity reduced by this reading. |
| [Integer multiplication](../../background/open-math-conjectures.md#optimal-bit-complexity-of-integer-multiplication) | The November multitape result supplies a stronger upper bound and linear visited space. Its lower bound assumes Weak ETH. For a large exact-arithmetic guest, translate the tape representation into limbs and compare complete costs with simpler multipliers at its operand widths. Prove carries, output, scratch restoration and maximum work between polls, including cancellation. Account for cell width, setup and transfers when pricing the actual pool. The separate community certificates retain their own assumptions. |

Q34f owns any selected end-to-end comparison, including preparation, the complete
guest frontend and residual dispatch; Q34h owns producer-side integration. An
unselected lead stays in this table rather than expanding their priced scope.

The [integer 3SUM/APSP formalization](../../background/open-math-conjectures.md#integer-3sum-and-apsp-formalization)
changes the matching hardness hypotheses' research status. It supplies no
finite-size optimization selection: the formal construction has an enormous
fast-branch threshold, existential choices and no headline space bound. Before
using such an algorithm, identify a matching integer workload, construct its
program and account for word width, overflow, memory initialization, backing,
preprocessing and maximum work between polls. Compare against the selected
workload's baseline on the target evidence tier. A one-way hardness reduction
does not transfer a faster solver back to every problem called 3SUM-hard or
APSP-hard, and the real-input and online variants retain their own contracts.

The [compute research handoff](compute-semantic.md#arithmetic-research-handoff)
owns algebraic rewrite candidates, and the [inference handoff](../../performance/inference-demand.md#research-handoff-to-unwritten-inference-proofs)
owns attention and matrix-kernel demand implications.

## Wasm 3.0 inside the existing boundary

Full Core 3.0 is the release target, including all prior features, fixed/relaxed
SIMD, recursive GC types, subtyping, typed references, tail calls, exceptions,
extended constant expressions, multiple memories and memory64/table64. Q34g's
inventory maps every standard case and feature interaction to its upstream
definition, executable path, both theorem cases and positive/negative tests.
An unimplemented or unproved case keeps the engine incomplete. Development
subsets may assist construction but cannot satisfy the release gate. SIMD may
use exact scalar fallbacks; it cannot disappear to accommodate a backend.

The upstream [implementation-limit rules](https://webassembly.github.io/spec/core/appendix/implementation.html)
permit finite resources but explicitly forbid dropping individual features.
Publish quantitative limits, qualify them on unchanged independently produced
modules and prohibit zero/unusable limits that hide an omitted feature. Guest
struct and array layouts are derived from validated types within these limits,
not selected from a composition-time list of permitted guest types. The host
can wrap raw `.wasm` bytes locally without modifying them or requiring a source
compiler, custom section or vendor signature. Its descriptor supplies resource
policy and explicit import grants. Full Core support is distinct from WASI,
the Component Model, JavaScript/DOM and thread/shared-memory proposals. A valid
module needing an absent host API gets an import diagnosis; Core conformance
cannot manufacture that API or authorize it.

The numeric implementation uses the standard DET choices while accepting every
Core 3.0 instruction. These are results permitted by the full language and need
no producer changes. The exact semantics, numeric choices and engine identity
remain generation-fixed; changed engines enter through successor admission.

Post-MVP selection may remove redundant type checks when validation and the
runtime reference invariant prove them unnecessary; null checks and current
import authority still apply. Tail calls reuse bounded guest frames but still
poll on cycles. Recursive-type validation and exception unwinding use bounded
worklists. Memory64/table64 use logical indices over declared resident limits;
they add neither physical address bits nor overcommit. Multiple memories remain
separately bounded, including copies between them. Reference casts, exceptions
and externrefs cannot disclose native capabilities or bypass binding lifetimes.

For guest GC, select a nonmoving, binding-local mark/sweep arena with bounded
size classes (or proved bounded array representation), object counts, total
bytes, roots, mark bits and traversal storage. Cycles are traced within that
arena. Collection pauses the guest mutator, advances through bounded resumable
steps and yields to the host scheduler; it does not promise a short guest pause.
Host-held guest references are registered roots, frozen or updated under the
same proved protocol while collection is suspended. The proof covers reachable
object preservation, identity, complete root enumeration, sweep/reuse and every
root publication/removal, including outstanding callbacks. An allocation
failure has a declared bounded outcome. No emergency unbounded collection,
cross-binding tracing or resurrection of a retired import is permitted. This
implements R-14-015 rather than adding a managed native base.

The complete deterministic numeric implementation remains open proof work.
It fixes generated NaNs and relaxed-vector choices;
growth failures still depend on resources. Strict instructions keep their own
results. Neither GC nor a numeric profile establishes source correctness,
linear-memory object safety or constant-time execution of secrets.

## Selected execution representation

1. **Decode bounded data.** Validate the exact immutable module and
   prepare general opcode records, decoded immediates and resolved guest
   branch offsets. Record instruction boundaries and typed block results.
   Neither a branch offset nor a function index is a native PC. Bound the pass's
   work, scratch, record widths and expansion before allocating; malformed,
   oversized or unrepresentable input follows the existing typed refusal.
   For length-delimited Core names, the
   [strict UTF-8 DFA](../../../proofs/RuntimeBoundary.v#utf8_dfa_valid_equiv)
   supplies the byte validity check. The bounded parser proof connects it and
   the decoded scalar sequence to the pinned Core name grammar.
   Preparation executes no guest instruction or import. The baseline persists
   the raw immutable module and reconstructs decoded records through verified
   validation/preparation at activation. It never restores persisted prepared
   records. Identity-checked in-host reuse and persisted-IR restoration are
   post-MVP options, with measured benefit and separately priced proof and
   qualification before implementation. Reconstruction avoids a second
   persisted-IR format, parser and correspondence proof.
2. **Keep guest state explicit and bounded.** Guest operand, control and call
   stacks are finite data storage, without native recursion for guest calls.
   Numeric bits and `v128` values cannot denote native authority. Guest
   references use checked logical indices into binding-owned metadata; native
   capabilities remain separately typed host state. Complete root maps cover
   live guest references before GC, helpers, calls and yields. Constant native
   stack use and exact state at joins, traps and suspension are required;
   retaining numeric values in physical registers across dispatch is deferred.
   Any RVV use obeys the existing sink and context-clear rules; exact scalar
   paths may supply SIMD language coverage.
3. **Dispatch through the fixed image.** An index reaches the immutable,
   composition-enumerated typed handler table. Baseline records select general
   unfused handlers supporting every Core 3.0 instruction; preparation emits
   only indices of existing handlers. The image-size budget includes every
   handler and exact SIMD fallback. The certifying lowering must establish
   constant native stack use across
   dispatch; an upstream tail-call feature or host optimizer is not evidence.
   Direct-threaded runtime code-pointer buffers keep the porting guide's
   unresolved TAL typing obligation and are not selected.
4. **Check current binding metadata.** Function and instance metadata have
   bounded storage and checked indices. Mutable tables and imported functions
   retain dynamic type, target and binding checks. Every access uses current
   memory length and backing under the flat-memory refinement. Caching and
   redundant-check removal are deferred; if selected, every table write,
   growth, host callback, suspension and replacement invalidates a fact or
   proves it remains valid. No cache learns across labels or carries grants
   into another activation.
5. **Release what was prepared.** Module-owned storage may remain at a stable
   address while in use without being append-only for the host's lifetime.
   Guest data records hold checked offsets/indices, and host roots retain
   bounded ownership. Reclamation waits for all frames, suspended work, calls
   and permitted sharers, then follows containment, sweep and sanitization.
   Any selected cache evicts only unused immutable data. Peak accounting
   includes old quarantined storage beside the replacement; it assumes no moving live
   native capabilities and no unbounded reference count or epoch wrap.

## Automatic execution of unchanged modules

This is a conditional post-MVP option under Q34j's selection gate. The
candidate path keeps live values in actual native registers across handler
dispatch. Its prospective design budget is four numeric operand cells and two
frequently used numeric locals, with paired cells for `v128` and separate typed
reference/root state. Q34j may choose a smaller window after backend/size
qualification; reducing it earns no assumed gain. Handler variants name these
fixed locations, so fused expressions need no dynamic slot loads for internal
values. Local-use counts weighted by bounded loop depth choose candidates at
Prepare; no runtime hardware predictor or per-app native code is added.

Bounded preparation folds providers into consumers, propagates constants and
copies only across proved effect-free regions, and chooses arithmetic/address/
compare-branch templates plus their register-state variants. All templates and
transitions are native image code compiled before admission. A template miss,
large index, deep operand stack or exhausted optimization budget emits the
same engine's general record forms. Those forms support the entire language;
optimization success is never a compatibility condition. This needs neither
source nor a special producer flag. Whole-loop recognition is an automatic
case only if selected through the gate below; weval is a separately conditional
producer path. Explicit service imports retain their declared authority.

Spill/fill, join permutations and call/exception transitions re-establish one
exact guest state. References are published to complete root maps before any
GC/helper/yield that can inspect them; numeric bits never substitute for roots
or native capabilities. Cache aliases cannot outlive overwritten locals.
Exceptions preserve payloads and frames, and fallback never repeats an effect.
GC, imports, growth and suspension remain barriers for invalidatable facts.
Every fused body preserves original trap order and strict floating results.
Instruction-pointer updates may be combined within a fixed fused body, with
explicit source positions for traps and resumes. No speculative load,
runtime handler copying, executable patching or code emission is selected.

The existing certifying backend must prove a constant-stack intra-engine
calling convention that keeps the window live, under the native TAL and context
clear rules. This is backend work, not a request to trust LLVM `musttail` or
`preserve_none`. If generated native code spills the window at every dispatch,
the purported gain disappears and Q34f records the failure. Each precompiled
variant consumes image capacity; the handler selector has a finite work budget.
The preparation relation and every variant belong to the original engine's two
theorems, without a separate trusted performance optimizer or checker.

Sources and limits of the inference:

- [Silverfir's recorded interpreter design](https://github.com/mbbill/Silverfir-nano/blob/f3f5c20f49dc85fdbb5866d4abb895c2734c64a1/mcts_mem/silverfir/compiler.alt/fast-interpreter/dispatch.md)
  and [local-cache notes](https://github.com/mbbill/Silverfir-nano/blob/f3f5c20f49dc85fdbb5866d4abb895c2734c64a1/mcts_mem/silverfir/compiler.alt/fast-interpreter/hot-local-cache.md)
  distinguish physical register residence from slot IR and show why fusion and
  caching must be evaluated jointly. These are historical design notes, not a
  claim that its current engine or our backend implements this exact path.
- [Deegen, OOPSLA 2026](https://fredrikbk.com/publications/deegen.pdf)
  demonstrates offline generation and register pinning in fast interpreters.
  Its Lua interpreter reports 1.31 times LuaJIT's interpreter on its corpus;
  its JIT results and missing GC implementation supply no evidence here.
- [Ertl and Paysan, ECOOP 2024](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ECOOP.2024.14)
  isolates instruction-pointer dependencies. Its OoO-dependent gains and
  runtime code-copying context are not transferred; only fixed-body update
  coalescing is a candidate here.

If selected, Q34j/Q34f measure this path against the minimal baseline and
selected intermediate configurations, as well as ablating its pieces. The
short-fusion/single-accumulator reference is itself deferred and requires
selection before it is built. The scalar planning target in
[performance estimates](../../performance/performance-estimates.md#automatic-scalar-execution-target)
is a post-MVP hypothesis incremental over that optimized reference. No target
measurement currently establishes it, and no unmatched module is dropped from
the corpus.

## Semantic and scheduling obligations

The preparation-to-execution relation is part of R-14-013a's existing
interpreter refinement. It relates guest state to decoded records, bounded
stacks and private resumable state, with slots, accumulators and preservation
moves added only for selected post-MVP representations. Local overwrites must
preserve any still-needed previous value in every configuration. All shipped
handler configurations satisfy that relation and robust confinement; a baseline proof
beside an unproved optimized path is insufficient.

Fusion cannot reorder an import, suppress a trap, publish a store after an
earlier trapping instruction or expose unfinished bulk state. Integer division
and conversion traps, NaNs, signed zero, lane order and overlapping memory/table
copies retain the pinned semantics. A handler may use several native
instructions for one vector opcode; no fast-math or relaxed-SIMD substitution
is allowed. Every vector path needs curated semantics and concrete execution proofs;
missing coverage blocks the full-engine gate.

Each load/store checks the guest's current byte length with non-wrapping
effective-address arithmetic before accessing backing. A fast same-segment
case and a cross-segment case implement the same flat memory; a reserved or
rounded host extent is not extra guest memory. Proved redundant-check removal
must preserve the exact trap and preceding effects. Hoisting a check over an
effect or using a CHERI exception as an ordinary Wasm trap is not justified by
arena confinement. Memory growth refreshes cached backing and length before
any access; failed growth preserves the pinned failure result.

The cost certificate covers native work between polls, including dispatch,
fusion, spills, helper calls and cache misses. Every cycle in the guest control
graph still reaches a poll within the native bound. Preparation, long bulk
operations and cleanup also yield through private resumable state. Guest fuel
may account for guest work, but does not replace this certificate. Mutable
state cannot become observable through an import while an operation is only
partly performed.

## Coarse native services and placement

### Selection gate for optional acceleration

All deferred performance mechanisms in the minimum viable phase above are
conditional options, each selected separately under R-14-013h. Q34j opens
only after M8a and the accepted minimal complete engine/producer/application
checkpoint; it cannot commission them as spare parallel work before MVP.
Performance at that checkpoint may miss a declared target while the language,
proof, resource and yield predicates pass. Final release still requires every
unchanged product target, so a miss identifies work rather than weakening a
guarantee. Before commissioning an option,
record the versioned workload and baseline, a measured cost or
missed declared product target, a finite
investigation budget and stop condition, the priced implementation/proof scope
and owner, and its qualification and proof acceptance predicates. Target
measurements retain the product gate's evidence tier; a host ranking alone
does not justify selection. A failed experiment records its result and stops
within that budget. Successful selection still requires the applicable
refinement, confinement, resource/yield and qualification evidence before the
configuration ships.

An unselected option is `n/a` with its reason in Q34f's report and creates no
implementation or comparison-build obligation. Ordinary interpretation and
the native source-to-Wasm bundle producer remain usable without either option.
Full Core 3.0, both engine theorems, bounded general decoded execution,
complete root handling, exact traps/resumption and native yield/resource
bounds remain required. Optional vector acceleration is distinct from required
SIMD language behavior. Ordinary typed service imports and required memory-class
placement remain usable. Separate the Q34f/g/h baseline allowance from Q34j's
deferred allowance and price selected implementation/proof scope at entry;
moving that allowance is not a measured reduction in total work.

### Whole-loop handlers in the interpreter

If the selection gate admits this option, select a finite set of typed integer
map/reduction and byte-scan loop forms against Q34f's frozen corpus. This
extends any separately selected AOT superinstruction mechanism from a few
opcodes to a complete recognized loop. A fixed handler
uses data operands, a count and checked memory descriptors; it performs a
bounded chunk of work per poll without dispatching each original instruction.
Recognition is a translation case of the original interpreter refinement, not
a new trusted optimizer. Unmatched loops remain ordinary guest instructions.

The theorem must establish the exact source loop behavior, including induction
overflow, zero trips, overlapping operands, early exits, aliasing, traps and
effects before a trap. A guard selects the slow path before any effect; it
cannot partially execute then restart. A check that would trap on a later
iteration cannot be hoisted ahead of earlier stores. Resumption re-establishes
mutable facts; private progress state records exactly the guest steps already
performed. Floating reductions receive no reassociation. Fixed code, pattern
count and expanded IR are budgeted; no guest-specific native code or handler
registration exists. Q34g proves recognition and execution together.

### Remove a nested language interpreter at Build

Q34h may select a weval-style Wasm-to-Wasm specialization route only through
the selection gate above, for named closed guest programs where an inner
language interpreter otherwise runs inside the outer Wasm interpreter. The
ordinary native source-to-Wasm producer does not depend on this option.
Known program bytes drive partial evaluation; unresolved dynamic code keeps
the original inner-interpreter behavior inside the guest.
Specialized functions and guest table entries remain Wasm data, never host PCs.
The producer is untrusted for guest semantics and confinement: the existing
validator and proved interpreter supply the latter, while source correspondence
needs separate R-14-005 evidence. Keep both outputs in the qualification corpus.

On-device specialization may itself run as a guest tool under the same engine,
avoiding a new verified speed-only tool. Closed-program initialization happens
during Build with declared immutable inputs, no live application grants and
bounded work/output, using the pure interpreter. An upstream Wizer path that
uses native compilation is not the on-device implementation. Serialize only
guest data; reject captured capabilities, handles or host snapshots. Prepare
still runs no guest start function. A fetched result gets the same full
validation and fresh grants as any other untrusted bundle. Charge compilation,
initialization, output growth and fallback execution separately.

### Explicit service batches

Ordinary explicit typed imports remain part of the minimal app host. After
MVP, the selection gate may commission batching to make an existing native
service perform several guest operations per call. Q34f then compares those
imports with the same results, operation scope and
current grants. It charges argument checks, serialization, copying, queue and
batch-fill delay, native execution and result delivery. A new service interface
is a successor-generation change; a runtime operation cannot supply machine
code, choose an arbitrary native target or grow the fixed-tier reservation.
Keep secrets out of ordinary guest imports under R-14-013f.

For numeric guest work, Q34h may produce standard fixed-width SIMD for the full
Core 3.0 target. Q34g compiles its fixed interpreter handler bodies
through the ordinary native toolchain; guest modules remain interpreted data.
Its private execution records are not a guest dialect or an input requirement.
Do not count SIMD and native offload on the same removed guest work twice.

Keep interpreter bodies in the first memory class and bulk backing in the
second. After selection, compare explicitly reserved first-class IR or hot
numeric state with the default placement, charging bytes and bank grants in the complete desktop
composition. A module-dependent working set never causes automatic migration
or a change to another application's reservation.

## Qualification and refutations

### Shared upstream corpus

- Start Q34g's upstream qualification at the [Core 3.0 source](https://github.com/WebAssembly/spec/tree/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/specification/wasm-3.0),
  [official tests and generators](https://github.com/WebAssembly/spec/tree/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/test/core)
  and [reference interpreter](https://github.com/WebAssembly/spec/tree/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/interpreter)
  at the merge of [PR 2318](https://github.com/WebAssembly/spec/pull/2318).
  This revision carries the signed-zero multiplication rules and
  [prose correction](https://github.com/WebAssembly/spec/pull/2308), and the
  independent relaxed-dot-add choice in [PR 2312](https://github.com/WebAssembly/spec/pull/2312).
  The [test licence](https://github.com/WebAssembly/spec/blob/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/test/LICENSE)
  and [interpreter licence](https://github.com/WebAssembly/spec/blob/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/interpreter/LICENSE)
  are Apache-2.0. Filter the fixtures against the exact Core 3.0 feature set and
  record the selected semantic and corpus revisions with the results.
- [wasm-tools](https://github.com/bytecodealliance/wasm-tools/tree/fe12b7d36b0ec7c79ff6a51e838617a0a2ae25cc)
  supplies `json-from-wast`, `smith`, `mutate` and `shrink`, avoiding a new test
  syntax reader, random module generator and reducer. Its
  [MIT option](https://github.com/bytecodealliance/wasm-tools/blob/fe12b7d36b0ec7c79ff6a51e838617a0a2ae25cc/LICENSE-MIT)
  is available beside its Apache offers. Pin feature configuration, seeds,
  imports and resource limits; disable threads, components and proposals outside
  the selected Core 3.0 language without disabling its GC, SIMD, exceptions or
  64-bit index features. Record unsupported generator cases explicitly.

Q34g owns one fixture manifest, upstream-to-local runner and failure reducer.
Each fixture binds module bytes, feature, expected validation/result/trap,
numeric profile, imports, resource limits and provenance. Q34f consumes those
identities and adds lifecycle/host cases; Q34h adds source/output identities
and producer-specific cases. No consumer implements another core validator or
duplicates the core conformance campaign. Host tools remain untrusted test
producers, never native admission dependencies. Their agreement establishes
neither complete coverage nor either engine theorem. Qualification, feature
mapping, local refusal cases and full semantic proofs remain charged to their
existing owners; SpecTec and WasmCert receive no second reuse discount.

In the same manifest, distinguish the generation's `R_idot` and `R_idot_add`
choices with intermediate overflow and nonzero accumulator cases. Require the
selected DET result for each case. Check fixed-dot modular accumulation and
signed-zero multiplication in both operand orders and floating widths, including
applicable SIMD. Verify decoded memory and table index widths for the 64-bit
fixtures and include mixed-width invalid modules under the coverage gap tracked
in [PR 2177](https://github.com/WebAssembly/spec/pull/2177).

Compare the [selected frame rule](https://github.com/WebAssembly/spec/blob/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/specification/wasm-3.0/7.1-soundness.configurations.spectec#L37-L42)
with the [correction merged through PR 2357](https://github.com/WebAssembly/spec/blob/46062216fd41216ab7800d950edbdfea35e1e46b/specification/wasm-3.0/7.1-soundness.configurations.spectec#L37-L41).
The latter installs the result type in the frame body's return context.
Record which rule the generated semantics use. Exercise nested frames with
distinct return types, explicit returns and a mismatched result that must fail.
The [overlapping proposal](../upstream-prs.md#upstream-37) has its own review status.

Replay the [mixed scalar and vector cases](../upstream-prs.md#upstream-51)
before counting them in the manifest. Check stack types, scalar order and all
128 vector bits across block parameters, branches, returns and typed `select`.
Reject a branch with the wrong target signature. Contributor clearance alone
provides no fixture result.

### Unute session comparison

Q34g-i uses one locally authored Wasm 1.0 module within the
[shared corpus](#shared-upstream-corpus). It imports a fixed one-page memory
and a synchronous integer callback. Run the same bytes under Node and
Wasmtime. Check both against a prescribed trace, including the module digest,
the ordered arguments and page contents at each callback, each result or
trap, and the whole imported page after each operation. Carry the same
instance from successful start through successive returns to a trapping
call. A separate fresh instance must trap during start. Both traps retain
earlier effects and skip the later store. Inspect the host's memory without
calling the trapped guest again. The [binding rules](../../spec.md#r-14-013f)
still forbid starting a replacement during preparation.

Run the [dual-engine controls](../../../tools/wasm-oracle/README.md#wasmtime-trial)
to exercise the [Wasmtime](../../../tools/vos/wasm_controls.py#_session_controls)
and [Node](../../../tools/wasm-oracle/run_session.mjs) adapters. For offline
replay, run `python -m vos.wasm_fixture --session` from `tools/` to obtain
the [fixture](../../../tools/vos/wasm_fixture.py#SESSION_MODULE) manifest.
Append `--wasm` to emit the binary on standard output or `--compare FILE`
to check an observed JSON object in the shape of `fixture.expected`.
Use `--manifest-sha256 SHA256` with either command to bind the saved settings.

For each input, set byte zero of a fresh zero-filled page to `initial_i8`.
Record instantiation first, then call `step` with each `step_i32` argument
until a trap. Each event lists the ordered `h.record` pairs of signed
argument and page SHA-256 at callback entry. Record the outcome (`ready`,
signed result or `unreachable`) and the page SHA-256 after the operation.
Include the SHA-256 of the actual module in the observation.

A future Unute adapter must identify the [reviewed compiler and runtime](../../../THIRD-PARTY.md#candidates-whose-terms-decide-a-consumer),
use explicit bounds checks and compare the same bytes and trace. Record
unsupported cases as gaps. The [suspended import](#host-import-replay) needs
GC and reference types beyond Wasm 1.0. Neither comparison qualifies the
[Core 3.0 engine](../../spec.md#r-14-013b) or admits a guest.

### Host import replay

The [selected host soundness rule](https://github.com/WebAssembly/spec/blob/e7a9df7cdd351df9d8d8546a53248669d51c1aa8/document/core/exec/instructions.rst#L404-L414)
already requires a nonempty set of outcomes for valid calls. At Q34g-iii
reject an empty set, distinguish a successful return of zero values from a
trap, and check each permitted outcome of a mixed case. Include suspended
calls that resume or are cancelled. A possible divergence supplies no
termination guarantee. [Host-call clarification](../upstream-prs.md#upstream-50)

Q34g-ii, iii and vi use the [suspended-import fixture](../../../tools/wah-trial/suspended-import.json).
It binds the [local guest initializer and original checks](../../../tools/wah-trial/resume.c)
to the module digest, the candidate Core 3.0 reference revision, the DET
profile, the `h.p` import, resource settings and expected return, cancellation,
root and allocation outcomes. The normal paths use the comparison's defaults.
The zero-heap path forces refusal before the import. This guest uses no relaxed
numeric operation. The recorded revision identifies the reference comparison
still owed by Q34g-i.

From `tools/`, run `python -m vos.wasm_fixture` to read the manifest and its
SHA-256 after verifying the source and module bindings. Pass `--wasm` to write
the verified original module bytes to standard output and
`--manifest-sha256 SHA256` to replay against a recorded manifest identity. The
[reader](../../../tools/vos/wasm_fixture.py) extracts the one literal initializer
from the C owner. The focused `test --only wasm_fixture` controls check the
byte output and refuse source drift, changed guest bytes under a rebound source
digest and changes to the recorded manifest.

Run the [offline comparison](../../../tools/wah-trial/run.sh) on Linux or in
WSL with a separately supplied [WAH header](https://github.com/lifthrasiir/wah/blob/0ababf3884b6d5d194096f8f191e414d54444d58/wah.h).
The runner checks the copied header's SHA-256 before compilation.
[Use and licence](../../../THIRD-PARTY.md#wah-host-comparison)

```sh
sh tools/wah-trial/run.sh /path/to/wah.h
```

On AArch64 Linux with GCC 15.2, the C17 comparison passed with address and
undefined-behavior sanitizers, portable switch dispatch, no JIT or timer
threads and active `WAH_CHECK_LOWERED` assertions. The lowered checker
accepted the original function and rejected a copy with its poll roots
removed. Only the original ran. The guest kept a struct on its operand
stack and passed another to an import as an `externref`. The host pinned
the argument before suspending. Forced collection preserved both objects.
Resumption called the host again with the same request number. The adapter
counted one effect across the two calls and the guest added the reply to
the retained field to return 42. A separate cancellation refused resumption.
Both paths retained only the host pin after collection, released the last
object on unpin and collection, and rejected a second unpin. A zero heap
budget stopped the first allocation before any host effect.

Use this case when joining the [host operation interface](application-host.md#host-operation-interface)
to the engine. The one-request adapter uses the pin as its pending state.
Production still needs activation and request identity, stale-reply refusal,
bounded collection and the complete root and import proofs. The checker and
forced collection use private WAH interfaces. Its tagged pointer representation
needs replacement on purecap. Its [verification and test corpus](https://github.com/lifthrasiir/wah/blob/0ababf3884b6d5d194096f8f191e414d54444d58/README.md#verification)
offer comparison cases, with a different spec revision and no transfer of
Lean or bounded C results to the platform theorems. Keep the
[shared corpus](#shared-upstream-corpus) as the semantic reference.

### Target measurements

Q34f freezes modules, sources, inputs, expected observable results, compiler
flags, handler set, feature profile, import grants and composition before
measurement. Its cases include scalar arithmetic, branch-heavy code, local
aliasing/joins, direct and mutable indirect calls, numeric arrays, bulk memory,
a small startup-dominated app and a realistic edit/build/run workflow. Any
selected native-service batching case includes small and large batches. Include
concurrent unrelated guests and repeated instances of one module.

At the minimum viable checkpoint, measure the minimal complete configuration
and its end-to-end application workflow. Record the declared target verdicts;
failed or undecided performance cannot be described as release acceptance.
Record every deferred option as `n/a` with its reason and do not build it for
a comparison. After MVP, isolate representation, fusion, register residence,
cache/reuse, SIMD/vector acceleration, batching, placement, whole-loop or
specialization changes only when selected through the gate above. For selected
specialization, freeze the unspecialized and specialized guest programs
together; check their observable outputs and dynamic fallback cases. For
selected whole-loop handlers, report coverage alongside all residual
interpreter work. Include GC-heavy cyclic graphs, retained host roots,
maximum type graphs, tail-call cycles, exception unwinding, memory64 overflow
and multi-memory aliasing as required full-language cases, including feature
combinations.
These are qualification builds; a composed image still ships one engine artifact.
Post-MVP comparisons use the minimal baseline, any selected combined
configuration and one-at-a-time removals of selected mechanisms. Add targeted
combinations where selected effects interact, especially fusion/register state
and suspension/cache invalidation. Full GC/host-root semantic tests remain
baseline work. Do not run the Cartesian product of every performance toggle.
The full semantic interaction campaign and proof of every shipping configuration
remain required. One versioned target capture may feed several analyses only
when module, engine, profile, workload and composition identities match.
Keep workload, guest language, authority and results fixed; report unsupported
cases rather than silently removing them. A service comparison includes the
guest frontend on both paths. Record individual regressions and distribution
tails as well as any geometric mean. A source reading or host benchmark is
research evidence; target-model cycles and qualified silicon retain the
[product gate's](product-gate.md) distinct evidence tiers.

Besides the application-host lifecycle campaign, the acceptance set includes:

- decoded operands outside their bounds, branches into operands or with wrong
  result arity, unknown handler indices and stale format/handler identities;
- old local values consumed after overwrite, multi-result joins, call returns
  and attempts to treat guest data as a capability; any selected slot layout
  additionally checks scalar/vector overlap;
- overflowed addresses, exact-end and cross-segment accesses, grow success and
  failure, overlapping copies and a store preceding a later trap;
- mutated indirect-call tables, wrong signatures, stale imports and guard
  invalidation during host calls or suspension;
- full decoded-record budgets and reclamation with a live continuation;
  selected caches additionally check eviction while another instance uses data,
  and selected fused loops check cancellation inside their bounded steps;
- maximum native work between polls, including an infrequent slow path, and
  the same fixed-tier deadlines under concurrent preparation and execution.

Q34g supplies machine-checked refinement, confinement and exact assumption
audits for these behaviors; differential and negative tests supplement them.
Q34f records preparation, first response, repeated execution, replacement,
maximum poll interval, dispatch/native-instruction counts, memory traffic,
shared/private/transition bytes and total frontend/service cost. The
[performance estimates](../../performance/performance-estimates.md#wasm-recovery-evidence-and-estimates)
state conditional planning ranges; no implementation milestone or target
performance verdict is closed by this contract.
