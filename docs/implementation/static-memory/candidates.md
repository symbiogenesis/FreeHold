# Optional static-memory candidate generators

The portable planner can consume the real pinned
[idealloc](https://github.com/pxanthopoulos/idealloc/tree/ded85a7555f893c7e5f277d8b0911d5d6a7e3165)
implementation as an untrusted candidate generator. The seeded algorithm runs
through ArenaPlan's [Rust bridge](https://github.com/symbiogenesis/ArenaPlan/blob/15122b21d52f42e34505302e9380300318775154/arenaplan/native/idealloc/bridge.rs).
The [portable checker](../portable-memory-planner.md) checks every returned identity,
offset and original constraint before selecting a result. Failure, timeout,
unsupported input or a worse candidate preserves the checked baseline. This is
an optional host research integration, with no production admission authority.

## Reproduction and ordinary use

```console
python tools/run.py memory-candidates demo --json
python tools/run.py memory-candidates plan --instance instance.json --baseline baseline.json --timeout 30 --iterations 1 --json
python tools/run.py memory-candidates logs --json
python tools/run.py test --only memory_planner_candidates
```

The runner selects the native guest lane. The build, Rust installation, Cargo
cache and evidence live beneath that lane's `memory-planner-idealloc` directory.
The idealloc sources stay outside the checkout. Every file fetched from the
selected fork must match its pinned hash. The exact revision, source
file hashes and reviewed MIT license are in the
[pin manifest](../../../tools/memory-planner/idealloc.json). The upstream copyright
and permission notice remain in the downloaded workspace. Registry dependency
licenses and source identities are recorded separately in the build receipt.

The [build adapter](../../../tools/vos/cli/memory_planner_candidates.py#_adapt_bridge)
changes the ArenaPlan bridge in the private build copy. It runs the algorithm
and encodes the placement on one worker because the reference-counted
placement cannot cross threads. Only the output string leaves the worker.
The build receipt identifies both the original and compiled bridge sources.
The downloaded upstream algorithms and dependency lock remain unchanged.
A fresh native build copy uses
the qualified [Cargo override](../../../tools/memory-planner/idealloc.Cargo.lock)
declared by the pin manifest; Cargo builds only `coreba` and the bridge.

The override updates rand to 0.8.8 and crossbeam-epoch to 0.9.21, clearing
[RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html) and
[RUSTSEC-2026-0204](https://rustsec.org/advisories/RUSTSEC-2026-0204.html) from
`coreba`'s selected dependency closure. An OSV query of the complete override
lock on 2026-10-20 reports only adler 1.0.2
([RUSTSEC-2025-0056](https://rustsec.org/advisories/RUSTSEC-2025-0056.html)) and
ttf-parser 0.20.0
([RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192.html)),
both locked for other workspace members and absent from this build's selected
graph. Resolving those advisories requires changing upstream's package graph
or manifests, outside this qualified override. The executable remains an untrusted candidate
producer, and the portable checker decides every placement it returns.

### Qualified Cargo overrides

A build may use a tracked, resolver-generated `idealloc.Cargo.lock` whose
registry-package overrides are explicitly declared in `idealloc.json`.
Each override changes only a unique registry entry's version and checksum to
a strictly later plain release. Package membership, dependency fields and edges,
source fields, other package keys and top-level lock metadata must remain
exactly those of the verified upstream lock. Undeclared, stale, malformed or
graph-changing overrides are refused before tool installation or compilation.
The override applies only to the fresh native build copy; it never changes the
downloaded source or the upstream lock's recorded digest.

The build receipt binds the upstream lock, override, pin manifest, shared Rust
toolchain and actual dependency archives. Every changed package's own license
instruments are read before adoption. Acceptance requires an actual locked
release bridge build, a fixed direct bridge fixture checked by the portable
feasibility validator, real malformed-input refusals and wrong-identity/overlap
negative-output controls. Focused tests must reject changed graph/format,
undeclared and stale overrides. These checks execute no benchmark or timing
comparison campaign; full suites and benchmarks remain hosted.

The shared [Rust toolchain pin](../../../tools/rust-toolchain.json), which the
[optional Isla tools](../../../tools/sail-isla/README.md) also read, fixes the
Rust version and each compiler component archive's SHA-256; the build receipt
records that pin's digest. Each archive is checked before its installer runs
into the lane; no rustup, shell profile or global toolchain is involved. The
build checks every downloaded upstream file, checks Cargo dependency archives
against the pinned lock, and checks unpacked dependency files against those
archives. Archive members are
inspected without extraction by this adapter, with traversal and special-entry
refusal. The Rust component installers and Cargo own their installation and
extraction steps. The candidate executable is hashed before and after each
invocation. These identities describe execution inputs;
they are not compiler-correctness or source-to-model theorems.

`plan` accepts the same instance and placement JSON as `memory-planner`. It
validates the baseline before building or invoking optional search. It returns
the selected ordinary placement with the portable evidence, upstream diagnostic
record and build identities. `latest-evidence.json` and `build-evidence.json`
record the latest successful command and build in the guest directory, written
only while the command holds that directory's lock; a `plan` refused the lock by
a concurrent run returns its checked baseline unrecorded, naming the holder. `logs`
reads bounded tails of setup and compilation logs through the guest command.
Malformed or invalid baselines are refused; an optional generator failure can
still return a successful checked plan by retaining its valid baseline.

## Supported semantics and execution limits

The [ArenaPlan adapter](https://github.com/symbiogenesis/ArenaPlan/blob/15122b21d52f42e34505302e9380300318775154/arenaplan/idealloc.py)
accepts a single unreserved pool, positive sizes, one nonempty lifetime
interval per object, and no aliases, extra conflict edges or fixed offsets.
It checks the object count and total byte size before converting jobs.
Every size must be a multiple of every alignment. The adapter uses the
least common multiple of the alignments as the job unit and converts the
returned offsets back to bytes before placement checking. Unsupported fields
cause refusal even when a conservative approximation is possible.

The core uses half-open lifetimes. Idealloc's `Job` operations use open discrete
intervals. For all distinct endpoints, the adapter assigns increasing ranks
and maps `[start,end)` to `(2*rank(start),2*rank(end))`. Each positive interval
has an interior point; endpoint ordering and equality are preserved. Thus
adjacent intervals remain disjoint and every original overlapping pair still
overlaps. Logical time is compressed, while byte sizes remain exact. The
conversion tests include adjacent, nested, crossing and large-endpoint cases.

The bridge selects seed zero and disables progress output. On aarch64 Linux
with the pinned Rust compiler, two runs of the [fixed fixture](../retained-evidence/dependencies-20261019/memory-planner/idealloc.json)
reproduced its recorded offsets. The portable checker accepted the result.
The malformed job, iteration, identity and overlap controls all refused.
The iteration parameter and subprocess timeout are explicit. The timeout
limits candidate execution, independently of compilation and downloads. One
Rayon worker limits the upstream's large per-worker virtual stack reservation.
This does not establish a resident-memory bound or a worst-case execution time.
The checker and fallback, rather than upstream diagnostics or its reported
makespan, decide whether the candidate can be used.

## Comparison evidence

`demo` constructs adjacent, equal-size overlapping, mixed crossing, nested,
moving-window and mixed-duration traces. It reports the complete instances,
their hashes, separate-storage spans, a deterministic size-first-fit candidate,
the actual upstream candidate span, and the independently checked selected span.
ArenaPlan supplies the first-fit comparison separately from idealloc.

Small traces also run the portable exact search and independent finite replay.
The report preserves their actual status rather than treating a cutoff as an
optimum. Larger traces carry a separately computed live-load lower bound; that
bound need not be an attainable contiguous span. Every trace additionally
injects a corrupt proposal and verifies rejection with its baseline retained.
If upstream execution fails, the comparison reports that failure even though
ordinary checked fallback remains available.

Elapsed values are measurements from the current run, including the indicated
Python checking work. These synthetic traces are not the paper's benchmark
suite, a composed FreeHold roster, target timing evidence, or a demonstration
of the upstream paper's large-instance scaling claims. Timings may vary
across runs. The
[existing scaling and transformation experiments](experiments.md)
remain separate artifacts and predate this adapter.

## Disposition of the allocation literature

| Review entry | Concrete disposition in this integration |
| --- | --- |
| 14, OPT versus LOAD | Preserve the distinction between a live-load lower bound and a legal contiguous optimum; report both without assuming equality. The existing baseline proofs and witnesses already study this distinction. |
| 15, constant-bounded allocation | Its relocating profile is not enabled by offset substitution. This adapter has immutable placements; an explicit movement transformation and its costs belong in the existing transformation program. |
| 16, request fragmentation | Segmentation changes the allocation interface and feasible set. It is not applied to this contiguous-buffer adapter. |
| 17, memory reallocation | Live-object movement, handle updates and outstanding device users require a separate profile and cost proof; this adapter implements none of those mechanisms. |
| 18, idealloc | Adopt the actual pinned implementation as an optional untrusted producer, with strict conversion, a subprocess limit, independent checking and retained fallback. |
| 19, OLLA | Joint lifetime/schedule optimization remains a separate transformation. This integration fixes the supplied lifetimes; the existing transformation experiments are not an OLLA dependency or a general schedule optimizer. |
| 20, TVM USMP | The portable pools/conflicts/alignment boundary already follows this useful architectural precedent. No TVM implementation or ABI is imported by this work. |
| 21, CAMS/checkpointing | Retain recomputation as a separately specified space/time transformation for replayable computations. This candidate adapter does not change execution schedules or claim a checkpointing optimality theorem. |

The [idealloc paper](https://arxiv.org/abs/2504.04874) motivates adopting an
implemented candidate generator. The placement checker supplies the acceptance
boundary. The [static-memory research agenda](../../background/static-memory-research.md)
and its existing experiments own changes to movement, segmentation, scheduling
and recomputation assumptions; naming these donors does not discharge those
separate semantic and physical-cost obligations.
