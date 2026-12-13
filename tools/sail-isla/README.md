# Optional Isla campaign

Run `python tools/run.py sail-isla provision` once in an isolated worktree, then
`python tools/run.py sail-isla qualify --json`. Windows dispatches these native
commands into WSL; Linux uses `python3`. Provisioning explicitly downloads and
builds optional tools. Qualification performs no downloads. Both operations hold
a lane lock. Native source checkouts, Cargo caches, Rust installation, compiler
prefixes and campaign outputs live in the checkout's assigned native lane;
command and oracle logs use the lane's standard log names.

The prerequisites are the repository's locked baseline Sail opam inventory,
pinned Z3 shared library, Git, a C compiler and binutils. Provisioning checks the
opam package inventory and Z3 version, and refuses a Sail archive pin whose
version is not the Sail release that inventory installs. It reads the baseline
switch without installing into it. A separate Sail executable and the Isla
plugin are built in the lane from the release archive the locked compiler's
opam package also builds from. Each provisioning extracts that archive into a
fresh tree and installs Sail into an emptied prefix, so no file from a superseded
build reaches the plugin build or libsail's plugin site. Removing the previous
provisioning record before emptying that prefix leaves qualification nothing to
accept from an interrupted install. The primary compiler is unchanged.

`lock.json` fixes the standalone Isla revision, isla-testgen revision and its
different Isla submodule revision. The [shared Sail release pin](../sail-source.json)
fixes the archive used by Isla, the LSP, and emitter qualification. The shared
[Rust toolchain pin](../rust-toolchain.json), which the idealloc candidate build
also reads, fixes the Rust version with its component digests for Linux aarch64
and x86_64. Standalone Isla builds in a copy of its pristine checkout with the
tracked [isla.Cargo.lock](isla.Cargo.lock), which raises crossbeam-channel and
crossbeam-epoch past RUSTSEC-2025-0024 and RUSTSEC-2026-0204. Right after
fetching Isla, before the Rust download and Sail build, provisioning refuses the
override unless it equals upstream's Cargo.lock apart from the versions and
checksums of the packages `lock.json` declares for it, and unless each declared
version is a later plain release than upstream's. Besides the security fixes,
the override refreshes compatible crate releases that preserve that graph.
Releases requiring a new package or changed dependency edge remain outside this
qualified override. An Isla repin with a changed upstream lock, or one whose upstream lock already carries a declared release,
needs the override regenerated or retired. The authored driver's Cargo.lock
fixes the testgen dependency graph; ordinary builds use `--locked`. The explicit
lalrpop-util lexer feature supplies a feature required by upstream's generated
ACL2 parser without editing upstream source. Its `lalrpop-util` version must
match the generated parser's trait interface. The direct `sha2` dependency stays
at 0.8.2 because upstream's `opts::parse` and `parse_with_arch` take that
release's concrete `Sha256` type; a newer SHA2 type cannot cross those calls.
The build does not request the optional web or litmus executables, LLVM, or a
new opam solution. Cargo still
builds transitive libraries required by the two selected crate graphs.

The December 2026 refresh keeps the upstream source revisions and the standalone
lock's exact dependency graph. The refreshed standalone executor and authored
driver both passed locked native release builds with Rust 1.99.1. Rebuild both
with the shared Rust 1.100.1 pin before qualifying the updated campaign.
The shipped registry license files were read for all changed crates. `byteorder`,
`memchr` and `walkdir` offer MIT or the Unlicense. The updated regular-expression
crates, `smallvec`, `unicode-segmentation`, `hashbrown`, Serde crates and
`siphasher` offer MIT or Apache-2.0. `zerocopy` and `zerocopy-derive` also
offer BSD-2-Clause. These crates are external build inputs for the optional
campaign. [License inventory](../../THIRD-PARTY.md#sail-agent-assistance-references)

The Isla lock override still carries two RustSec advisories, as OSV listed them
on 2026-10-20: rand 0.7.3
([RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html),
fixed in 0.8.6) through the isla crate that provides isla-execute-function, and
the unmaintained bincode 1.3.3
([RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141.html),
no fixed release) through isla and isla-lib. rand stays because Isla e9b5d945
requires rand `0.7.3`, which admits no fixed release, and a lock override cannot
carry a version outside the semver-compatible range its manifests admit. The
bincode advisory's OSV range covers every bincode release, so only replacing
the crate upstream would clear it.

The driver's Cargo.lock carries four RustSec advisories, as OSV listed them on
2026-10-20, each reached only through isla-testgen and its nested Isla
bcc7ee84. Through isla-testgen's crossbeam 0.7.3 come crossbeam-utils 0.7.2
([RUSTSEC-2022-0041](https://rustsec.org/advisories/RUSTSEC-2022-0041.html),
unsound 64-bit atomic arithmetic on 32-bit targets, fixed in 0.8.7) and
memoffset 0.5.6
([RUSTSEC-2023-0045](https://rustsec.org/advisories/RUSTSEC-2023-0045.html),
reads uninitialized memory, fixed in 0.6.2). rand 0.7.3
([RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html),
unsound with a custom logger, fixed in 0.8.6) comes from both, and the
unmaintained bincode 1.3.3
([RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141.html),
no fixed release) from the nested Isla's isla and isla-lib. crossbeam-utils,
memoffset and rand stay because isla-testgen requires crossbeam and rand `0.7.3`
and the nested Isla requires rand `0.7.3`: no release those requirements admit
carries a fix, so moving them needs upstream manifest changes rather than a
change to this lock. The bincode advisory covers every bincode release, so
clearing it needs the crate replaced upstream.
The driver builds only for the 64-bit Linux targets the Rust pin names.

The report checks the provisioned binaries and build-input digest before use.
Changing a recipe, an asset or the shared Rust pin requires provisioning again.
The report also records current curated source hashes, generated IR hash,
baseline compiler/runtime
inputs, optional binary hashes, invocation arguments, logs, and control outcomes.
The baseline's dynamic system libraries remain prerequisites; these checks are
input identification, not a hermetic-build or authenticity guarantee.

## What the campaign decides

The source roster comes from the existing capformat oracle spec. The model files
are snapshotted byte-for-byte into the native campaign directory. Authored Sail
wrappers call the actual curated `perms_expand`; they concatenate the input code
with its output so a solver witness identifies both. Isla symbolically executes
a four-bit shape separately for local and global permissions. Each invocation
must yield exactly 16 distinct concrete witnesses, covering all 32 five-bit
permission codes together. Missing, duplicate, malformed or errored results fail
the operation.

The Rust driver uses isla-testgen's public
`execution::run_function` API to replay those generated codes through the same
Sail IR and apply `perms_narrow` to their expanded masks. The existing
`vos.sailrig` separately compiles a fresh harness with the locked primary Sail C
backend. All 32 generated expansion results and testgen's expansion/narrowing
pairs must match that oracle. Python handles orchestration, parsing and
comparison; it does not implement permission semantics.

Three fresh staged-source controls establish what the campaign detects:

- A permission-table semantic mutation must compile and change an observed case:
  `killed`.
- A bounds-exponent mutation outside this campaign must compile and leave its
  cases unchanged: `survived`. This demonstrates the campaign's coverage limit.
- An undefined-name mutation must fail compilation: `build_rejected`. It is
  never counted as a killed mutant.

A successful report requires those three distinct outcomes. Failure before a
complete comparison returns a nonzero exit status without a partial JSON report.
A completed campaign with an unexpected control outcome writes a report with
`passed: false` and exits nonzero. The version 1 report follows
[report.schema.json](report.schema.json).

## Deliberate limits

This integration exercises Isla symbolic execution and isla-testgen helper
execution. It does not implement an RV64 instruction Target or invoke testgen's
architecture-specific instruction/object generator. It generates fresh concrete
function cases from symbolic execution, not instruction programs. There are no
memory, register-state, concurrency, full-ISA, or hardware claims. Narrowing is
tested on the 32 expanded masks, not all 4096 input masks. The PC and memory layout
fields in campaign.toml are required configuration scaffolding; the wrappers do
not use them, and unused external tool slots deliberately point to /bin/false.

The optional plugin supports fewer constructs than Sail and enables its own
SYMBOLIC rewriting settings. Compiler/plugin rejection is a failed build, not
evidence of a model defect. Solver/path success and finite differential agreement
are advisory evidence, never a universal proof or a substitute for normal gates.

No upstream source is vendored here. The optional fetched tools retain their own
license files. See the repository's THIRD-PARTY.md for incorporation and license
details. The local Rust driver, configuration, Sail wrappers and Python recipe are
authored under the repository's Apache-2.0 terms. The Isla lock override and the
driver's Cargo.lock are resolver-generated dependency metadata, neither authored
nor upstream source, as the [copyright map](../../COPYRIGHT.md#the-map) states.
