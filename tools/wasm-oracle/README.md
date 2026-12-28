# The CertiCoq → Wasm host-side oracle

The inner validation loop compiles Gallina components to Wasm and runs them on
a stock Wasm engine. The component comparison uses those functional results as
the oracle for the GC-free target implementation. Capability enforcement is part
of the target loop. [Project plan](../../PLAN.md)

## Pinned environment

The [bounded Rocq 9.3 qualification](../opam/certirocq-compatibility.md#native-trial-verdict)
stops at a WasmCert executable-definition adaptation. Its contract owns the next
candidate and adoption checks. The compiler, prover and OCaml versions below belong to the qualified
opam snapshot. The native oracle uses Wasmtime by default. Node remains the
independent comparison engine and runs the standalone Docker smoke test.

* **Compiler**: CertiRocq **0.9.1 for Rocq 9.1** (`rocq-certirocq.0.9.1+9.1` from the `rocq-released` opam repository, MIT). The released package includes both the merged CertiCoq-Wasm backend (`theories/CodegenWasm`, mechanized against WasmCert-Coq, CPP 2025) and released `rocq-metarocq-erasure-plugin` / `rocq-metarocq-safechecker-plugin` (`>= 1.5.1`), with the erasure inlining toggle already placed in `unsafe_passes`, so no git pin or compatibility patch is needed.
* **Prover**: Rocq 9.1.1. CertiRocq requires `rocq-core {>= "9.1" & < "9.2~"}`, and its `coq-wasm` dependency also requires Coq below 9.2. The [proof gate](../vos/cli/proofs.py) independently uses Rocq 9.3.0.
* **OCaml**: 4.14.4 with ocamlfind 1.9.8. CertiRocq's unmodified native `certirocqc` bootstrap fails with OCaml 5.4.1 because its runtime's `Hd_val` macro collides with the inline function introduced in OCaml 5.2. OCaml 4.14.4 defines `Hd_val` as the same macro, token for token. The [package snapshot guide](../opam/README.md) records this boundary and the independent 5.4.1 switches. The container imports the same snapshot in a private opam root.
* [The native runner](run_wasmtime.py) checks the installed Python binding and native library against the reviewed Linux x64 and arm64 wheels in the locked [`wasm` group](../pyproject.toml). It bounds execution, memory and stack use and requires import-free compiler output.
* [The Node helper](node.sh) verifies the official archive checksum and installs **Node.js 26.15.1** in a versioned toolchain directory. Its runners use `WebAssembly.instantiate`.

The [26.15.1 LTS release](https://nodejs.org/en/blog/release/v26.15.1) updates
the Unicode copyright years and zlib version in the dependency notices.
On arm64, [the oracle runner](run_demo.mjs) returned `true` with exit 0 and
`false` with exit 1 for two synthetic modules. It refused a truncated module.
The [hosted comparison](#hosted-oracle-qualification) exercises both engines on complete vectors.

## Build and run

[tools/opam/certirocq.lock](../opam/certirocq.lock) is the export of a fresh aarch64 switch built with opam 2.6.1. The unpatched CertiRocq release, including its native `certirocqc` and `certirocqchk` bootstraps, built with OCaml 4.14.4 (with compatible transitive updates ExtLib 0.13.2 and mdx 2.7.0). `demo.v` printed `true` through the compiled Wasm, and `ipc_oracle.v`'s 84 checks answered `true` in the kernel and through Wasm, while the seeded negative control answered `false` and exited `1`. Both recipes below import this snapshot. The Docker build is unexercised on the aarch64 guest because the base image is published only for `linux/amd64`. The Gallina vector harnesses compile in the proof gate's switch and do not use this switch.

The [fresh bootstrap and oracle qualification](../../docs/implementation/retained-evidence/dependencies-20261019/certirocq/manifest.json),
SHA-256 `74be4b871584e7615304f7c50bfe7cf9e6a978152366c5b69574ca416721134c`,
retains the actual 4,314.465-second installation, both native bootstraps,
positive and negative oracle checks, exact export, license readings, mdx
archive/install membership and the current container-registry audit. The first
wrapper's invalid optional executable lookup is preserved separately from its
successful installation; corrected qualification reused that installation.
The complete-vector M1.2f comparison below remains a separate acceptance check.

The [oracle bootstrap](../ci/bootstrap_oracle.py) prepares the pinned opam client
and the [same reviewed package metadata](../vos/opam_client.py#FROZEN_REPOSITORIES)
as Guest CI. The native recipe checks the local repository URLs, stamps and
file digests before import and records the installed recipe and full export
digests. Both recipes authenticate the recovered WasmCert and Menhir source
archives against the original package checksums before opam uses them.
The [legacy snapshot](../vos/compiler_component.py#legacy_oracle_snapshot)
still authenticates package versions only. The Docker recipe verifies the
transferred archive and compares opam's two metadata trees before import.

Both the `linux/amd64` Docker recipe and the native recipe import the same opam
snapshot. Start at the assigned checkout in the Linux guest and set `lane_root`
to the absolute guest build directory reported by `run.py worktree list --json`.
The native build needs the [switch prerequisites](../ci/bootstrap_guest.py#SWITCH_PACKAGES)
and Clang. Both recipes require GNU gzip on the Linux host.
Docker requires [named build contexts](https://docs.docker.com/build/concepts/context/#named-contexts).
The image contains the qualified switch and Node smoke test. Run the
Wasmtime and private target commands in the native Linux checkout.

```console
$ python3 tools/ci/bootstrap_oracle.py --root "$lane_root/oracle-tools" --docker
$ docker run --rm wasm-oracle bash -c \
    'rocq c demo.v && sh node.sh --stack-size=10000000 run_demo.mjs demo.oracle_demo.wasm'
true
```

```console
$ python3 tools/ci/bootstrap_oracle.py --root "$lane_root/oracle-tools"
$ . "$lane_root/oracle-tools/verifiedos-certirocq-0.9.1-ocaml-4.14.4.sh"
$ export UV_PROJECT_ENVIRONMENT="$lane_root/wasm/venv"
$ export PYTHONPYCACHEPREFIX="$lane_root/pycache"
$ work="$lane_root/wasm-oracle"
$ mkdir -p "$work"
$ cp tools/wasm-oracle/demo.v "$work/"
$ (cd "$work" && rocq c demo.v)
$ uv run --project tools --locked --no-dev --group wasm python3 tools/wasm-oracle/run_wasmtime.py \
    "$work/demo.oracle_demo.wasm"
true
```

The switch is separate from the proof gate and from other projects' environments. The round trip is a functional check on one boolean, so nothing it decides turns on the optimizer the emitted OCaml is compiled with.

Rerun the native bootstrap to resume an interrupted import. It rechecks the
private root and skips creation of an existing switch. Source its activation
file before using the component comparison from a new shell.

`demo.v` checks a pure Gallina computation against a known answer inside Gallina,
following the [§4](../../PLAN.md#4-verified-crypto-core-coq) crypto module's KAT pattern.
Only one Boolean crosses the Wasm boundary. Both runners decode the upstream
odd-tagged unboxed scalar representation. The Docker command raises V8's
stack limit to accommodate the generated code's deep recursion.

## Staging a repository source: `ipc_oracle.v` (M4.3)

`ipc_oracle.v` checks [proofs/EndpointIPC.v](../../proofs/EndpointIPC.v)'s decision
procedures, folded into one boolean the same way `demo.v` folds one. Its local
imports are staged and compiled in dependency order with the repository's
[supported Python](../pyproject.toml). The proof gate's `.vo` files belong to a
different switch and cannot serve this oracle.

Start in the assigned FreeHold worktree in WSL with `lane_root` set as in
[the native recipe](#build-and-run).

```bash
repo=$PWD
work="$lane_root/wasm-ipc"
mkdir -p "$work"
cp "$repo/tools/wasm-oracle/ipc_oracle.v" "$work/"
. "$lane_root/oracle-tools/verifiedos-certirocq-0.9.1-ocaml-4.14.4.sh"
export UV_PROJECT_ENVIRONMENT="$lane_root/wasm/venv"
export PYTHONPYCACHEPREFIX="$lane_root/pycache"
export repo work
python3 - <<'PY'
import os
import subprocess
import sys
from pathlib import Path

repo = Path(os.environ["repo"])
work = Path(os.environ["work"])
sys.path.insert(0, str(repo / "tools"))
from vos import proof_staging

staged = proof_staging.stage(repo, work, ("EndpointIPC.v",))
for source in staged.sources:
    subprocess.run(["rocq", "c", "-q", "-Q", str(work), "", str(source)],
                   cwd=work, check=True)
subprocess.run(["rocq", "c", "ipc_oracle.v"], cwd=work, check=True)
staged.validate(repo)
PY
uv run --project tools --locked --no-dev --group wasm python3 tools/wasm-oracle/run_wasmtime.py \
    "$work/ipc_oracle.ipc_oracle.wasm"
```

The two `Compute` lines report the check count and answer from Rocq conversion.
Compare that answer with the one printed by the compiled Wasm. The
[negative control](../ci/wasm_oracle_qualification.py#scalar_sources)
widens one mask family beyond the frozen range by changing `(upto 31).`
to `(upto 32).` in a staged copy. The emitted Wasm must print `false`
and exit with status 1.

## The purecap counterpart: `ipc_oracle.c` (M1.2f)

[ipc_oracle.c](ipc_oracle.c) implements the check battery GC-free in the [selected scalar C profile](../../docs/implementation/contracts/compiler-source-values.md), in `ipc_oracle.v`'s order. Its inductives are integer codes, lists are caller-owned arrays, function-valued arguments are defunctionalized codes, and structural recursion becomes a loop. The [component contract](../../docs/implementation/contracts/compiler-component.md) admits this authored-C reference route and retains the missing extraction and source-refinement proof. `main` returns zero on success or the first failing check's position.

[compare_component.py](compare_component.py) freshly stages and compiles both arms, exposes every existing check through observation wrappers, and compares the complete ordered Boolean vectors and first failures. It runs the semantic mask-boundary mutation on both arms, both crossed comparisons and a corruption at every observation position. The population comes from the Gallina owner. Its receipt binds source closures, wrappers, preprocessed C, compiler, Wasm, final image, emulator, model sources and the installed Wasm producer. Run from the repository root in WSL, with a fresh output directory in the assigned native lane:

```console
$ export UV_PROJECT_ENVIRONMENT="$lane_root/wasm/venv"
$ export PYTHONPYCACHEPREFIX="$lane_root/pycache"
$ uv run --project tools --locked --no-dev --group wasm python3 tools/wasm-oracle/compare_component.py \
    --compiler /native/contained/ccomp \
    --compiler-config /native/compcert.ini \
    --model-snapshot "$lane_root/model-snapshot" \
    --out "$lane_root/component-vector"
```

The default `--engine wasmtime` runs the full comparison with Wasmtime as
the sole host. A missing or changed wheel or a resource refusal fails the
command. To use Node alone, request `--engine node` explicitly. To compare
both engines, use the [dual-engine controls](#wasmtime-trial).

The model snapshot contains `sail_riscv_sim` and its successful `model-build.json` receipt. The Wasm side compiles in the declared switch above unless `--switch` names another, and the command refuses a switch whose prover is not the Rocq release [gallina.py](../vos/gallina.py) states for the oracle. It identifies that environment, including its package export and installed libraries, and its receipt says whether the switch was the declared one, by its name and by its export installing the snapshot's packages. M1.2f's recorded comparison named `--switch certirocq-0.9.1`, the undeclared legacy switch. Missing or changed dependencies invalidate the evidence. Source or tool changes require this experiment to be reissued; Host CI and Guest CI do not execute it. The older `run.py compiler-diff component` aggregate-output mode remains a driver diagnostic and does not satisfy the complete-vector contract. Agreement is finite differential evidence, not a refinement proof.

For a current source-bound emulator when full suites must remain hosted, use the
[manual model snapshot route](../ci/README.md#hosted-model-snapshots). Its artifact
preserves the actual hosted build and CTest receipt; the comparison still checks
the complete model-source roster and all producer identities locally.

The [refreshed complete-vector comparison](../../docs/implementation/retained-evidence/dependencies-20261019/component-vector/manifest.json),
SHA256 `2a769828089acf66ad2febc2e227eaa055062364ec442cf48bfdd49bb47d23cd`,
records fresh C and Wasm executions in the declared switch, installing the
snapshot's exact packages. Both arms agree at all 84 positions, and their mask
mutants agree with first failure 40; both crossed comparisons and all 84
single-position corruption controls refuse agreement. The source-bound emulator
comes from the successful [hosted model build](https://github.com/symbiogenesis/FreeHold/actions/runs/39358580038),
whose [snapshot job](https://github.com/symbiogenesis/FreeHold/actions/runs/39358580038/job/118419113866)
ran the complete CTest suite. The bundle retains that run's original
revision, model receipt, verified download and runtime inventory alongside the
comparison's sources, producer identities, package export and command results.
This is the finite authored-C reference comparison under the component contract;
the remaining backend and refinement joins retain their existing owners.

## Wasmtime trial

The [runtime controls](../vos/wasm_controls.py#controls) exercise the
[qualification contract](../../PLAN.md#dependency-consolidation-and-qualification)
against pinned Node. Use the checkout and native `lane_root` from the
[oracle build](#build-and-run). Keep this environment separate from the
ordinary tooling environment.

```sh
export UV_PROJECT_ENVIRONMENT="$lane_root/wasm/venv"
export PYTHONPYCACHEPREFIX="$lane_root/pycache"
uv run --project tools --locked --no-dev --group wasm python3 tools/wasm-oracle/run_wasmtime.py --controls
```

The [native demo](#build-and-run) prints `true` with status 0 or `false` with status 1.
A refusal writes diagnostics to stderr and returns no Boolean. Append an
ordered population JSON file to decode a compiled list instead. Each cell
needs an aligned, in-bounds pointer, a valid tag and an exact Boolean.
The controls compare both engines on
synthetic modules and compare the decisions, module bytes and full page
digests of the [imported-memory example](../../components/wasm-host/test/object_access.mjs).
They also test traps, invalid modules, fuel exhaustion, excess memory and
malformed values. Only that fixed example receives imported memory.

For fresh complete vectors, activate the [oracle switch](#build-and-run)
and use the [component inputs](#the-purecap-counterpart-ipc_oraclec-m12f)
with a new native output directory.

```sh
uv run --project tools --locked --no-dev --group wasm python3 tools/wasm-oracle/compare_component.py \
    --trial-wasmtime --compiler /native/contained/ccomp \
    --compiler-config /native/compcert.ini \
    --model-snapshot "$lane_root/model-snapshot" --out "$lane_root/wasm/dual-engine"
```

The comparison checks the installed Python and native module digests against
the reviewed manylinux wheels before loading Wasmtime. It records interpreter,
wheel, binding and lock identities and rechecks them at completion. The two
engines must agree at every position for both the fresh positive and mask
mutant. With `--trial-wasmtime`, `host.json` always records Node's vector
and `wasmtime.json` records Wasmtime's. The target, crossed and corruption
checks use Wasmtime's vector. The
[private target qualification](#private-target-qualification) connects the
single-engine result to both engines' hosted observations.

## Hosted oracle qualification

Manually dispatch [wasm-oracle-qualification](../../.github/workflows/wasm-oracle-qualification.yml)
on `main` to test that revision on Linux x64 and arm64. Each architecture
builds the qualified switch and the [Q45 candidate](../opam/README.md#rocq-dependency-refresh)
in separate fresh jobs. A third runner starts the [independent import](../ci/bootstrap_oracle.py#projected_replay)
concurrently. It resolves the candidate recipe with the pinned opam client's
`--fake` option in a disposable root, writes a full frozen export and removes
that root. The runner then imports the proposed bytes into an empty switch
with fresh repositories and a separate download cache. This real installation
runs every replay check. The join verifies the candidate build receipt and
requires byte equality among the actual build export, the replay input and
the re-export on that architecture. A different resolution fails qualification.
The standalone `--replay-candidate` command still reads the completed build.
An independent amd64 Docker job builds the qualified image and runs the demo.

The hosted builds use a [GNU Make fragment](certirocq.mk) for CertiRocq
alone. The [bootstrap](../ci/bootstrap_oracle.py#native) adds package-specific
opam wrappers for the installation and removes them before export. The
generated proof build uses opam's worker budget. Both extraction scripts
write to the same directory at first, so the vanilla extraction waits for
the other one. With two or more workers, the compiler and checker bootstraps
run side by side. Each keeps its internal build order.

Installation regenerates the compiler C. A private ccache in that package's
build directory can serve identical compilations within the same installation.
It checks compiler bytes and runs the preprocessor again to pick up changed
headers. No job restores a previous build. The Docker build receives the
same Make fragment in its authenticated input archive.

To compare the original CertiRocq build schedule, select `stock_certirocq`
on manual dispatch. This disables the Make fragment and its C cache for
both native and Docker jobs. Each native artifact includes `opam-*.json`
with opam's per-package durations. The switch receipt records the job count
and the fragment digest when enabled. Compare build and install times for
`rocq-certirocq` separately from the full step times. Results from different
runners are diagnostic. [Performance acceptance](../performance.md#scope-and-acceptance)

The [native checks](../ci/wasm_oracle_qualification.py#consumers) compile the
local proof closure, demo, IPC and widened-mask control in each switch.
Kernel conversion checks the expected Booleans and population size. Node and
Wasmtime must both print the expected answer and exit with the corresponding
status. A trap with exit 1 cannot stand in for `false`. The driver records
each local constant’s type and requires `Print Assumptions` to report it
closed under the global context. Recursive `coqchk -silent -o` checks the
roots without admissions and reports dependency axioms separately.
When the runner has room for two workers, the scalar checks and the
complete-vector comparison use separate staging directories concurrently.
Both must finish successfully before the paired process measurements start.

On each architecture the qualified job runs the
[application host controls](../../components/wasm-host/README.md#validation),
including strict C17 execution, sanitizers and compiled mutants. Every
native job retains the imported-memory transcript, including refusal reasons,
module digests and full page digests. The
[paired measurements](../ci/wasm_oracle_qualification.py#measure) time fresh
engine processes on the same positive and widened-mask modules. Each sample
includes process start, module loading, execution and vector output. The
Wasmtime command also checks its binding identity. Each pair alternates
which engine runs first. The job discards a warmup, validates every answer
and records samples and medians in `timings.json`. A timing applies only to
the measured command and machine.

At `191abc0d8`, the qualified switch produced matching positive IPC answers
on both engines. Across seven pairs the median on
[Linux Arm64](https://github.com/symbiogenesis/FreeHold/actions/runs/52205235713/job/161436209393)
was 37.2 ms for Node and 265.6 ms for Wasmtime. On
[Linux x64](https://github.com/symbiogenesis/FreeHold/actions/runs/52205235713/job/161436209419)
it was 70.5 ms for Node and 385.9 ms for Wasmtime. This workload includes
the Python binding check on each Wasmtime invocation. The measurements
show a higher elapsed time for that command. They do not isolate engine
throughput.
[Paired IPC process timings on the qualified switch](../../docs/implementation/retained-evidence/wasm-ipc-52205235713-1/manifest.json), SHA256 `129dd666f8679b93e6332a0eb6005d85a56878404eb408165f4d41f272f4bad7`.

The [join](../ci/wasm_oracle_qualification.py#join) requires identical consumer
sources, statements, assumptions and kernel axioms across both architectures
and every stage in one workflow attempt. Rerun all jobs together to refresh
the evidence. The join decodes the Node and Wasmtime observations against the
Gallina population, checks the exact seeded failure and verifies both crossed
controls and all single-position corruptions. The `oracle-<stage>-<architecture>`
artifacts retain the switch receipt and export, commands, producer identities,
kernel results and vectors. Keep these artifacts with the workflow run and
revision when assessing adoption.

The [combined run at `41b524832`](https://github.com/symbiogenesis/FreeHold/actions/runs/52224590044/attempts/1)
passed the hosted matrix. On the positive IPC vector the qualified ARM64
job measured median command times of 49.2 ms for Node and 365.4 ms for
Wasmtime. The x64 medians were 61.8 ms and 303.2 ms respectively. These
measurements include the Wasmtime binding check. The native default
passes the vector and runtime controls but costs more per invocation.
The [dependency evidence](../../PLAN.md#dependency-consolidation-and-qualification)
retains the samples. This hosted route
runs `compare_component.py --engines-only --trial-wasmtime`. Its results
carry `target_compared: false`. The following private step checks the
target separately on the tested revision.

## Private target qualification

Use a clean linked worktree at the exact hosted revision. In the Linux
guest, set `lane_root` and activate the [qualified switch](#build-and-run).
Use only artifacts from verified successful runs of this repository.
Place each unpacked `oracle-*` artifact in its own original directory under
`$lane_root/incoming`. Unpack the [hosted model snapshot](../ci/README.md#hosted-model-snapshots)
for this architecture and revision under `$lane_root`. The snapshot contains
executable code and the candidate export contains build instructions. File
digests detect drift after download and cannot authenticate the workflow
that produced them.

```sh
export UV_PROJECT_ENVIRONMENT="$lane_root/wasm/venv"
export PYTHONPYCACHEPREFIX="$lane_root/pycache"
uv run --project tools --locked --no-dev --group wasm python3 tools/ci/wasm_oracle_qualification.py \
    --stage target --incoming "$lane_root/incoming" \
    --compiler /native/contained/ccomp --compiler-config /native/compcert.ini \
    --model-snapshot "$lane_root/model-snapshot" --out "$lane_root/wasm-target"
```

For the [Q45 trial](../opam/README.md#rocq-dependency-refresh), add
`--candidate-oracle` to import this architecture’s reviewed candidate export
into a new private root under the output directory. Its re-export must match
exactly. The qualified switch need not be active for this mode. Independently,
add `--candidate-compiler` to select the
[candidate compiler lock](../../docs/implementation/contained-compiler-port-decisions.md#q45-contained-compiler-candidate)
and supply the corresponding sealed compiler and configuration. Each run
needs a fresh output directory.

The [target driver](../ci/wasm_oracle_qualification.py#target_run) rechecks
the matrix, snapshot and [compiler provenance](../vos/compiler_provenance.py#read).
It runs the [complete comparison](#the-purecap-counterpart-ipc_oraclec-m12f)
with Wasmtime as the sole local host. It requires the fresh modules,
package export, representation and Wasmtime wheel to match the corresponding
hosted trial and repeats the target, crossed and corruption checks with both
hosted engine vectors. Retain `qualification.json`, the referenced private
comparison and the original artifacts together. The verdict covers this
finite comparison. Production adoption and the hosted verdicts remain separate.

## Keeping the VM under a long build

An idle WSL utility VM can stop while a detached build or container is running.
Start a bounded keepalive from the checkout before a long standalone build.

```console
$ python tools/run.py model keepalive
KEEPALIVE pid=... hours=8 pidfile=/tmp/vos-keepalive.pid
```

Repeated calls reuse an active keepalive. It expires automatically, and
`run.py model keepalive --stop` ends it early. Toolchain commands under `model`
acquire the lease on launch. See the [keepalive implementation](../vos/env.py#keepalive).

## Corporate-network note

On a TLS-intercepting network the opam downloads from GitHub release assets fail certificate verification (here: Cisco Umbrella re-signs `release-assets.githubusercontent.com`). Export the proxy root CA from the Windows store, place it beside the Dockerfile as `proxy-root-ca.crt`, and uncomment the two CA lines in the Dockerfile.
