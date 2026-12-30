# Guest CI contract

Guest CI validates the curated Sail model, authored RTL and proof sources on
Linux. The user owns hosted validation. Record the recommended checks for the
settled local revision through the [validation handoff](../../AGENTS.md#tool-execution-and-validation).

## Workflow boundaries

Host CI supplies cross-platform validation. Guest CI runs the native model, RTL
and proof lanes, including scheduled cold checks. Bind each workflow's evidence
to its own run and tested revision.

Boot target campaigns own their staged-input triggers, cancellation groups,
readiness checks and acceptance joins. Each ready campaign builds one
[model snapshot](#hosted-model-snapshots) through the
[target setup action](../../.github/actions/setup-target-sail/action.yml).

After model evidence passes, Guest CI runs
`python3 tools/run.py test --native-controls --jobs 1` on every model run,
including warm and cold runs. It selects slow cases marked `toolchain` and
excludes ordinary cases and host-only full-gate recursion. Missing guest tools
or an empty selection fails the command. The model verdict requires passing
controls, including on the run a weekly job reuses at an unchanged revision.
These controls use the installed tools and build without production compiler
qualification or staged boot inputs.

In [Sail and model checks](../../.github/workflows/sail-runtime-qualification.yml),
choose `runtime` for [runtime measurements](#sail-runtime-qualification),
`emitter` for [canonical regeneration](../../docs/assurance/sail-rocq-emission.md#remaining-acceptance)
or `model-hooks` for the [formatter comparison](../README.md#model-hook-dependencies).
Dispatch from `main`. Leave `revision` empty for that commit or specify the
full lowercase SHA of an earlier commit on `main`. Each run checks one selection.
Model snapshots, OpenSSL and Wasm oracles, QuickChick qualification, portable
Sail support and guardrail measurements retain separate inputs and verdicts.

Reruns replace artifacts with stable names. Sail support names artifacts by
attempt and joins only the current attempt. Use **Re-run all jobs** for an
independent cold campaign.
[Preparation and artifact controls](failure-prevention.md#command-and-workflow-preparation)

## Combined dependency qualification

After publishing the intended revision on `main`, run
[Dependency checks](../../.github/workflows/dependency-qualification.yml)
on that branch with `task` set to `qualification`. The weekly schedule and the
manual `advisories` task run only the [advisory report](../README.md#release-assembly-and-dependency-advisories).
For qualification, select the Linux architecture of the private compiler host.
Use `arm64` for the retained Q45 compiler. The Wasm jobs always cover Linux
ARM64 and x64. The workflow takes the dispatched commit and its first parent
and requires an unchanged qualified QuickChick lock between them. Use
**Re-run all jobs** for a new attempt.

The [evidence check](dependency_qualification.py#collect) requires successful
production and [candidate](#q45-candidate-run) cold Guest lanes, the Rocq
regression checks, independent Sail support build and import, Fiat-Crypto
replay, the [QuickChick release comparison](#instrument-switch-route),
the [oracle matrix](../wasm-oracle/README.md#hosted-oracle-qualification),
[pinned runtime measurements](#sail-runtime-qualification) and a
[full model comparison](#hosted-model-snapshots). The summary reports paired
process times for the IPC modules and time to write and flush the sparse
memory dump. A passing comparison can show a slowdown.

The two architectures run their real Wasm replay imports alongside the
candidate builds. Each importer resolves a proposed frozen export in a
disposable opam root and starts from an empty switch in a different root.
The [oracle join](wasm_oracle_qualification.py#join) checks the actual candidate
receipt and requires byte equality among the proposed input, that architecture's
real candidate export and the independent re-export. A different solver
selection fails the campaign. The combined join repeats these checks on the
downloaded evidence and on the packaged review.

The Sail support build and import each download the pinned source archive
once. Each job checks the archive digest again after installation before
extracting separate baseline and candidate trees from its own copy.

The [Sail support import](sail_support_route.py#install_support) starts in an
empty switch and checks the installed patch metadata before adding the
reviewed package repository. The subsequent `opam reinstall --with-test`
uses that repository first. The public package with the same version can
otherwise downgrade Rocq and Dune. Both jobs check every installed version
and the import must reproduce the frozen export byte for byte.

The importer downloads only the build's lock at its reported digest. The
[Sail support join](sail_support_route.py#join) downloads both complete
evidence sets and replays each independently. The combined join takes that
report and the Fiat-Crypto evidence without downloading the raw censuses again.
Sail support and Fiat-Crypto size opam installations to available CPUs and
memory. The generator's reviewed build command stays fixed.

1. Keep the run URL, attempt and original artifacts. From the same successful
   attempt download `dependency-review-<sha>-<attempt>` and
   `model-snapshot-<sha>-<ARM64 or X64>`. Check the revision, file digests
   and snapshot archive SHA-256 in `review.json` before using the files.
   Extract the review into the private lane's `incoming` directory and the
   snapshot tarball into the lane root.
2. Run the [private target comparison](../wasm-oracle/README.md#private-target-qualification)
   with the qualified inputs. Repeat with `--candidate-oracle --candidate-compiler`
   and the first sealed Q45 compiler in a fresh output directory. Reproduce
   [HELLO independently in two worktrees](../bedrock2-lowering/HELLO.md#q45-candidate-reproduction)
   against the same tested snapshot. Retain the receipts beside the hosted
   evidence. No private compiler enters the workflow.
3. Review the switch exports and `exports/review.patch` against the
   [Rocq adoption requirements](../opam/README.md#rocq-dependency-refresh).
   The patch covers only the proof, Sail and replay selections and their
   immediate bindings. After adoption the patch is empty when the reviewed
   files already match production. Review the remaining switches, inventory, consumers,
   [firmware restaging](../../docs/implementation/contained-compiler-port-decisions.md#firmware-restaging-rehearsal)
   and [upstream Sail prerequisite](../../PLAN.md#upstream-contributions-and-adoption)
   before changing the corresponding production defaults. Repeat Host CI,
   cold Guest CI, production Sail support and affected consumer checks on
   the actual adoption revision. The trial applies no patch or promotion.

## Change selection

Host CI starts on every push and pull request to `main`. A planning job reads
the full Git diff and allocates the jobs. GitHub path filters can truncate the
changed-file list or leave required checks pending.
[Shared classifier](../vos/ci_scope.py) · [Host workflow](../../.github/workflows/host-gates.yml) · [GitHub path filters](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#git-diff-comparisons)

| Input or comparison | Host checks | Guest lanes |
| --- | --- | --- |
| Prose only | Corpus and Markdown on Windows and Ubuntu. The corpus checker covers source-comment links, and model documents can require model hooks | None |
| Model sources | Full suites and model hooks | Model and RTL |
| RTL sources | Full suites | RTL |
| Proof sources | Full suites | Proofs |
| Machine-readable Markdown, shared tooling, CI configuration, unrecognized paths, invalid, missing or empty comparisons | Full validation | All |

The classifier also requires full validation for normative specifications,
hardware documents, implementation contracts and language documents.
Mixed changes select the union. Deletes and renames contribute their old paths.
Pull requests compare the head with its merge base and test the merge commit.
Pushes compare the event's before and after revisions. The `host-gates` verdict
requires a passing plan and every selected job on both platforms. Migrate
any external checks that require the
[old names](../README.md#one-entry-point-and-the-commands-under-it) before publication.

The planner checks out only its Python inputs. It reads the full commit and
tree history with a name-only diff and rename detection disabled, including
paths outside the sparse checkout. Dispatch guards retain full ancestry in
each job. Host shards, model hooks and the model and RTL lanes need only the
current tree's contents. The proofs lane and the separate
[performance workflow](../../.github/workflows/guardrail-performance.yml)
fetch historical contents for comparisons.

The local handoff freezes an advisory comparison with the local
`refs/remotes/<remote>/main`. It records the settled revision, base, changed
paths and recommended scope. The tracking ref can be stale.
[Fan-out selection and preparation](../fanout.md#usage)

Manual Host CI dispatches and replans select full validation. Manual Guest CI
defaults to `lanes: all`. To narrow an ordinary dispatch, pass a nonempty,
comma-separated subset of `model,rtl,proofs` with no duplicates. Scheduled
runs, planning-job reruns, `cold: true` and a proof-reading base select all
guest lanes. **Re-run all jobs** reruns planning. **Re-run failed jobs** can
reuse the prior plan.

Use `fanout init --full-ci` when acceptance requires full host and guest
validation, including changes to CI selection itself. Complete every separately
required acceptance check and requirement/prose co-read.

## Running it

Guest CI runs on Ubuntu 26.04 every Monday and on the first day of the
month at 04:23 UTC. For a manual run, use **Run workflow** on `main` and
the handoff's lanes, cold policy and reading base. Set `revision` to the
settled commit's full lowercase SHA. The run title uses the optional `title`
or the tested revision. Queued handoffs remain separate.

The workflow verifies that the revision is on `main` and that a supplied
`reading_base` is the full lowercase SHA of a proper ancestor. These checks
precede tool installation and all repository code, including reporting.
A refusal produces no gate report or logs. Steps receive the inputs through
environment variables. [Guest workflow](../../.github/workflows/guest-gates.yml)

Ordinary runs can reuse installed toolchains and validated native proof results.
Monthly runs and manual runs with `cold: true` install tools from scratch and
check proofs afresh. A weekly run skips lane allocation when the latest completed
run on the branch passed for the same revision. For a prior scheduled run it
compares the head commit. For a prior manual run it requires artifacts from all
three lanes naming the current revision, because a dispatch can test an older
commit. A different revision, failed or canceled run, absent history or failed
lookup causes the weekly run to execute all lanes.

### Q45 candidate run

To qualify the [Sail and proof snapshots](../opam/README.md#rocq-dependency-refresh),
set `opam_candidate: true` in a manual Guest CI dispatch. This selects all
three lanes cold. After the revision check, [the staging step](opam_candidate.py#stage)
checks the reviewed exports and the 9.3.1 pin against the production
checkout. A changed production snapshot fails the check. Cold production
runs also re-export the installed switches and run the Rocq regression
suite on the proofs lane.
Each lane [checks its switches](opam_candidate.py#verify) before running any
consumer. Empty-switch import omits the compiler invariant. Restoring it
with `--no-action` leaves the installed packages unchanged. Each new export
must match the selected snapshot byte for byte.

The trial saves no caches. Its `opam-candidate-*` artifacts include the
runner diff, verified exports and a marked `results.json`. The weekly
production check requires ordinary `guest-*` artifacts. The
[combined workflow](#combined-dependency-qualification) includes a separate
cold production run. For a standalone trial, dispatch the regular cold
handoff on the same revision.

### Runner resources

The planning job has `actions: read` for the history lookup. Gate lanes use
`contents: read` and run without repository secrets or initialized submodules. The public repository's standard
[runner](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
has 16 GB of RAM; the proof gate isolates `HmacDrbg` under its 10 GiB heavy budget
(above the whole-set runner peak [vos/proofenv.py](../vos/proofenv.py)'s `proof_jobs`
records) and schedules up to four ordinary kernel workers under its 2 GiB ordinary
budget within `MemAvailable - PROOF_RESERVE_MIB`, so a smaller runner needs a separate
resource measurement.

The matrix allocates one runner per selected lane.

- **Model** installs Z3, Sail and Rocq. Before the sweep, `vector-bitcount smoke`
  exercises the shared expectation selector and reproduces the old
  descending-index mismatch as a negative control. Small native fixtures test
  changed inputs with preserved timestamps, unchanged-input reuse and recovery
  after generation failure. A GMP-linked probe checks the selected compiler,
  headers and libraries. Both preparation steps must pass before the sweep.
- **RTL** installs Z3, Sail and Verilator. It compares the bundle, lints and
  tests RTL widths, crosschecks model vectors and runs synthetic frame-writer
  controls. Passing and failing assertion probes verify that the simulator
  compiles assertions and locks their runtime controls.
- **Proofs** installs Rocq, runs the proof gate and reads the proofs against
  `reading_base` when supplied.

Each lane supplies its own verdict, logs and available receipts. Complete
guest evidence requires passing model, RTL and proof results for one revision.

With `--install-system`, bootstrap installs missing Ubuntu packages as root
or through passwordless sudo. `BASE_PACKAGES` and `PACKAGES` select the base and
toolchain-specific dependencies, including opam prerequisites for switch
installation. One package-database query checks the full selection. Query
errors stop installation. Bootstrap checks the exact Python and uv releases
before installing tools.
[Bootstrap](bootstrap_guest.py) · [Python and uv pins](../pyproject.toml) · [Opam prerequisites](../vos/opam_client.py)

Repeat `--toolchain` to select `sail`, `rocq` or `rtl`. The default installs
all three in that order. For Sail, bootstrap verifies and probes Z3 from pinned
wheels and adds its private binary directory to `PATH` before Sail starts.
Even `sail --version` initializes the solver. Bootstrap verifies the opam
client, imports Sail and Rocq in separate private roots and uses the pinned
Verilator installer. It probes each tool before continuing.
[Solver requirements](../z3-requirements.txt) · [Switch snapshots](../opam/README.md)

Bootstrap prepares pinned repository metadata before creating or resuming each
opam root. A reusable root requires the reviewed format, expected repositories
and complete verified package definitions. `bootstrap.json` records the
repository stamps, metadata selection and observed tools. Distribution packages
follow the runner image. Bootstrap verifies cached and downloaded bytes before
use or atomic publication. The same standard-library helpers serve the Verilator
installer and report writers. On failure, bootstrap prints the last 40 log lines
and retains the full log. [Verification and publication helpers](../vos/receipts.py)

Use focused local checks for debugging. Record their reason, scope and verdict
through the [check schedule](../README.md#check-scheduling-during-fan-out).

Bootstrap and standalone `rtl install` select workers through [vos/env.py](../vos/env.py).
`os.process_cpu_count()` supplies usable logical CPUs, including Linux affinity limits;
`/proc/meminfo` supplies available memory. Automatic toolchain sizing reserves 2 GiB
and budgets 2 GiB per worker, with at least one worker and at most the CPU count.
Unknown memory falls back to one worker with a warning. These are planning budgets,
not measured bounds on every upstream build. `--jobs N` overrides automatic sizing;
zero and negative counts are refused. Bootstrap records the selected count and exports
it to opam, the model build and its tests. Proof compilation and kernel checking keep
their separate memory budgets and resample before each phase. This sizing targets the
native runner or WSL VM; it does not interpret container cgroup CPU or memory quotas.

For a Windows worktree, run inside WSL and substitute its assigned
`/root/build/lane-<name>/ci` root. Bootstrap refuses a nonempty directory it does not
own. Retrying the same owned root resumes switch imports. Its environment file sets
private opam, build, log, solver, temporary and compiler-cache directories; it does
not edit the user's shell profile or replace existing switches. Shell activation and
GitHub's exported `PATH` both include the private solver and opam directories.
Bootstrap validates its ownership marker and holds the root's lock before changing
run state. A retry discards old gate records and activation, then writes an initial
failure record before installation. JSON records are replaced atomically, and a log
retention error is recorded separately without hiding the original installation error.

The workflow bounds each command and keeps independent checks running after a gate
failure. [report_guest.py](report_guest.py) reads its lane from `GUEST_LANE`, retains
that lane's command outcomes in `results.json` and renders the job summary. The
proofs lane records the reading verdict and its base when supplied. Without
a base, the reading is recorded as `skipped`. The reporter accepts a full
lowercase commit SHA for the base only in the proofs lane. It copies the
checkout's proof receipt after a successful proof gate. In the model lane, it
validates member names, exit codes and durations before rendering the evidence
table. The reporter copies diagnostics atomically and reports copy failures
while retaining command outcomes and other diagnostics. The reporter uses
`VOS_LOG_DIR` or the workflow's default log directory when bootstrap did not
export an environment. Each lane's
`guest-<lane>-<revision>-<attempt>` artifact, named for the checked-out revision and
run attempt, retains its logs and receipts for 14 days. A canceled run may
end before it uploads diagnostics.

uv downloads, opam source downloads and verified Verilator source archives
are restored between runs. Source download caches have lane-scoped
`guest-downloads-v2` keys. A prefix fallback can supply older archives, whose
hashes the installers verify again before use. The model lane saves the shared
Guest uv cache under a suffix distinct from Host CI's smaller download set.
Each lane runs its commands sequentially within its runner's memory budget.

The model and RTL lanes share Sail and Z3. Model and proof runs share Rocq,
which native model controls also use. The RTL lane alone adds Verilator.
Bootstrap puts Sail in `<root>/opam`, Rocq in `<root>/opam-rocq`, and Verilator
under `<root>/build/toolchains`. A model run exposes the Sail opam root and
explicit Rocq executable paths. The proof lane exposes the Rocq root.

Each installed cache uses an exact `guest-toolchains-v2` key with the
toolchain name, runner OS and architecture, runner image component, and a
recipe identity. Each lane computes that identity once per selected toolchain.
Sail and Verilator bind the complete image version. The Rocq cache binds
the release's `ImageOS` and the proof gate retains its
loaded-library identity checks. Bootstrap hashes the selected system package
names, relevant lock, installation recipe, and reviewed opam or Verilator
source identities. The model, proofs and RTL lanes save their Sail, Rocq and
Verilator keys, respectively, after their installation probes pass.

The [Verilator installer](../vos/cli/rtl.py#cmd_install) records the source
archive digest and hashes of the driver and its sibling `verilator_bin`.
Restores check both files before running the driver. Missing or stale receipts
require a rebuild. Leave `VERILATOR_BIN`, `VERILATOR_TEST_FLAGS` and
`VERILATOR_ROOT` unset. RTL commands ignore system copies on `PATH`.
The receipt detects installation drift. Its integrity depends on the same
trusted cache and local storage as the installed files.

The [opam metadata owner](../vos/opam_client.py) pins archive bytes and the
projected package trees. Bootstrap verifies prepared and restored metadata
before installation, uses only the default repository for Sail, and gives
Rocq both the default and Rocq repositories. `bootstrap.json` records each
opam root and repository stamps. Cold runs bypass installed caches. The
reporter distinguishes cold, restored and partial installations.
[Bootstrap recipe](bootstrap_guest.py) · [Switches](../opam/README.md)

The proof lane also restores the native proof receipt, staged `.v` sources and
compiled `.vo` objects from a successful proof gate. Its cache is separate from
the installed toolchains. Before restoring, the lane runs `proofs identity` in the
gate's explicit environment: the digest of the toolchain and installed-library
context that an earlier receipt must match before any of its evidence is reused.
Keys bind that identity, the runner OS, architecture, proof sources, tools,
requirements register and workflow. A fallback within the same identity supplies
older candidates for incremental checking, so runner images with one identity share
one lineage and no other context's candidates are offered. Without an identity the
gate runs without candidates. Only main saves candidates, and only after the proof
gate succeeds.
The monthly and manual cold modes do not restore them and pass `--fresh`.
Cold results seed the proof cache only when the installed-toolchain key is also
new: a rebuild need not match the bytes of an existing immutable toolchain cache.

Restoring candidates never skips the proof command. The existing
[native cache validator](../README.md#current-evidence-and-generated-documentation)
checks source and object bytes, dependency closures, gate inputs, audited symbols,
assumptions, tool executables, installed libraries and the actual process
environment. Stale or unsupported candidates require compilation, auditing and
kernel checking under that contract. The identity step fixes one explicit
environment, which the cold and ordinary proof commands reuse: tool paths, native
storage, home, locale and Python settings. GitHub's per-run IDs, temporary
file-command paths and credentials never enter the proof process. This preserves the
gate's complete environment comparison without teaching it to ignore CI variables.

The proof log states actual reuse and, when an earlier receipt authorizes none, which
toolchain part, context entries or gate modules differ; the summary states the
selected proof policy.
On an unchanged cache hit the retained receipt identifies the earlier checked
bytes and their original timings, not a new kernel execution. Cold runs retain
periodic installation and full recheck evidence. The model lane starts with a fresh
build tree, and the RTL lane regenerates its vectors for each crosscheck.

The model and RTL lanes each restore a private `model/sail_smt_cache` into
their fresh build tree before the sweep or bundle comparison. The memo maps
obligation digests to solver verdicts. The model lane separately restores
`model/sail_smt_cache_properties` for property tests or seeds it from the build
memo on a miss. Each memo has one writer, as in a new local lane.
[Local seeding](../vos/cli/model.py)

The v2 caches include a sidecar hashing each memo and the solver executable.
Restore keys bind the runner image, architecture, Sail, Z3 and the Sail
snapshot. A fallback can supply an older model's memo within that identity.
The consumer verifies the sidecar before use. Only main's model lane saves
memos, after a passing sweep and a cache miss, under keys also binding the
model's Sail sources. Cold runs look up keys without fetching memos, so Sail
re-discharges every obligation. The reporter records `restored` if it restored
either memo, or `cold` otherwise, in `results.json` and the summary. Sail
reuses valid cached verdicts.

The boot campaigns' shared snapshot workflow restores the Sail installation
and paired Sail memo read-only under these same keys and path lists. Its
recipe identity selects `--toolchain sail`. A cache miss takes
the same verified installation and emission route with fresh inputs.
[The guest report tests](../tests/test_guest_report.py) keep the workflows'
keys, fallbacks, paths and identity computations in agreement.

The model lane restores `CCACHE_DIR` without its scratch `tmp`. Build trees
stay fresh. ccache keys objects on preprocessed source, full command line
and compiler size and modification time. The configuration uses fixed
checkout and build paths, with no sloppiness or base directory. Bootstrap
leaves the runner's Clang in place.
[Compiler configuration](../vos/env.py)

The cache key binds OS, architecture, image version, toolchain recipe and
`model/**`. A fallback within the same image and recipe can reuse objects
whose compile inputs match. Cold runs look up keys without restoring objects
and compile every unit. RTL compiles different sources and uses no model
ccache entries.

The model lane zeroes statistics and records the start time before the sweep.
Afterward it logs hits and misses and evicts entries older than the start time.
A hit renews an entry, so the save contains only objects used by this build.
Only main saves, after a key miss, passing sweep and successful trim. Failures
in cache bookkeeping skip the save without changing the sweep verdict.
[Guest report controls](../tests/test_guest_report.py)

Each command runs under GNU time, whose figures in its retained log end with
`maxrss_kb`: the peak resident memory of the command's largest single process. The
reading comparison's log holds the comparison alone, so its figures stand beside it in
`proof-reading-compare.time`. For
the proof gate this measures the kernel recheck against the planning budget in
[vos/proofenv.py](../vos/proofenv.py)'s `proof_jobs`, beside the usable CPU count and
`MemAvailable` reading the gate's log states for each automatic worker limit.

## Inputs and execution

The checked-out revision owns the Sail and Rocq package snapshots, solver and
Verilator pins, Python lockfile, generated model bundle and gate commands. Bootstrap
starts from a supported Ubuntu runner with Python and uv installed and initializes
its own opam root without borrowing the developer's switches. Install only the
toolchains consumed by this pipeline. QuickChick's switch is built and checked only on
the [instrument switch route](#instrument-switch-route). The
[Wasm oracle workflow](../wasm-oracle/README.md#hosted-oracle-qualification)
compares CertiRocq consumers and both Wasm engines on Linux. The private
[contained compiler comparison](../wasm-oracle/README.md#the-purecap-counterpart-ipc_oraclec-m12f)
requires a [full model snapshot](#hosted-model-snapshots). Imported-core
elaboration remains a separate loop.

Builds, toolchains and logs use explicit native Linux directories outside the source
checkout. Local Windows runs keep them in their assigned guest lane. Bootstrap must
support a normal Linux user, state its distribution prerequisites, verify downloaded
tool archives and preserve the package versions requested by the snapshots.

The pipeline runs the existing commands. In the model lane:

- `python3 tools/run.py evidence --no-proofs` builds and tests the model, runs the
  reference, profile, differential-corpus and device-tree checks, and records the
  proof gate as excluded. The full corpus command also runs the architectural
  block-image persistence campaign: separate emulator processes write and reopen
  a backing image, with complete-medium comparisons and refusal controls. Its
  failure fails the corpus member. The manifest's trace tally stays separate
  from this generated multi-process campaign.

In the rtl lane:

- `python3 tools/run.py model bundle --check` compares the emitted model bundle.
- `python3 tools/run.py rtl lint` checks the standalone authored and generated RTL.
- `python3 tools/run.py rtl widthcheck` builds the scalar-width testbench from the
  tracked `rtl/` packages and checks the frozen transport widths and every
  store-rotation bit and lane. It reads no gitlink, so the lane still initializes no
  submodule; the checks that read imported cores stay outside this pipeline.
- `python3 tools/run.py rtl crosscheck` regenerates model vectors and compares RTL
  answers.

In the proofs lane:

- `python3 tools/run.py proofs` validates native cache candidates and compiles,
  audits and kernel-checks proofs whose evidence cannot be reused. With no valid
  candidates it checks every proof. Cold runs add `--fresh` to force all work.
- In a run given a `reading_base`, once the proof gate has passed,
  [`python3 tools/run.py proof-reading`](../vos/cli/proof_reading.py) `record` reads
  the gate's compile, `record --sources` compiles and reads the base's `proofs/`,
  which `git archive` extracts from that commit into the runner's temporary
  directory, and `compare` compares the base's reading with the gate's. All three run
  in the gate's explicit environment. The step passes once both readings are recorded
  and compared, whatever differences the comparison names: it logs every one, its
  summary line states their count, and it then prints both readings' SHA-256 to its
  log and the summary, which outlast the artifact. A refused reading, a comparison
  that refuses its readings rather than comparing them, and a base whose sources
  cannot be extracted each fail it. Both readings, as `proof-reading-base.json` and
  `proof-reading-candidate.json`, their console logs and the comparison's log,
  `proof-reading-compare.log`, stay in the lane's artifact. A reading accepts no proof.

Retain each required command's exit status. Set step limits that leave room
within the job deadline for diagnostics, uploads and the other steps.
After bootstrap succeeds, independent checks can run despite another failure.
The evidence command owns its internal concurrency and freshness checks.

The build manifest binds the working model bytes independently of proof receipt
publication. Bundle comparison maps only absolute library hash keys from the
selected private switch to the tracked locations. Changed library digests or
model contents fail the comparison. Cold and warm runs must also work on cache
misses.

## Acceptance and handoff

Acceptance requires a cold installation in an isolated Linux environment, followed
by the real commands above, with the tested source revision, platform, tool versions,
durations and results retained. A fixture-only test does not establish that the
upstream packages install or that a hosted runner has sufficient resources. A local
clean toolchain run and a GitHub-hosted run are recorded as distinct evidence.
Proof-cache acceptance additionally needs a successful hosted cold run and an
ordinary run on the same revision that reports actual native reuse. Retain both
run identifiers and timings; installation-cache hits alone do not establish that
proof caching works. Existing proof-cache regressions cover changed sources,
objects, dependencies, toolchain context and failed runs.

Focused tests must cover installation planning and failure propagation, including
unavailable dependencies and corrupt downloads where the installer owns download
verification. Host CI analyzes this workflow with the others, as the tools guide's
[workflow analysis](../README.md#workflow-analysis) describes. Use the repository's
[validation handoff](../../AGENTS.md#tool-execution-and-validation) for the settled
revision. Select `cold: true` when proof freshness or cold installation is required.
Dispatch alone does not establish proof correctness, cold installation or cache
qualification.

Failure reporting and artifact upload run after failed checks without turning a
failed or skipped required command into success. Preserve textual logs, structured
evidence, the generated proof receipt and source/tool identities. Upload no compiled
emulators, opam switches, third-party source trees or executable caches as evidence.
Read and record the selected licenses of newly consumed actions and tools in
[THIRD-PARTY.md](../../THIRD-PARTY.md).

The bootstrap lane owns unattended installation and any necessary environment
portability fixes; the workflow lane owns orchestration and diagnostics. Independent
review checks their joined behavior and hidden machine assumptions. The integrator
owns shared documentation, license records, merging and final validation. The
[worktree and check procedures](../README.md#worktree-isolation-during-fan-out)
apply to every lane.

## Hosted model snapshots

[model-snapshot.yml](../../.github/workflows/model-snapshot.yml) is a manual
build route for acceptance checks that run beside a contained compiler. Dispatch
it on `main`, with a full `revision` already on `main` and the consuming machine's
`architecture` (`arm64` or `x64`). It performs a cold Sail bootstrap and the normal
model build, including the full CTest suite, on GitHub Actions. It runs neither
the contained compiler nor the complete Guest CI lanes.

The [boot signature](../../firmware/crypto/README.md#hosted-target-campaign)
and [boot chain](../../docs/implementation/contracts/boot-handoff.md#914-hosted-execution)
workflows call the same build once after readiness. The producer verifies
the requested checkout and its staged inputs, uses the warm target setup,
runs full CTest and publishes the archive SHA-256 as a job output.
Each execution runner checks its own staging and invokes the dispatching
revision's [snapshot verifier](boot_snapshot.py#restore). It checks the archive
against that output before unpacking, then checks the run, revision, architecture,
file inventory, complete model inputs, simulator, build receipt, log and local
shared library hashes. The [join](boot_snapshot.py#check_shard) checks every
shard's archive identity and recorded simulator and receipt hashes before
the requested checkout composes the campaign. Rerun all consumers when a
replacement build changes the digest.

Set `compare_bulk_dump` to [build a second full simulator](sail_runtime_model.py#compare)
with the pinned bulk runtime in an isolated build directory. Both builds must
pass the same CTest suite. The comparison checks reader symbols, schema,
ISA string, device tree and normalized traces for `base-integer` and
`base-memory`. It compares the length and SHA-256 of each complete memory
region streamed through named pipes. The `model-bulk` artifact carries the
comparison and logs. The packaged simulator always uses the locked scalar
reader.

Set `compare_no_gdb` to run an optional [debugger comparison](model_debugger_comparison.py)
after packaging. It builds the focused simulator target once per mode in
fresh directories, first with the debugger and then without. Both use the
verified offline inputs, the same worker count and disabled Sail emission
and compiler caches. The comparison revalidates each receipt, checks the
Asio and debugger inputs and requires the same profile, toolchain, schema and
remaining build options. Both executables must match the packaged simulator's
ISA string, device tree and normalized commit traces for `base-integer` and
`base-memory` in the [corpus](../../corpus/manifest.json). The default must
emit RV64 debugger XML. The other build must refuse debugger options. The
separate `model-debugger` artifact contains receipts, logs, output hashes,
executable sizes and configure and target build times. A single pair describes
that run only. Neither focused executable enters the snapshot.

The snapshot archive `model-snapshot.tar.gz` contains the emulator, its original
`model-build.json` and `model-build.log`, source/run identity, file hashes,
dynamic-library inventory and applicable notices. It includes the selected
model/CHERI, dependency and Sail-runtime notices, and the prominent GMP-use notice
with LGPL-3/GPL-3 texts, glibc's use notice and LGPL-2.1 text, and GCC runtime
copyrights with their linking exception and GPL-3 text. `system-libraries.json`
binds each resolved shared library to its hash, installed package/version and
notice hash. Packaging requires the reviewed dynamic system libraries and refuses
an additional dependency; no system library or compiler binary accompanies the
emulator. Recipients can substitute compatible modified libraries through those
dynamic interfaces.

Download the artifact from the successful run named for the exact revision and
architecture, verify `snapshot.json`'s file hashes, and unpack it in the assigned
native build lane. Consumers still validate the model receipt, executable, log
and complete model-source roster against their checkout. A snapshot from another
revision is usable only where those required source bytes match; its original
identity is never relabelled. The
[complete-vector compiler comparison](../wasm-oracle/README.md#the-purecap-counterpart-ipc_oraclec-m12f)
can then run locally without a local full-suite run. This standalone route may be
read to obtain its artifact; the separate Guest CI handoff still finishes without
polling or waiting for Guest CI.

## OpenSSL oracle refresh

[openssl-qualification.yml](../../.github/workflows/openssl-qualification.yml)
runs the full independent comparisons required when the source-bound OpenSSL
oracle changes. Dispatch it on `main` with a full `revision` already on `main`.
Select `source: candidate` for 3.5.10. The default `qualified` selection
replays 3.5.9. [Source and license readings](../../THIRD-PARTY.md#post-quantum-validation-inputs)
Every job cold-installs the locked Rocq toolchain and uses
[bootstrap_openssl.py](bootstrap_openssl.py) to build the exact checksummed
OpenSSL release in a private prefix. Consumers verify its source license,
build manifest, executable, configuration and actually loaded libraries.
The system OpenSSL installation is not replaced.

The three jobs run the full boot-signature population with Gallina comparison,
the complete ML-KEM reference vectors followed by all 225 independent
comparisons, and the complete ML-DSA reference vectors followed by its three-seed
exact, cross-verification and refusal comparisons. Debugging limits are absent.
Receipts retain their original source and run identities; an incomplete or failed
campaign supplies no qualification. Artifacts contain receipts, notices and logs,
without downloaded source, compiled objects, libraries, executables or test keys.

These campaigns are acceptance outside Host CI and Guest CI. Read their results
and retain the successful receipts before adopting a refreshed oracle. The
separate Guest CI handoff still finishes without waiting for Guest CI.

The [complete hosted OpenSSL qualification](../../docs/implementation/retained-evidence/dependencies-20261019/openssl-hosted/manifest.json),
SHA256 `bbcb9b4ee5a315b2e48335e0038d6a10f23cf94a1609d34976b2f2bb71d8d206`,
retains all three successful jobs from the [refresh run](https://github.com/symbiogenesis/FreeHold/actions/runs/39358955434).
The [boot campaign](https://github.com/symbiogenesis/FreeHold/actions/runs/39358955434/job/118420322852)
records 184 passing checks with Gallina comparison.
[ML-KEM](https://github.com/symbiogenesis/FreeHold/actions/runs/39358955434/job/118420323048)
records 154 unrestricted reference checks and 225 independent comparisons.
[ML-DSA](https://github.com/symbiogenesis/FreeHold/actions/runs/39358955434/job/118420323036)
records 160 official and 26 authored reference cases, followed by twelve
passing comparisons for each of three independent seeds. Each receipt preserves
its applicable exclusions, tested revision and source/build identities. The
bundle also retains the source-match verification, private-build manifests,
source license and compressed build and campaign logs. These host comparisons
qualify the refreshed external oracle; target and refinement joins remain open.

## Instrument switch route

[instrument-switches.yml](../../.github/workflows/instrument-switches.yml) builds and
checks QuickChick's switch on GitHub-hosted runners. QuickChick switch builds, checks and lock exports use
this route exclusively. The local provisioner only reports QuickChick's status.
Each hosted run builds or imports the switch into a fresh opam root with a fresh
opam download cache. The instrument and Sail support qualification routes
materialize the [reviewed repository snapshots](../vos/opam_client.py#FROZEN_REPOSITORIES)
from authenticated archives. Each verifies opam's local URLs, revision stamps
and package definitions and discards cached solver state before switch creation.
The instrument receipt records the repository and archive identities.
The job can restore the uv download cache created by Guest CI.
The [local switch installation instructions](../opam/README.md#local-switch-installation)
cover CertiRocq and the other separately installed switches.

The [combined workflow](#combined-dependency-qualification) calls this same
route for a fresh recipe build, independent import and full seeded sample.
Its final job runs the [closing evidence checks](../vos/cli/instrument_ci.py#closing_evidence)
on the downloaded artifacts. Use `run.py instrument-ci read` for standalone
instrument runs.

**Dispatch and plan.** `run.py instrument-ci dispatch` sends one dispatch with the
inputs `revision`, `base_revision`, `build` (`install` or `recipe`), `sample` (a whole
number from 1 to 20, default 20) and `title`, at a `--ref` that defaults to `main`.
The hosted plan validates those inputs. The dispatcher puts a nonce in the run title
and records its intent under `out/instrument-ci/dispatches/` before sending the POST.
`--resume NONCE` uses the [workflow runs API](https://docs.github.com/en/rest/actions/workflow-runs#list-workflow-runs-for-a-workflow)
to search from one minute before the recorded request. It checks the workflow
path, timestamp and title nonce across the returned pages. Recovery requires
one matching run and a complete search within the pagination limit.

The optional `dispatch --revision-from HEAD` convenience resolves a local Git ref
to a full lowercase commit SHA, displays it and journals the exact value sent.
`--revision` keeps literal inputs for hosted refusal qualification; `--resume`
recovers the existing journal without posting. These selectors are mutually exclusive.
[The plan job](instrument_route.py) retains every hosted input and ancestry check.

The plan job runs
[instrument_route.py](instrument_route.py) from the dispatching commit before any
requested revision is checked out and uploads `plan.json`, each check's verdict and
reason, under `always()`. It refuses a plan whose checkout is not the dispatching
commit; a ref other than `main`; an empty `revision`, or one that is not a full
lowercase commit on `main`; a `base_revision` that is not a full lowercase commit, or
not a proper ancestor of `revision`; a `sample` outside 1 to 20 or written with a sign
or a leading zero; a `build` other than `install` or `recipe`; a revision whose
quickchick.py declares no `RECIPE` where `build` is `recipe`, or no `INSTALL` where it
is `install`; and a `base_revision` whose quickchick.py declares no `INSTALL`, each
declaration a non-empty tuple or list of steps, read from that revision's source
without running it. A refused plan starts no later job. Inputs reach a step only
through its environment, and later jobs read only the values the plan validated.

**Jobs.** Every job runs the route's own files ([instrument-switches.yml](../../.github/workflows/instrument-switches.yml),
[bootstrap_instrument.py](bootstrap_instrument.py), `instrument_route.py`, and
[vos/opam_client.py](../vos/opam_client.py)) from the dispatching commit's checkout,
takes only the owner declarations, instruments, harnesses, and `proofs/` from its target
revision, and verifies that each checkout is on `main` before executing code.
`bootstrap_instrument.py` installs distribution prerequisites (`PACKAGES`), the reviewed
opam client, and a fresh private opam root, then builds the switch (`quickchick.RECIPE`
into `gallina.QUICKCHICK_RECIPE_SWITCH` when `build=recipe`, `quickchick.INSTALL` into
`gallina.QUICKCHICK_SWITCH` when `build=install`, and `INSTALL` on the base side).
Checks against a `RECIPE` switch pass `--recipe`. The
[candidate recipe](../opam/README.md#rocq-dependency-refresh) requires the
published QuickChick release in its own switch. Default checks require the
released packages in the imported production lock. Both switches must be
free of source pins.

Both build modes exercise
[ReleaseExtraction.v](../quickchick/ReleaseExtraction.v). The probe requires
output from a universe-polymorphic Simple IO application and a passing
QuickChick check of subtraction, integer conversions and large-range draws.
Properties and seeded mutation runs retain the fixed seed in
[Properties.v](../quickchick/Properties.v) and use the release's extraction of `Nat.sub`.

- **Build job:** Builds the candidate switch, runs `quickchick check` and
  `quickchick properties`, and exports the switch (uploading the export only if all checks
  pass).
- **Import job:** On a separate runner, verifies the build job's export SHA-256, imports it
  into a fresh root using [the lock guide's](../opam/README.md) create-and-import form,
  runs `quickchick check`, and verifies the exit code, installed package closure, and
  absence of source pins. For released packages, the importer restores the compiler
  invariant from the recipe with `opam switch set-invariant --no-action`, leaving
  the imported packages unchanged. The import check requires a byte-identical
  re-export. Historical pinned recipes record byte differences as observations.
- **Seed jobs (when `base_revision` is supplied):** One base run and two candidate runs
  each build their switch in a fresh root, list the sampled population with `seed list`,
  and run `seed coq --quickchick --sample N` over `seed`'s default subject. The route
  parses [seed's `Journal`](../vos/seeded.py) (ignoring `-- ` note lines) and requires the
  closing line to account for every sampled mutant (`decided` plus `undecided`, where
  per-file compile timeouts are journaled as `undecided`). `--jobs` defaults to `1` until
  sized from the build job's `quickchick properties` peak memory; if a seed run reaches
  its time limit, a follow-up dispatch adjusts `--jobs` or runner sizing rather than
  lowering the sample so the sample stays 20.
- **Join job:** Runs when the plan job passed and the workflow was not canceled. It
  validates one artifact per executed job against `plan.json` and the job receipts, then
  writes `report.json` and a job summary listing each step's verdict, every sampled
  mutant's verdict across the seed runs, any mutant whose verdict differs between runs or
  is neither `killed`, `survived`, `stillborn`, nor `unseeded` (including `undecided`),
  and any opam-client or runner-image differences across sides.

**Receipts and limits.** Each job receipt binds its effective inputs, side, revisions,
dispatching commit, `GITHUB_RUN_ATTEMPT`, built recipe/switch, installed closure and pin
URLs/commits, runner image, `uname -m`, opam client version, free disk before and after,
and per-step timeouts, exit codes, GNU `time` figures, and memory-sampler peaks. Steps run
under `timeout --kill-after` using the limits declared in `instrument_route.py` (derived
from Q38f's 4,402 s import and Q38e's 378 s property run, with a 15-minute
staging-and-upload margin per job and the `seed` job bounded by GitHub's 360-minute
hosted maximum less a 5-minute margin). A
background sampler logs peak single-process RSS, process-tree RSS, free disk, and load
average every minute; `report.json`, the job summary, and `instrument-ci read` report the
larger of GNU `time`'s `maxrss_kb` and the sampler's single-process peak alongside both
raw figures and the tree total. Any step that hits its timeout, exhausts disk or memory
(via free-disk readings, `No space left on device`, or kernel OOM records), or exits with
`TimeoutExpired` is recorded as `undecided` rather than `failed`.

**Staging.** Each job's staging and upload steps run under `always()` using the
dispatching commit's `instrument_route.py` (which imports only the standard library,
`vos.receipts`, and `vos.env`, and never executes code from a refused target revision).
Staging copies only regular files on the allowlist of `.json`, `.log`, `.txt`, `.lock`
and `.journal` files, excluding any file that holds more than 64 MiB, would take the
artifact past 256 MiB, or carries Wasm/ELF magic or NUL bytes so no switches, build
trees, `.vo` objects, binaries, or caches are uploaded.
Artifacts are named by job and revision and retained for 30 days.

**Reading.** `run.py instrument-ci read --run ID` downloads and safely extracts artifacts
under `out/instrument-ci/<run id>/` (enforcing the allowlist and refusing artifacts of
more than 256 MiB),
re-verifies job receipts against `report.json`, and prints the run verdict, URL, tested
revisions, runner images, and step durations/peaks. It also checks whether route inputs
changed between the candidate's `source_revision`, the dispatching commit, and (when
`--closing` and `--closing-path` are given) the closing commit, refusing runs that did not
pass, lack a build export, compared a base in a run whose sample is not 20, or modified
unexpected route inputs. Route inputs comprise the
workflow, `bootstrap_instrument.py`, `instrument_route.py`, `opam_client.py`, `gallina.py`,
`quickchick.py`, `seed.py`, `provision.py`, `env.py`, `proofs.py`, `seeded.py`,
`mutate.py` (and their transitive `vos` imports), `tools/run.py`, `tools/pyproject.toml`,
`tools/uv.lock`, `tools/quickchick/`, `tools/opam/quickchick.lock`, and `proofs/`.

**Landing.** QuickChick's lock is tracked only in its owning item's closing landing,
from a passing run's artifact, its SHA-256 equal to the artifact's. That landing copies
`report.json` and any failing step's text log, at their `out/instrument-ci/` paths,
under `docs/implementation/retained-evidence/`, each cited with its SHA-256.

For the [release candidate](../opam/README.md#rocq-dependency-refresh), select
`build=recipe`, `sample=20` and a `base_revision` on main whose QuickChick lock
matches the candidate's qualified lock. The base runs `INSTALL`. The build,
import and both candidate seed jobs must use the same unpinned package versions.
The reader checks the uploaded re-export against the build's export digest.
The [closing checks](../vos/cli/instrument_ci.py#_release_refusals) require
all three seed journals to account for the full sample with matching verdicts.
An undecided case or a difference needs review before adoption. A run without a
base can still diagnose the build, extraction, properties and import.

## Sail runtime qualification

The default `runtime` check in [Sail and model checks](#workflow-boundaries)
measures an upstream Sail runtime candidate. The combined dependency workflow
always requests the pinned runtime. The
[driver](sail_runtime_qualification.py) verifies SHA-256 before extracting
the [locked release](../sail-source.json), the upstream base and the pinned
[Sail #1789 candidate](https://github.com/rems-project/sail/pull/1789).

For a separate patch experiment supply all three optional inputs together.
`candidate_revision` labels the local commit. `patch_sha256` binds the binary
Git diff from the driver's `BASE` commit. `patch_gzip_base64` carries that diff
compressed with gzip and encoded as base64. The patch must change exactly
`lib/rts.c`, `lib/rts.h` and the two `test/oneoff/rts_memory/` test files.
Patch evidence applies only to the supplied bytes.

The upstream regressions use GCC, Clang and ASan/UBSan. Runtime measurements
compare the upstream base and candidate on buffer transfers, the existing
scalar RAM reader and raw loading of an 8 MiB image. The separate
[emulator dump comparison](sail-dump/CMakeLists.txt) builds the
[actual dump helper](../../model/c_emulator/memory_dump.h) and its
[controls](../../model/test/unit_tests/memory_dump.cpp) against the locked
release and the candidate. Only the candidate comparison targets opt into
bulk reads. The driver checks the reader references in both compiled objects.
The controls cover sparse holes, populated blocks, chunk boundaries, empty
ranges, partial tails and output failures.

The timed dump includes file writes and flushing. Every output must match
independently generated bytes through the sparse region and final partial
chunk. Setup and validation stay outside timers. One warmup is discarded,
seven paired samples alternate process order on one runner, and summaries
report median, minimum, maximum and ratio. The artifact retains the source
archives, any patch, harness and binary identities, commands, compiler and CPU
details, raw samples and output hashes. These results apply only to the measured
operations. The [full simulator comparison](#hosted-model-snapshots) separately
checks the pinned runtime against the production model and preserves the
locked runtime and scalar reader in the snapshot.
