# The Tools

From the checkout root, run `python tools/run.py help` on Windows or
`python3 tools/run.py help` on Linux, including WSL. Use `<command> --help`
for options. On Windows the dispatcher announces guest commands and runs
them in WSL. A bare `run.py` starts the combined host gate, reserved for CI.

[Setup and examples](#running-them) · [Command reference](#command-reference) · [Create a worktree](#worktree-isolation-during-fan-out) · [Local checks](#check-scheduling-during-fan-out) · [Integration and recovery](fanout.md#usage)

## Python environment

The bootstrap checks the exact Python release used by hosts, guests, CI and
standalone scripts before uv launches the locked environment.
[Python version in `requires-python`](pyproject.toml) · [Shared toolchain rule](../AGENTS.md#tool-execution-and-validation)

Use lazy annotations and guard cross-module type-only imports with
`TYPE_CHECKING`. Avoid runtime evaluation and `from __future__ import annotations`.
Size jobs to the process CPU allocation with `os.process_cpu_count()`.
[Job sizing](vos/proofenv.py)

## One entry point, and the commands under it

### Hosted workflows

Host CI runs on Windows and Ubuntu, without initialized submodules, for pushes
and pull requests to `main` and for dispatches from `main`. A dispatch can pin
a full lowercase commit SHA on `main` with `revision`. An empty input selects
the dispatched `main` commit. The planning job checks the revision before
selecting the hosted jobs. [Host workflow](../.github/workflows/host-gates.yml)

- [Guest CI](ci/README.md) runs the model, RTL and proof lanes.
  [Preparation and failure controls](ci/failure-prevention.md)
- [Boot signature checks](../.github/workflows/boot-crypto-target.yml) run the
  [M7.1f campaign](../firmware/crypto/README.md#hosted-target-campaign).
- [Boot-chain checks](../.github/workflows/boot-chain-target.yml) run the
  [M3.5b campaign](../docs/implementation/contracts/boot-handoff.md#914-hosted-execution)
  from staged inputs.
- The [instrument workflow](../.github/workflows/instrument-switches.yml) builds
  and checks QuickChick on [manual dispatch](ci/README.md#instrument-switch-route).
  Follow [local installation](opam/README.md#local-switch-installation) for other switches.

**Host CI reports per-member verdicts.** The workflow passes a path outside the
checkout to `--summary`, which writes JSON there. After a gate completes, CI
renders a summary table and annotates interrupted and failing members separately.
Cancellations and refused dispatches skip reporting. A failed summary write
produces a finding and changes the exit code.

Each member reports wall time since launch in its log, JSON `elapsed_seconds`
and CI summary. Concurrent durations overlap. [Timing units](vos/timings.py)

- Behavioral tests record cases and seconds per module. Checkpoints capture
  queued, running and completed modules, retaining failures as they arrive.
  Final reports and timings follow discovery order.
- The selftest records phases and individual cases.
- The checker times imports, corpus/register/artifact loading, rule groups, the
  generated group's batched staged-blob read and individual artifacts. It also
  reports `cpu_seconds` and, outside Windows, `child_cpu_seconds` for waited-for children.

Selftest and checker units record `start` relative to the member clock and `at`
in epoch seconds. The member report omits overlapping unit durations. CI names
the slowest units and logs the CPU count and model, then all units as JSON lines
by member, slowest first, in a collapsed group with workflow commands disabled.

Members use unbuffered output. A timeout fails the gate without a member verdict
and retains stdout, stderr and the last readable timing snapshot. Selftest
checkpoints completed phases and cases atomically and times running spans as of
that snapshot. Failed diagnostic writes preserve the prior snapshot and verdict.
Successful records list only completed units in deterministic order.

For a same-runner checker comparison, dispatch
[guardrail-performance](../.github/workflows/guardrail-performance.yml) on
`main` with `suite: checker`. Set `performance_base` to the full commit SHA of
a proper ancestor of `revision`. The [comparison controller](ci/archive_scan_benchmark.py)
requires clean, identical diagnostics and decisions. The checker artifact's
`checker.json` records revisions, interpreter, group timings and process durations.
[Comparison and profiling options](performance.md#october-30-guardrail-algorithms)

New commits cancel older runs of the same pull request. Main pushes cancel only
redundant runs of the same event SHA. Each dispatch has its own group.
The matrix fixes runner images and partitions by OS.
Each mutation case and sorted behavioral module has one shard by position.
Modules with `INDEPENDENT_CASES = True` retain their positions but distribute
their deterministic, isolated cases across shards by stride. [Host matrix](../.github/workflows/host-gates.yml)

Each mutation uses a fresh checker process in a private sandbox. It runs the
deciding group and its prerequisites (`check.py --only-rule`). After a clean
baseline, a Markdown-only mutation parses changed documents immediately and
reads unchanged documents' block structure on demand. Every document still
undergoes UTF-8 validation. Survivors run the whole checker.

The template compiles checked-hash bytecode outside its index. Children validate the
hashes against their sources and disable cache writes so mutants load changed
code. Each shard checks the immutable baseline while preparing case sandboxes,
then checks registry coverage. A repair-only run builds only its private sandbox.

Each OS has an unpartitioned job for the checker, typecheck, Markdown lint and
repair. Ubuntu also runs [workflow analysis](#workflow-analysis) in that job and
[model hooks](#model-hooks) separately. Members run concurrently in PowerShell or
bash, with shard selection and verdict paths in environment variables.
One `host-gates` verdict requires the scope job and every selected job on both
platforms to pass, and other jobs to be skipped. Before publication, migrate
any external required checks from `host-gates (Ubuntu)` and `host-gates (Windows)`
to `host-gates`. Historical journals still require both names in `HOST_JOBS`.
[Names](vos/fanout_ci.py) · [Workflow test](tests/test_fanout_ci.py)

<a id="workflow-analysis"></a>**Ubuntu's unpartitioned job checks workflows and
local actions** regardless of gate verdict and fails on any finding. The locked,
separate `workflows` environment runs `zizmor` offline, including action SHA pins.
`actionlint` checks workflow syntax, expressions and contexts. It runs pinned
Pyflakes on workflow steps with `shell: python` and pinned ShellCheck on workflow
shell blocks. The standalone ShellCheck pass includes indexed scripts called by
the [Sail setup action](../.github/actions/setup-target-sail/action.yml). Both
installers check their pinned archives before use, and the ShellCheck installer
also checks its executable.
[Workflows environment](pyproject.toml) · [Actionlint runner](ci/actionlint.sh) · [ShellCheck installer](ci/shellcheck.py)

To reproduce in WSL, point `UV_CACHE_DIR`, `UV_PROJECT_ENVIRONMENT` and
`ACTIONLINT_ROOT` under the checkout's `lane_root` from `run.py worktree list --json`.

```console
uv sync --project tools --locked --only-group workflows --no-python-downloads
"$UV_PROJECT_ENVIRONMENT/bin/zizmor" --offline .github
shellcheck_bin="$(python3 tools/ci/shellcheck.py --root "$ACTIONLINT_ROOT" --executable)"
sh tools/ci/actionlint.sh -shellcheck="$shellcheck_bin --severity=warning" -pyflakes="$UV_PROJECT_ENVIRONMENT/bin/pyflakes"
python3 tools/ci/shellcheck.py --root "$ACTIONLINT_ROOT" --tracked
```

Host CI keys uv downloads by manifest and lockfile under its own suffix. Only
unpartitioned jobs save caches on `main` pushes. Other jobs restore them.
Every run rebuilds environments
and gate results. Windows sets `TMP` and `TEMP` to `runner.temp` on the checkout
drive. The public check-run annotations API exposes member timing notices.
[Windows runner drive performance](https://github.com/actions/runner-images/issues/8755)

### Command reference

Commands marked `wsl` or `guest` use the native Linux toolchain. This includes
readers of native outputs such as `proofs status`. The [lane reference](generated/command-lanes.md)
lists operations available on either host and distinguishes help-only support.
[Command table](vos/commands.py) · [Lane tests](tests/test_lanes.py)

| Command | Lane | What it does |
| --- | --- | --- |
| `gate` | host | Runs the [host checks](#checking-the-tools-themselves) in parallel. `--summary PATH` records member verdicts and exit codes as JSON. |
| `check` | host | Compares derived facts with their sources. `--fix` repairs deterministic calculations and generated views. [Direct entry point](check.py) |
| `licensing` | host | Checks SPDX opening marks and explains the [tracked-file rulings](#licensing-checks) with the pinned MarkGuard package. |
| `floor-div` | host | [Constant signed floor-division reference](../docs/implementation/contracts/constant-floor-division.md): plans a known divisor at width 8, 16, 32 or 64, evaluates checked inputs and emits experimental straight-line RV64 arithmetic. Host oracle checks supply no compiler admission or measured target saving. |
| `selftest` | host | Runs mutation testing over the checker, seeding each registered rule with a defect it must report and failing on any surviving or unseeded case. |
| `typecheck` | host | Runs the pinned `ty` (for both `linux` and `win32` targets) and `ruff` checks over all indexed Python sources under `tools/`. |
| `markdown` | host | Checks indexed authored Markdown table syntax with the locked MD055 and MD056 implementation, outside semantic-rule mutation replay. |
| `prepare` | host for `python`; guest for `model` | `python --path FILE` fixes import ordering with the locked Ruff edition; `--check` reports without rewriting. `model --path FILE` runs the pinned model hooks on selected authored files. Repeat `--path` for each file and review the diff. This prepares inputs without builds, shared hooks or acceptance claims. |
| `test` | host | Runs the tools' own behavioral tests, one module per subject under [tests/](tests/). |
| `worktree` | host | [Lists, creates and verifies checkouts](#worktree-isolation-during-fan-out). Use `--json` for the path, branch, revision and guest output directory. |
| `retain` | host | Publishes explicitly mapped files into a new contained retained bundle and prints its hash-bound citation. See [retained evidence](../docs/implementation/retained-evidence/README.md) for the command and controls. It neither stages files nor edits the owning note. |
| `release` | host | Generates and checks a CycloneDX SBOM and release manifest bound to the staged payload and proof artifacts. See [release assembly](#release-assembly-and-dependency-advisories). |
| `dependency-audit` | host | Produces an exact-lock dependency inventory and can query OSV for advisory IDs. See [advisory coverage](#release-assembly-and-dependency-advisories). |
| `fanout` | host | [Integrates local commits](fanout.md#usage), records recommended checks and retires eligible worktrees. Publication and hosted validation stay with the user. |
| `instrument-ci` | host | Dispatches and reads [hosted QuickChick runs](ci/README.md#instrument-switch-route). Use `--resume NONCE` to recover a dispatch without sending another request. |
| `proof-search` | host | Retrieves current local proof examples and named Ltac definitions by query words, body tokens or authored requirement references, with bounded excerpts, source locations and SHA-256 identities. `--json` follows the tracked [JSON Schema](proof-search.schema.json). Results are advisory; the [portable workflow](../docs/assurance/proof-assistance.md) defines bounded tactic reuse, repair and the unchanged fresh proof gate. |
| `rocq-census` | wsl / host help | Runs the [native metadata or census producer](rocq-census/README.md) against an explicit locked switch and copied precompiled inputs in a fresh native lane. Census mode binds native Search requests and emits field classifications and implementation provenance for adapter replay. Hosted exact assumptions, native controls and recursive kernel qualification remain separate acceptance joins. |
| `sail-context` | host | Retrieves compiler-emitted Sail declarations, scattered clauses and recorded incoming references. Checks the bundle's recorded local source hashes before returning bounded context and SHA-256 identities; omitted sources and the freshness boundary remain explicit. `search`, `symbol` and `references` accept `--json` under the tracked [JSON Schema](sail-context.schema.json). The [portable Sail workflow](../docs/assurance/sail-assistance.md) defines repair, validation and upstream adoption decisions. |
| `sail-assist` | guest | `init`, `status`, `typecheck`, `pause`, `resume`, `replan`, `finish` and `recover` manage finite repair journals under the tracked [schema](sail-assist.schema.json). The strict compiler process envelope preserves raw diagnostics, exit status and before/after input identities. Follow the [workflow and recovery contract](../docs/assurance/sail-assistance.md#agent-workflow). Windows launcher notices go to stderr so JSON stdout remains machine-readable. |
| `sail-mcp` | host | Serves the three read-only context operations over local MCP stdio, supporting versions 2026-07-28 and 2025-11-25. Reuses the existing reader and schemas; no network listener, agent SDK or optional native installation. See the [protocol contract](../docs/assurance/sail-assistance.md#optional-standard-protocol-adapter). |
| `sail-lsp` | guest | Explicit `install`, `status`, `serve` and `qualify` for an isolated Sail language server built from the locked compiler's release archive. Qualification includes live dependency refresh, unsaved diagnostics, restart and a strict-batch comparison. The acceptance compiler stays locked; see the [optional integrations](../docs/assurance/sail-assistance.md#optional-native-integrations). |
| `sail-isla` | guest | Explicit `provision` and `qualify` for pinned Isla and isla-testgen execution of curated capability helpers, 32 generated permission cases, baseline replay and killed/survived/build-rejected controls. Scope is finite helper testing, not an RV64 instruction target or universal proof. |
| `sail-modular` | guest | `qualify` derives static libraries from full generated C++ through libclang AST ranges, preserves method bodies and one shared-state owner, and compares clean baseline/partitioned builds on the same suite and corpus. Source, flags, binaries and header dependencies bind reuse; outputs remain in the native lane. See the [paper adaptation](../docs/assurance/sail-assistance.md#the-modular-sail-paper). |
| `coread` | host | Prints a register entry alongside its cited prose and records the co-read blessing required by K-61. |
| `view` | host | Generates a combined reading view of `spec.md` and `requirements-register.md` outside the corpus, rendering each register entry beneath its prose bookmark. |
| `compute-audit` | host | Compares the authored compute feature map with the core API command inventory derived from the hash-checked OpenCL registry snapshot. Missing, unknown or duplicate command coverage refuses the audit. The snapshot is supplied explicitly; this source-coverage check establishes no implementation or standards conformance. |
| `math-evidence` | host | Validates the [research evidence manifest](../docs/background/math-evidence.json), emits/checks its generated decision view and reports finite reference-composer dictionary shapes. Metadata validation supplies no theorem, production workload or target performance verdict. |
| `matrix-identity` | host | Replays [the pinned finite rank-48 identity](../docs/background/rank48-replay.md) from supplied external inputs or an explicit hash-checked temporary fetch. `check-report` checks receipt provenance without rerunning the inputs; no FP32, target or Rocq acceptance is implied. |
| `blast` | host | Reports which definitions, downstream seams and linking theorems are affected by changing a field of the apex statement. |
| `revocation` | host | Qualifies bounded revocation completion and reuse cases against an explicit holder inventory and schedule. The assessment supplies no runtime implementation or universal temporal-safety theorem. |
| `capability-reachability` | host | `COMPOSITION SNAPSHOT` reports observed authority and shortest excess witnesses from a [bounded synthetic snapshot](../docs/assurance/proof-reuse/hardware.md#capability-reachability-from-a-development-snapshot). `--range START END` lists holders and `--after COMPOSITION SNAPSHOT` compares two stops, including [individual slots](../docs/assurance/proof-reuse/hardware.md#checking-individual-slots) for version 2 rosters. `--retirement` follows [two kernel registers across retirement](../docs/assurance/proof-reuse/hardware.md#old-and-fresh-grants-in-the-signed-replay). `--copy` checks the [retained copy calls](../docs/assurance/proof-reuse/hardware.md#authority-and-effects-of-the-private-copy-calls). |
| `inference-admission` | host | [The decoded-shape host reference](inference-admission/README.md) joins finite expert residency, uniform declared work and exact symbolic grant arithmetic. Its input-bound report distinguishes session opening from checked routing and preserves declared resources. Physical supply, target timing and wire-parser correspondence remain open. |
| `resident-reads` | host | [The finite resident-read reference](resident-reads/README.md) exercises two-holder immutable windows, current authority and authentication, bounded modeled retirement and abstract write classification. Its executed Python controls supply no compiled-control, target or proof qualification. |
| `allocation-churn` | host | Analyzes captured teardown rates, attributed swept bytes, quarantine peaks and per-period background service under the [roster measurement contract](../docs/implementation/contracts/roster-measurement.md). `CAPTURE --expected-identity EXPECTED --json` binds the input bytes; the composed-roster measurement remains open. |
| `ring-measurement` | host | Analyzes captured queue high water, batches, notifications and per-operation charges against the existing ring declaration under the [roster measurement contract](../docs/implementation/contracts/roster-measurement.md). `CAPTURE --expected-identity EXPECTED --json` reports finite observations in explicit units, with target acceptance open. |
| `boot` | wsl; `roster`, `prepare-fixed-fixture` on either lane | M7.1's harness under the [roster and boot-recipe contract](../docs/implementation/contracts/boot-roster.md). `roster` reports missing executable members; `compose RECIPE` assembles and places members in a checked image; `run RECIPE` revalidates and observes it against the recorded image, console, event and trace digests. `prepare-fixed-fixture` constructs one pair of declared fixture packages and two translated layouts under `out/`; `run-fixed RECIPE` observes an existing fixed-package ELF after read-only store, layout, entry and HTIF validation, without invoking a producer. Both run paths refuse process, timeout and digest failures. Fixture and fixed-package observations supply no accepted real-roster identity or production admission. |
| `composer` | wsl; `package-store`, `compose-fixed`, `check-fixed`, `compose`, `routes`, `fixture`, `compare`, `project`, `check-project`, `promote`, `build-record`, `check-build-record`, `bind-staged-boot-chain` on either lane | [The composer](composer/README.md) stores fixed native artifacts and composes their exact bytes with `package-store` and `compose-fixed`; `check-fixed` validates an existing image against its stored objects, placement, selected entry and declared HTIF export without rebuilding or writing it. It also emits descriptor-only graphs and source-bound production composition projections. [Review routes](composer/README.md#review-and-compare-routes) to compare effective handlers and their bounds. `project` emits the immutable manifest, graph input, recipe members and admission skeleton; `check-project` regenerates their bytes; `build-record` binds published projections and produced artifacts, checking the graph's read-only physical ELF placement; `check-build-record` revalidates those bindings; `promote` refuses incomplete production inputs; `bind-staged-boot-chain` checks retained boot products into an explicitly historical candidate without final target acceptance. `prove` compiles finite Gallina comparisons in the native lane. Native checker/transaction joins and production admission remain open. |
| `admission` | wsl; `record`, `emit-reference`, `production-record`, `check-production-record` on either lane | [The offline checker](admission/README.md). `record` binds a metadata-only reference decision to exact image, graph, roster and request bytes; `emit-reference` writes the generated Gallina comparison. `production-record` joins the production request, build record and declared derivation sources into an image-bound refusal record; `check-production-record` replays it. Missing checked derivations and the production checker keep the generation refused. `compare` compiles the reference comparison in the locked native prover. Reference acceptance never supplies real checked derivations or production admission. |
| `supervisor` | wsl | [The bounded supervisor C](../components/supervisor/README.md). `check` revalidates and consumes the generated production manifest, compares generated C decisions with the Gallina reference in the locked native prover and exercises current-epoch grants, bounded effect sequencing and refusal prefixes. Generated-manifest target integration and full-roster boot/fault order remain open. |
| `boot-crypto` | wsl; `verify`, `join` on either lane | [The boot signature verifiers](../firmware/crypto/README.md). `run` compares bounded C with pinned standard vectors and an independent executable oracle; `--gallina` also compares the ML-DSA reference and SHAKE256. `target` executes the signature interfaces on the scalar RoT profile through the contained compiler or its [staged streams](../firmware/crypto/README.md#staged-target-streams), retaining exact inputs and verdicts. `stage` writes or checks those streams, `boot-crypto verify` holds them to their manifest and sources, and `boot-crypto join` composes interface receipts into one campaign. Firmware composition has a separate predicate. |
| `copy-service` | wsl; `prepare-package` on either lane | [The bounded copy-service C](../components/copy-service/README.md). `prepare-package --output DIRECTORY` prepares a standalone source recipe. Add `--check` to replay an existing snapshot. `check-package-syntax --prepared DIRECTORY` checks the replayed source with a strict native C compiler and reports the source and compiler identities. `check` compares generated C decisions with the Gallina reference in the locked native prover. `target` compiles the same scalar stages, executes the reference rows and actual fenced ring operations, and detects altered-reference/lost-publication controls. `notification` joins publication to actual interrupt-file stores and ordinary pending loads. Both target commands require `--ccomp`, optional `--ccomp-arg`, `--simulator` and `--build-receipt`; `target` accepts `--reference` for the existing comparison. Reports preserve the limits: full C/ISA refinement, ownership closure and composed boot remain open. |
| `holdfast-interfaces` | host | [Export or compare a HoldFast package](#offline-holdfast-interface-export) from local declarations. |
| `holdfast-pin` | host / wsl | [Review, replay and update the HoldFast pin](#holdfast-development-clients). See the [lane reference](generated/command-lanes.md) for operations available on either host. |
| `witness` | host | `qualify --witness-limit N` enumerates quorums for one through N witnesses. `--max-n` remains an alias for `--witness-limit`. `test --only witness` exercises durable recovery and policy transitions. Both separate honest intersection from availability and selective delivery. |
| `session-binding` | host | Checks two symbolic attestation/session-binding models, the TLS application binding and the ensemble link session, against replay, parallel-session substitution, unit-substitution, foreign-ensemble-identity and relay cases. Cryptographic and implementation correspondence remain separate obligations. |
| `assembly-compare` | host | Compares stock compiler assembly under the [reviewed annotation-only contract](../docs/implementation/comparisons/compiler-assembly.md). `LEFT RIGHT --json` reports input and tool identities; equal bytes supply no compiler-campaign verdict. |
| `phase-service` | host | Explores synthetic finite phase-service contracts to closure and emits traces reaching the earliest failing cycle for Q22e, per-hart acceptance order over stated fabric paths and the in-flight drain bound included. `--json` binds source identities, contracts and the composition's own `qualified` and `frozen` flags, which are what keep the target comparison open; `--contract FILE` checks a supplied contract. Target arbiter correspondence and cost qualification remain open. |
| `phase-schedule` | host | Resolves named joint arrivals and digest-bound resource declarations into a phase-service contract, retaining grant conflicts and frame-wrap occupancy for checking. It reads `schema` first: a `phase-schedule-v1` table follows the [input schema](../docs/implementation/phase-service/schedule-input.md), and a `phase-schedule-v2` mode set follows the [mode-transition extension](../docs/implementation/phase-service/mode-contract.md), which explores the product of modes, phases, occupancy and flights to closure with each switch carrying boundary state unchanged. `--completion` adds completion order and quiescent drain to either receipt. Both pages include runnable synthetic examples; target schedule correspondence and actual mode changes remain open. |
| `phase-cost` | host | Checks declared per-slot, frame, area and power cost intervals, with the platform boundary and residency charged once per declared switch, the context term a caller-declared part of `other`, and unknown operands preserved. The [input schema](../docs/implementation/phase-service/cost-input.md) states conservative verdicts and synthetic examples; a favorable arithmetic result is not target qualification. |
| `phase-stall` | host | Explores declared per-hart slot programs to closure under a queue-less stall semantics and a nondeterministic maximal arbiter, bounding the issue waiting of a candidate that stalls rather than buffers: per slot `stall_total_max`, `stall_single_max`, boundary-outstanding residency, `drain_max` and the tail an occurrence cuts, with the zero-wait expansion's refutation reported as realizable or not, joined with `--costs` against declared stall, trap-per-switch and drain intervals by `phase-evaluate`'s three-way rule. The [stalled-transition contract](../docs/implementation/phase-service/stall-contract.md) states the program schema, verdicts and hand-computed fixtures; a stall bound over declared programs is not a WCET, and arbiter correspondence and target qualification remain open. |
| `phase-evaluate` | host | Joins schedule extraction, completion and cost arithmetic against the same schedule path, bytes and name, and checks that the declared pipeline drain covers the modeled bound, for a single-mode or a declared mode-product schedule whose bound is the maximum over every mode's boundaries. The [comparison](../docs/implementation/comparisons/store-buffer.md#executable-prerequisite-preparation) states its zero-wait scope and verdicts; the mode-transition budget is a term the join does not carry, and target qualification remains open. |
| `storage-index` | host | Compares a fixed-height buffered index and plain CoW B+ tree under one conditional redo contract. Reports bounded block costs, map equivalence and crash cases. Separate [extent layout and repair checks](../docs/implementation/comparisons/storage-index.md#extent-layout-qualification) replay patches, charge retained allocations and enumerate die failures. `--json` includes source identities and per-case results. Device qualification and target WCET remain open. |
| `static-memory` | host | Replays capacity ledgers, checked placements, bounded exact oracles, structural and service experiments, reclamation envelopes, mode families, representability, mutations, phases and lending. `manifest --replay --json` inventories and replays the registered actions. [The experiment contract](../docs/implementation/static-memory/experiments.md) states each action's finite scope and remaining target obligations; `--json` binds working-tree sources and inputs. |
| `arenaplan-pin` | host | Prepares the [pinned planner](#updating-arenaplan), checks it offline or updates the reviewed Git revision. |
| `memory-planner` | host; demo-tflm in wsl | Checks portable pool/offset plans, retains a checked baseline during bounded search, replays finite optimization evidence and extracts bounded component contracts. `plan --two-stack --two-stack-max-objects N` optionally tries the bounded recognized bipartite-crossing construction; `structure-corpus --two-stack-max-objects N --json` reports synthetic eligibility and byte spans without timing. `demo --json` runs the non-ML worker example; `demo-tflm --json` compiles the pinned-interface demonstration in the guest lane. The [portable contract](../docs/implementation/portable-memory-planner.md) distinguishes model, API and deployment evidence. |
| `memory-certificates` | wsl; encode on either lane | Encodes bounded allocation objectives and checks standard LRAT evidence using a pinned native checker. The [certificate contract](../docs/implementation/static-memory/certificates.md) states the encoding, proof endpoint, build identity and replay commands. |
| `memory-candidates` | wsl | Runs a pinned idealloc implementation as an untrusted generator, preserving the independently checked baseline on unsupported input, failure or regression. The [candidate contract](../docs/implementation/static-memory/candidates.md) states the supported model and actual comparison corpus. |
| `matrix-margin` | host | Checks `PLAN REPORT --json` under the [M-class measurement contract](../docs/implementation/contracts/matrix-margin.md). Binds the case and RVV extension sets, checks output identities, and reports exact sustained throughput and per-watt ratios. Supplied measurements do not establish producer truth or admit instructions. |
| `compiler-diff` | host | M1.2f's two acceptance loops over the contained purecap backend. `program --ccomp PATH` feeds C, given or `--generate`d, through a contained `ccomp -S` in a fresh directory, then the in-tree assembler, the image composer and the golden emulator under the corpus's two questions, reporting each mnemonic, directive and section the dialect refuses by name and line; `--interp` adds the compiler's reference interpreter as the source-side reading and `--perturb` the campaign's negative control. `component` holds a Gallina component's Wasm-oracle run against its purecap run under one declared output encoding, lowering the component's C itself with `--c`, and names the first disagreement; `generate` writes the deterministic FP-free campaign. Every report says a run decides no milestone alone. |
| `compiler-build` | wsl; help on either lane | Builds or validates a contained compiler through a reviewed private driver under the [reuse contract](../docs/implementation/contracts/contained-compiler-reuse.md). Normal builds select validated reuse from their lane-local index; a complete audit hit invokes no compilation, queries or checker. `--fresh` requests cold work; phase records preserve original evidence and identify current validation. No compiler source is incorporated into this tree. |
| `compiler-relocation` | host | [Explicit relocated-path verification](../docs/implementation/contained-compiler-port-decisions.md#explicit-relocated-path-verification) binds a trusted retained-catalog digest and its selected compilation seal to an exact historical-helper/lock mapping. It rehashes restored files without executing them or changing receipts. A successful byte connection supplies no compilation reuse, complete kernel qualification or target acceptance. |
| `vector-bitcount` | host for generation; guest for the adapter | `emit` generates the Sail unit tests and decoded vector-count corpus from an independent fixed-width oracle; `check` rejects drift. `test --only vector_bitcount` checks the oracle, generation and assembly. `smoke` checks the actual Sail expectation selector and its negative control before the hosted model build. Full model tests remain hosted; see [the bounded contract](../docs/assurance/vector-bitcount.md). |
| `corpus-images` | host | `check` holds every reviewed member to its source and image identities; `extend` records new members only after every old member still matches. Changes to existing sources or encoding need an independently reviewed baseline update. See [the corpus contract](../docs/assurance/differential-corpus.md). |
| `block-authority` | host | `emit` generates the block-device capability-refusal corpus from composition and profile owners; `check` rejects drift. `test --only block_authority` checks regeneration, while the guest slow case runs HTIF negative controls against the built model. |
| `boot-handoff` | wsl; layout and chain-join on either lane | M3.5's measured release under the [boot-handoff contract](../docs/implementation/contracts/boot-handoff.md). `run` executes the host stage with both sanitizers and either the explicit fixture verifier or `--signature-scheme slh256s`, then boots released bytes on the golden emulator. `release-target` compares compiled RoT preparation and its captured placement with the host stage, then boots the accepted capture; its finite checkpoint leaves the remaining boot-chain joins open. `signature-target` isolates the bounded SLH callback trial. `layout` checks the contract's tables and assembled image against `vos_boot.h`, and its target-chain tables and case table against `firmware/chain/vos_chain.h`, the verdict owners and the model's boot-control door declarations. M3.5b's target chain campaign follows the boot-crypto staged pattern: `chain-stage --ccomp PATH` compiles the ROM, the runtime, its two watchdog mutants and the M-mode stage through the contained compiler, lays the payloads out through the RoT and M-mode composers, signs the images with disposable OpenSSL keys that stay in its output lane, and writes `firmware/chain/target/`; `chain-verify` holds that directory to its manifest, the sources each unit read, the composers' layouts and the contract's verifier identity freeze with M7.1f's manifest; `chain-target --staged` runs one `--case`, the `--group main-die` over `cold-boot`'s outputs (`--cold-boot DIR`) or the `--group watchdog` on the golden emulator against [the host oracle](vos/boot_chain.py) and writes a shard receipt; `boot-handoff chain-join` composes shard receipts into one campaign, refusing shards whose identities differ. [boot-chain-target.yml](../.github/workflows/boot-chain-target.yml) runs the campaign on hosted runners. |
| `provision` | wsl | Probes the guest toolchain and lane layout against `provision.FACTS`: switches, pins, checkers, distribution packages, per-lane caches and native output directories. By default it reports without modifying the system; `--apply` runs declared installation commands and re-probes, installing `opam init` prerequisites, the reviewed `opam` client when none is on `PATH` and no older root would be upgraded, and an `opam` root when absent or resumable. `--only` filters to `gate` or `toolchain` rows. Build or log roots on `/mnt/` or `tmpfs` fail the layout check. |
| `model` | wsl | Runs workflows over the curated Sail model: `typecheck`, `bundle`, `emit`, `rocq`, `simulator`, `build`, `wait`, `lane`, `smt`, `oracle`, `sweep`, `corpus`, `asm`, `freeze-emit`, `trace-diff`, `devicetree`, `reference`, `config-keys`, `validate-config` and `keepalive`. `rocq` cleans prior outputs, emits [the canonical machine term](../docs/assurance/canonical-machine-term.md) through `generated_rocq_rv64d` for the frozen profile, verifies that inputs and toolchain did not change during emission, and writes the generation receipt defined by [vos/rocqterm.py](vos/rocqterm.py). `bundle` regenerates the tracked JSON model bundle for host checks, and `bundle --check` verifies that the tracked bundle matches current Sail output. `smt` runs the capability-helper property suite ([model/model/unit_tests/cap_properties.sail](../model/model/unit_tests/cap_properties.sail)) through Sail's SMT target, reporting `proved`, `counterexample` or `undecided` (never treating `undecided` as a pass) as Sail-level evidence rather than R-15-007a's theorem. `lane` prints this checkout's build and log paths alongside their underlying filesystems. |
| `evidence` | wsl | Builds the model, verifies its receipt, and runs the reference, profile sweep, differential corpus, devicetree and proof gate. Proofs overlap the model consumers in a separate process. Each run writes a JSON execution record with input identities, process results and measurements. `--no-build` requires a current successful build receipt; stale logs cannot supply its test evidence. `--no-proofs` leaves the proof gate to a separate run, as guest CI's proofs lane does; the record lists it as excluded and claims no proof measurement. |
| `rtl` | wsl | Runs RTL checks: `provenance` parses the synthesis record and `filelist` composes the curated elaboration file list on either lane; `lint`, `vectors`, `crosscheck`, `elaborate` and `wait` run in the guest. `elaborate` elaborates the imported core at both the curated and baseline configurations to verify removed structures, and `wait` checks a backgrounded elaboration. `vectors` generates capability-format test vectors from the Sail model, and `crosscheck` verifies that authored SystemVerilog reproduces every output line. Because curation both substitutes authored files (`rtl.py`'s `SUBSTITUTIONS`) and sets parameters, `elaborate` partitions module differences between authored introductions and parameter-driven removals. |
| `oracle` | wsl | Generates and runs model-as-oracle test vectors from a declarative spec in `oracle-specs/`: `list` and `emit` run on either lane; `vectors` compiles and runs the generated Sail harness in the guest. |
| `seed` | wsl | Generates and evaluates source mutants across Sail or Gallina files against a target oracle. `list` runs on either lane; `sail`, `coq` and `properties` require the guest toolchain. |
| `ring` | host | Generates (`emit`) or verifies (`check`) [proofs/RingContract.v](../proofs/RingContract.v) from [the ring declaration](../interfaces/ring-reference.json) and its governing register entries, backing K-89 on the host. |
| `descriptor-trial` | wsl | Compares [copy-once staging and header checks](bedrock2-lowering/README.md#staged-descriptor-trial) with the wire and access oracle in native C or on purecap Sail with `--target`. |
| `placement` | host / wsl | `export`, `check`, `admit` and `search` read the memory plan on either lane. `consistency` asks Z3 to select a jointly admissible candidate from the existing finite island grid, labels constraints with requirement IDs, and replays witnesses and contradiction cores through the exact predicates. A truncated grid can produce a witness but cannot establish unsatisfiability. The proof status remains with the Gallina artifact. |
| `quickchick` | wsl | `vectors` runs enumerative checks in the proof switch. `properties` checks polymorphic extraction, randomized draws and exhaustive small-domain walks in the QuickChick switch. `check` verifies the QuickChick and Simple IO releases and refuses pins. On the [hosted instrument route](ci/README.md#instrument-switch-route), `--recipe` selects the separate recipe switch for `check` and `properties`. |
| `kernel` | wsl; `reader` on either lane | M4.4's host-side differential. `vectors` compiles [quickchick/KernelVectors.v](quickchick/KernelVectors.v) against its `Require` closure in the proof gate's switch; `check` holds the [kernel C](../kernel/README.md) and [trace reader](vos/kernelrun.py) against the generated lines and separately reports fixed release/consumer controls. `mutants` attributes executed kills to their deciding oracle. `restore` executes exact scalar restoration; `effects` executes merged-register trap save, scrub, retirement and fresh-entry defects. Both require `--simulator PATH --build-receipt FILE`. `protected` additionally consumes the accepted contained compiler/configuration and boundary runner to observe real nested frames and timer cuts. `target` supplies M4.4a's signed handoff and finite compiled composition. Use each subcommand's `--help` for its private output and compiler arguments. Broader service, restart and ownership joins remain open. |
| `testrig` | wsl | Runs the RVFI-DII differential harness: `protocol` inspects the wire codec on either lane; `handshake`, `run` and `bridge` drive the emulator over a guest socket. `run` generates DII instruction streams, compares the emulator against a defect-seeded build, and shrinks counterexamples; `bridge` compares RVFI packets with commit-trace records from the same run. `adapt FRAME TRACE` decodes an RTL retirement frame ([vos/rtltrace.py](vos/rtltrace.py)) and compares it with the golden commit trace through [trace.py](vos/trace.py). `carry` re-encodes golden corpus traces as retirement frames and verifies that seeded field mutations are detected. `framesim` simulates the SystemVerilog frame writer under [rvfi-harness/](rvfi-harness/) against stimulus (`--controls` and `--corpus`). `bmc` prints the bounded model-checking smoke configuration from [vos/bmc.py](vos/bmc.py). See [the harness contract](../docs/assurance/rtl-cosimulation-harness.md). |
| `proofs` | wsl / host | Stages sources in the native guest lane and compiles each proof under pinned strictness settings once its `Require` dependencies have compiled and passed audit, within a bounded worker limit. It enumerates compiled constants with Rocq, audits their assumptions and claimed theorem types, and rechecks compiled modules with `rocqchk`. Successful runs publish a portable receipt in the checkout. `proofs export` publishes or (`--check`) verifies the portable receipt from a completed native run without invoking Rocq; `proofs status` checks source and compiled-file hashes in the guest without invoking Rocq; `proofs headers` checks, refreshes (`--write`) or displays (`--show FILE`) compact requirement manifests on either OS. |
| `cic-corpus` | wsl | Inspects compiled proof objects in the native lane for M6.2b-0's CIC checker profile: for each enumerated symbol, it records the transitive dependency closure (`Print All Dependencies`), kind/opacity/universe status (`About`), and syntactic term features (`Print` under `Set Printing All`). `report` writes the report and freshness verdict to `out/`; `check` revalidates freshness against the checkout. |
| `proof-reading` | wsl | `record` captures `Check`, location-stripped `About`, and transparent `Print` output (under `Set Printing All` and `Set Printing Universes`) for every inventory constant from the staged proof compile (or `--sources DIR`) as JSON matching [proof-reading.schema.json](proof-reading.schema.json). `compare BASE CANDIDATE` exits 0 only when both readings match and otherwise reports every differing module, constant and field. |

`testrig bmc-models` runs the [replacement RVFI instruction checks](../docs/assurance/rtl-cosimulation-harness.md#replacement-instruction-checks)
against the lane's Sail simulator with pinned Verilator. The separate
`testrig bmc` command prints the formal smoke plan. Use
`testrig bmc --udb-wheel PATH` for the optional
[RV64 encoding comparison](../docs/assurance/encoding-validation.md#standard-rv64-controls)
on either host. The Linux ARM64
[Yosys fixture](../docs/assurance/rtl-cosimulation-harness.md#formal-front-end-candidate)
runs separately with `testrig bmc-frontend --yosys PATH` in the guest.

`model simulator --out PATH` requires a fresh absolute native lane directory.
It skips the profile sweep's `riscv-tests` download and extraction, builds only
`sail_riscv_sim` and validates the frozen profile against the generated schema.
Pass `--no-gdb` to omit the debugger,
target XML and Asio download. This build refuses GDB options before execution.
The default retains the debugger. The receipt binds the selection to both
the configure command and CMake cache. It also binds sources, tools, commands,
logs and simulator, with bundled tests unrun and full acceptance pending. Q39's
HELLO and large-argument replays and the bounded fixed-package fixture may use
it. The fixture checks it before and after execution. Roster acceptance stays
open and other target commands still require full receipts.
[Scope](../docs/implementation/contained-compiler-port-decisions.md#focused-simulator-dependency-for-compiler-replay) · [Fixture](../docs/implementation/contracts/boot-roster.md#fixed-package-image-observation)

`compiler-build build` asks the private validator to recheck its lane-index
candidate. Full audit hits reuse the compiler without compiling, queries or
checker runs. Valid compilation alone can seed qualification. Missing or stale
default evidence runs the required phases. `--reuse-from` adopts an explicit
candidate and `--fresh` bypasses both tiers and the index. Cold acceptance is
separate. [Reuse contract](../docs/implementation/contracts/contained-compiler-reuse.md)

Original receipts bind source revision, producer and execution timings. The
current operation records validation time, executed/reused phases and retention
paths. `compiler-build status` validates an explicit result read-only. Supply
native paths and the reviewed driver/import manifest. The command discovers no
other lanes and installs nothing. `build --help` lists scheduling and profiling
options. A new profile requires checker execution. Q39 producers are independent.

`compiler-build prime --reuse-from RECEIPT` validates retained compilation
through private status and writes only its controller receipt and compilation
hint. It skips qualification. Default builds revalidate before auditing.
Separate hints prefer complete qualification and preserve valid bases after later
failure. Indexing new compilation after a failed fresh audit awaits private
partial-result reporting. Q39-qualified whole-set reuse remains open.

`supervisor target` compiles separate contained supervisor and trusted consumer
units to check timer transport, authority and padded logical release. It takes
`--ccomp`, `--compiler-config`, `--simulator` and `--build-receipt`. The full
roster and physical timing have separate qualification.

`kernel loan` takes the same accepted inputs and optional native `--out`.
It checks private sealed-slot redemption and complete fixed-borrower cleanup.
`copy-service partition` takes the arguments to `copy-service target` and
checks confined payload/fault activations and complete private-span cleanup.
Both report the ownership boundary, image and trace identities. Public-client
and full-roster acceptance stay open.

`copy-service join` takes the target arguments and optional `--timeout` per image.
One image joins the non-ASR supervisor and private copy activation. It checks
payload/notification, context request and acknowledgment, fault cleanup,
current-epoch restart, stale and incomplete refusals, and padded logical release.
The full boot roster, external-client transport and physical WCET stay separate.

`rtl widthcheck` checks frozen transport widths and every store-rotation bit/lane.
`rtl flatcheck` elaborates the [cache-free trial](../docs/hardware/core-port-contract.md#cache-free-core-elaboration-trial)
with the pinned core and Mocha sources, then exercises the adapter with
independent request and response stalls. It leaves the comparison arms unchanged.
`rtl sramcheck` verifies the generated map and exercises the
[standalone scalar SRAM path](../docs/hardware/core-port-contract.md#standalone-scalar-sram-path)
with the mapped revocation bitmap. It uses the tracked RTL and requires no
imported core or UART source.
`rtl device-regs` emits UART constants from their pin and block geometry bounds
from Sail. It uses guest Git to stamp the populated
`upstream/mocha` commit and requires that directory to be its own repository
root. `rtl devicescheck` verifies those bytes and the generated modeled MMIO
offsets before running the standalone UART, block and route simulations.
`rtl block-image-check` exercises the standalone persistent block adapter.
`rtl device-port-check` checks the same register owners and composed map, then
drives the [mapped UART and persistent block port](../docs/hardware/platform-device-contracts.md#mapped-device-port)
under backpressure and reset. Both register checks need the pinned Mocha UART
checkout in the active lane.

`rtl scalar-bus-check` uses the same Mocha owner and persistent image to
check [ordered SRAM, DTB and device traffic](../docs/hardware/platform-device-contracts.md#ordered-scalar-bus).
`rtl soc-top-check` uses a short ROM provider to test missing words and
compiled routing defects. `rtl soc-io-compare --focused-build BUILD` takes
the output directory of `model simulator --out BUILD` and uses `dtc` to
check the [full DTB reservation](../docs/hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree)
in Sail and the scalar top. Both commands can check the generated UART
layout without a populated Mocha checkout.
`rtl scalar-shim-check` also needs `upstream/cva6-cheri` populated. It
drives the pinned AXI shim with the staged scalar widths and observes
the response status separately from the shim's grant and EXOKAY outputs.

Each command module has a docstring, `argparse` and `main(argv)`. The command
table maps names to modules and execution lanes. [Modules](vos/cli/) · [Command table](vos/commands.py)

`phase-service` models fixed per-phase DRAM refresh reservations starting on
an idle bank's first reserved cycle. They block that bank across frame wrap,
leave other banks usable and consume no injection grants. Bank `path` defaults
to zero fabric cycles before acceptance. In-flight requests arrive before the
phase batch and fail as `path-blocked` on a busy bank or `order-inverted` if an
earlier same-hart request is still in flight. The optional third request field
names the hart. A closed contract reports the maximum reachable cycles in
flight before acceptance as `drain`. A refutation has no bound. Shared refresh
ports, target timing, actual arbiter correspondence, bank-completion drain and
completion/visibility order remain outside this acceptance result.

Trace `arrival-blocked` and issue-time `order-inverted` include the rejected
batch. `refresh-overlap`, `path-blocked` and arrival-side `order-inverted`
contain only the accepted prefix, with `failure` recording phase, bank residue
and in-flight requests at the blocked cycle. Quiet-window fixtures take arrival
restrictions as input, with code certificates pending. Receipts hash the
composition source and exact contract bytes, read `inputs` from composition
and set `schedule: null` pending R-11-017. `--contract FILE` accepts a `Contract`
JSON object with known fields. Exit codes are `0` for zero wait, `1` for a
refutation and `2` for malformed or unreadable input.

Add `--completion` to a supplied contract run to check same-hart completion
order and `quiescent_drain` after stopping arrivals. It counts residual bank
occupancy and continues scheduled refresh. A blocked drain has no finite
bound. The acceptance result and `drain` remain separate. `phase-schedule
--completion` checks a declared mode product. Actual mode changes, physical
completion and architectural visibility require separate evidence.
[Completion model](../docs/implementation/phase-service/completion-model.md) · [Schedule extraction and workload costs](../docs/implementation/phase-service/prerequisite-contract.md)

`compiler-diff` is M1.2f's differential driver. Its shared
[library](vos/compiler_diff.py) owns compilation, assembly, generated programs, and
run comparisons; firmware, kernel, and service instruments import that library, while the
[command adapter](vos/cli/compiler_diff.py) owns CLI arguments, orchestration, and report
publication. Source inventories bind the implementation each caller uses:

- **Program compilation and preprocessing:** Runs the external `--ccomp` binary (kept
  outside every checkout under M1.1a's containment). It preprocesses C sources once with
  `-E` beside the original source to preserve relative transitive includes, then passes
  the exact retained `.i` bytes to `-S` in a fresh directory (incoming `.i` files are used
  verbatim). The report records the preprocessing invocation, working directory, and unit
  digest; `--interp` consumes the same frozen unit. Repeated `--ccomp-arg=ARG` options
  pass flags unchanged (`-fverifiedos-typed` selects the typed purecap backend) and record
  them in each receipt.
- **Generated campaigns and negative controls:** `--generate N` generates seeded programs
  within the [selected scalar source profile](../docs/implementation/contracts/compiler-source-values.md)
  covering stack pointers, struct fields and copies, calls in both directions, stack-passed
  arguments, branch-selected pointers/nulls, pointer spills across calls, and local arrays
  narrowed via the plan-bound `csetbounds` primitive against an independent plan and
  composition emitted as `.i`. `--pattern NAME` filters patterns. `--perturb` is the
  negative control, shifting one expected constant per program off by one and requiring
  failure at that exact check. `--interp` runs each source in CompCert's reference
  interpreter and flags mismatches as `source-disagrees` (except narrowing programs, whose
  `csetbounds` primitive has target-only semantics).
- **Dialect scan and execution harness:** Before assembly, the driver scans emitted
  assembly against [vos/dialect.py](vos/dialect.py) and [vos/asm.py](vos/asm.py) (after
  normalizing mnemonic-to-operand tabs to spaces) and reports refused mnemonics,
  directives, and sections by name and line. Stock `ccomp -S` emits RV64 `lp64d` without
  capability mnemonics (forbidden by R-18-002), which `--expect-refusal` treats as the
  expected outcome. Refused directives mark the seam between CompCert's printer (`.short`,
  `.long`, `.quad`, `.comm`, `.local`, `.option`, `.section .rodata`, numeric local
  labels, `%pcrel_hi`/`%pcrel_lo`) and the assembler's grammar (`.byte`, `.half`, `.word`,
  `.dword`, `.text`, `.data`, named labels, absolute layout). In `.text`, `.align`,
  `.p2align`, and `.balign` pad with canonical 32-bit `nop` instructions included in the
  emitted-site inventory; partial instruction fill and explicit fill arguments are refused,
  and data alignment remains zero-filled. Assembled streams are wrapped in a harness that
  preserves the store-side root in reserved `c4`, derives a bounded local stack with
  store-local permission and `tohost` authority from that root (R-15-001c), installs a
  trap handler, folds `main`'s return into the HTIF exit code, and runs under the
  `model corpus` simulator invocation. A green run requires both the HTIF success line and
  a nonempty commit trace, plus at least one tagged capability store read back tagged
  (M1.7's memory-roundtrip check).
- **Replay and component comparison:** `--against FILE` compares results against a recorded
  run with matching program names, source digests, and preprocessed-unit digests (failing
  on missing/changed identities or comparison mismatches even under `--expect-refusal`).
  Reused `--keep` directories clear stale outputs and typed-route sidecars before running.
  At the component level (`--c SOURCE`), the harness lowers C through `--ccomp`, maps
  `main`'s boolean return to `true`/`false` on the HTIF console and exit code `0`/`1` to
  match [run_demo.mjs](wasm-oracle/run_demo.mjs), and compares exit verdicts and output
  lengths/SHA-256 digests against the Wasm oracle record. The harness supplies the
  [selected scalar ABI](../docs/implementation/contracts/purecap-abi.md) for test
  compositions; every report carries `milestone_acceptance: open` because differential
  agreement does not prove compiler correctness.

### Generated inputs and standalone tools

- [generated/](generated/) holds the [Sail bundle](generated/sail_riscv_model.json),
  [source identity](generated/sail_riscv_sources.json), [encoder table](generated/dialect-table.json),
  [memory plan](generated/memory-plan.json), [Fiat headers](generated/fiat-crypto/),
  [lane reference](generated/command-lanes.md) and [proof ledger](generated/proof-ledger.md).
  The [artifact checks](vos/checks/generated.py) identify the generators and
  verification commands. [K-106](vos/checks/ledger.py) checks the ledger separately.
- [oracle-specs/](oracle-specs/): JSON specifications for `run.py oracle`, declaring the
  Sail sources to compile, parameters, input domains, harness calls, and output format.
- [cheri-equiv/](cheri-equiv/README.md): Authored Sail schedule and independent
  SystemVerilog consumer for the capability equivalence campaign.
- [quickchick/](quickchick/): Gallina harnesses for `run.py quickchick`.
- [wasm-oracle/](wasm-oracle/): Container build and runner for the CertiCoq-to-Wasm
  oracle ([README](wasm-oracle/README.md)).
- [bedrock2-lowering/](bedrock2-lowering/): Standalone Gallina-to-C lowering experiment
  from Q2a/M1.6 ([README](bedrock2-lowering/README.md)), kept outside `run.py` on the same
  basis as the Wasm oracle.
- [checker-reproductions/](checker-reproductions/README.md): Standalone Rocq sources and
  controls reproducing `rocqchk` behaviors on upstream libraries outside the proof set.
- [quarantine/](quarantine/): Deferred instruments and rules gated by
  [quarantine/gate.py](quarantine/gate.py) ([README](quarantine/README.md)). K-83 prevents
  the main landing loop (`run.py` / `check.py`) from importing `quarantine/`, while the
  quarantine gate reuses [vos/seeded.py](vos/seeded.py) to test its rules against seeded
  mutants.

The shared library lives in [vos/](vos/) and separates parsing and data structures from
check verdicts:

- **Document, register, and proof readers:** [corpus.py](vos/corpus.py) loads indexed
  repository documents; [register.py](vos/register.py) parses the requirements register
  and counted tables; [apex.py](vos/apex.py) parses the apex Vocabulary record;
  [figures.py](vos/figures.py) formats and repairs derived counts; [coread.py](vos/coread.py)
  tracks register-to-prose co-read pairs; [proofcites.py](vos/proofcites.py) lexically
  extracts proof citations and declarations on the host without invoking Rocq;
  [provenance.py](vos/provenance.py) parses the RTL synthesis provenance record;
  [pins.py](vos/pins.py) parses upstream pins in `THIRD-PARTY.md`; and
  [fieldbindings.py](vos/fieldbindings.py) parses the field-bindings table for the
  `bindings` check group and [run.py blast](vos/cli/blast.py).
- **Environment, reporting, and configuration:** [env.py](vos/env.py) resolves host/WSL
  lane paths and build environments; [report.py](vos/report.py) formats check verdicts;
  [seeded.py](vos/seeded.py) standardizes mutation verdicts (`killed`, `survived`,
  `stillborn`, `undecided`, `unseeded`), exit codes, and crash journals across all
  mutation loops; [jsonc.py](vos/jsonc.py) and [config.py](vos/config.py) decode the Sail
  model's JSON-with-comments configurations; and [trace.py](vos/trace.py) parses and
  compares executor commit traces.
- **Sail bundle and model readers:** [sailbundle.py](vos/sailbundle.py) indexes the
  [typechecked Sail bundle](generated/sail_riscv_model.json).
  [sailexpr.py](vos/sailexpr.py) evaluates AST expressions; [encdec.py](vos/encdec.py)
  joins `encdec` and `assembly` clauses; and [freezeschema.py](vos/freezeschema.py) owns
  the [freeze measurement §4](../docs/implementation/contracts/freeze-measurement.md#4-the-emitter-provenance-schema)
  provenance schemas. Four modules combine bundle definitions with targeted file reads
  across `model/`, `rtl/`, and the document corpus: [geometry.py](vos/geometry.py)
  (welded block size), [capformat.py](vos/capformat.py) (capability format widths and
  packings), [coreclass.py](vos/coreclass.py) (core-class table and extension registry),
  and [decode.py](vos/decode.py) (decoded mnemonics). Named Sail definitions (`type`,
  `let`, `mapping`, `function`) are read from the bundle so renames fail loudly, while
  comments, configuration keys, test assertions, and SystemVerilog `localparam` bindings
  are read from their source files.
- **Model files outside the bundle:** Because `model/` is excluded from the general
  document corpus and stubbed as empty files during [run.py selftest](vos/cli/selftest.py)
  sandboxing, any `model/` file read directly by a check rule must be declared in
  [corpus.py](vos/corpus.py). `MODEL_FACTS` explicitly lists individual files read for
  model values, hooks (K-118), or platform window pairings (K-94), while
  `is_model_citation_path` admits `.sail` sources scanned for requirement citations by
  K-63. Keeping the two declarations separate prevents citation-scan paths from silently
  expanding the value-fact allowlist.
- **Generators and artifact emitters:** [oracle.py](vos/oracle.py) emits Sail harnesses
  from `oracle-specs/`; [sailrig.py](vos/sailrig.py) compiles and runs Sail harnesses;
  [mutate.py](vos/mutate.py) generates Sail and Gallina mutants; [proofs.py](vos/proofs.py)
  orders Rocq modules by `Require` dependencies; and [gallina.py](vos/gallina.py) stages
  and compiles scratch proof copies. Three emitters produce tracked artifacts checked by
  K-88, K-89, and K-99: [run.py ring](vos/cli/ring.py) emits
  [proofs/RingContract.v](../proofs/RingContract.v) from
  [interfaces/ring-reference.json](../interfaces/ring-reference.json) and the register
  (checked against the declaration by K-89 and against
  [the typed IDL profile §4](../docs/languages/idl-profile.md#4-the-wire-format-mapping)
  by K-99); [socmap.py](vos/socmap.py) emits [rtl/vos_soc_map_pkg.sv](../rtl/vos_soc_map_pkg.sv)
  from the frozen composition; and [memplan.py](vos/memplan.py) emits
  [tools/generated/memory-plan.json](generated/memory-plan.json) from
  [proofs/MemoryPlan.v](../proofs/MemoryPlan.v) and ports its placement checks for
  [run.py placement](vos/cli/placement.py).
- **Differential corpus and RVFI modules:** [dialect.py](vos/dialect.py) loads the encoder
  table generated from the Sail bundle by [dialectgen.py](vos/dialectgen.py).
  [asm.py](vos/asm.py) and [image.py](vos/image.py) use [CheriAsm](#updating-cheriasm)
  for assembly and ELF processing. [compose.py](vos/compose.py) packs assembled images into link maps and per-site
  tables; and [differential.py](vos/differential.py) reads the differential program
  manifest (distinct from [corpus.py](vos/corpus.py), which reads repository documents).
  Alongside them, [rvfi.py](vos/rvfi.py) defines the TestRIG RVFI-DII wire format and its
  projection onto commit-trace records, [vengine.py](vos/vengine.py) drives stream
  generation, socket transport, seeded defects, and shrinking, and
  [rtltrace.py](vos/rtltrace.py) adapts the RTL harness's retirement frames through
  `rvfi.py` into [trace.py](vos/trace.py).
- [Check modules](vos/checks/) implement the [registered rules](check-rules.md#the-rules).
  The [authoring guide](#adding-a-rule-to-the-checker) covers metadata, generated
  views and mutation tests.

The prerequisite declarations have host-readable checks as well. `device-registers
emit` generates Gallina accessors, SystemVerilog constants and the
[block register layout](../interfaces/block-device-contract.md#register-layout)
from `interfaces/device-registers.json`. `device-registers check` refuses stale
output and unreviewed model layouts. The wire-format inventory and calibration schema
also generate their review documents. K-88 checks these views and their source
validators; `check --fix` regenerates them. These checks establish declaration
consistency, not parser derivation, device behavior or physical qualification.

### Updating ArenaPlan

[ArenaPlan](https://github.com/symbiogenesis/ArenaPlan/tree/f8c5a7f979dcdf1d7261a6f75799c97b59a02252) provides the native interval planner and HoldFast models.
The [pin](memory-planner/arenaplan.json) identifies the Git commit and SHA-256
of each build input, model, license and notice. The
[loader](vos/arenaplan_pin.py) reads immutable Git objects from a local
clone or a temporary fetch. It verifies the entire source cache under
`out/arenaplan/<commit>/` and refuses missing, extra or modified files.

The [builder](vos/arenaplan_native.py) uses CMake 3.18 or newer, a 64-bit
C11 compiler and development headers for the pinned Python. On Windows install
the Visual Studio C++ workload and its CMake tools. Each platform builds its
own extension from the same sources. The first planner or test invocation
prepares the build under `out/arenaplan-native/`. Later runs verify its
receipt before import. Windows and WSL can share the source cache.
The [FreeHold planner](vos/planner/) validates the returned offsets, handles
richer constraints and owns JSON commands, contracts and certificates.

Fan-out completion sets `VOS_ARENAPLAN_OFFLINE=1` for its local preparation
checks. Before the first such check on a revision, run
`python tools/run.py arenaplan-pin prepare` in the integration checkout.
For offline setup, point `prepare` at a clone containing the pinned commit.
The command reads committed objects even when the clone has local edits.
Run `check` without arguments to verify the cache and FreeHold's proof
imports offline. Add `--repo PATH` for a direct comparison against Git.

```console
python tools/run.py arenaplan-pin prepare --repo PATH
python tools/run.py arenaplan-pin check
```

Make portable changes upstream. To adopt a revision, review the code, license
and notice under the [incorporation rules](../AGENTS.md#before-incorporating-an-upstream).
From a FreeHold worktree, substitute the clone path and full reviewed commit ID.

```console
python tools/run.py arenaplan-pin sync --repo PATH --revision FULL_COMMIT_ID
python tools/run.py arenaplan-pin check --repo PATH
python tools/run.py test --only arenaplan
python tools/run.py test --only planner_core
python tools/run.py test --only memory_planner
python tools/run.py test --only protected_placement
```

Sync updates the native revision, its input hashes and the
[notice](memory-planner/NOTICE.md). The selected revision must supply all five HoldFast
planner models. FreeHold also retains three independently replayable
[Rocq models](vos/arenaplan_pin.py#PROOFS) for its registered obligations.
The pin records their original ArenaPlan revision and donor hashes separately.
Package updates preserve that record. Offline checking must reverse the
[generated requirement manifests](vos/proofheaders.py#render), require an
exact round trip and match each donor digest. With a full checkout, the check
also compares the two sets of pinned Git objects. Reject a missing model,
a stale header, an extra source or a digest mismatch. Execution receipts
hash the native inputs and loaded extension, local policy, bridges and proofs.
Review the [distribution record](../THIRD-PARTY.md#vendored-and-redistributed-here)
and update pinned source links in the [planner guide](../docs/implementation/portable-memory-planner.md)
and related contracts. Review the [two-stack evidence](../docs/background/math-evidence-contract.md)
against changed local sources and refresh their identities before regenerating the view.

FreeHold builds its [optional native bridges](memory-planner/native/) in
the guest lane. The [candidate command](../docs/implementation/static-memory/candidates.md)
uses the [idealloc pin](memory-planner/idealloc.json) and [Cargo override](memory-planner/idealloc.Cargo.lock).
The [certificate command](../docs/implementation/static-memory/certificates.md)
checks the [LRAT tool pins](memory-planner/certificates.json) and build receipts before replay.
The [TFLM demo](vos/cli/memory_planner.py#run) runs in its guest output directory.

### HoldFast development clients

Use `holdfast-pin status` to compare the [pin](holdfast-pin.json) with the
local checkout, including ancestry, licenses, the Menhir fork and affected
inputs. `check` validates the pin, retained bundles and pinned documents.
Every HoldFast blob or tree link in these documents must use the full
selected revision. `sync` replaces `main` and earlier full revisions and
updates generated summaries. The [pin controls](tests/test_holdfast_pin.py#_stale_url_refused_and_repaired)
require rejection of abbreviated or malformed revisions even when a
link starts with the selected commit. Review those links by hand.

#### Replay and publication

Run `holdfast-pin replay` once in the integration lane. It runs the Q35 native
handoff, Q25ba packet and Q25bb copy-service checks in parallel in the guest.
In a GitFanout worktree the driver looks for HoldFast, GitFanout and
CheriAsm beside the primary FreeHold checkout. Pass `--holdfast` to
select another HoldFast checkout. Set `GITFANOUT_REPO` or
`CHERIASM_REPO` in the guest to select a different location. Each
consumer checks its own pin. Set `GITFANOUT_OFFLINE=1` and
`CHERIASM_OFFLINE=1` to require local sources.
Unchanged packet and copy inputs can reuse verified results. Use `--fresh`
to rerun them. Outputs go to `out/holdfast-pin-staging/`. To replay
[Q35d Stage 0](../docs/assurance/machine-logic-breakdown.md#q35d-stage-0)
at its recorded model revision, use `stage0 --term <absolute-guest-directory>`
with the private strict candidate. Results go to `out/q35d-stage0/`.

`publish` retains the staged outputs, advances the pin, synchronizes
documents, runs `check`, cleans up staging and lists `paths_to_stage`.
`update` runs both replay and publication.

#### Pilot and Clight inputs

For one integration run, prepare HoldFast with `--with-replays --with-clight`
and `--with-native` in `LANE/evidence` using the previous full packet revision
as the base. Review the sources, compiler, identities and inventories in
`bundle.json` and compute its SHA-256. Run `holdfast-pin replay --lane LANE`
with `--prepared-bundle-sha256 DIGEST` alone among the prepared options.
The [bundle reader](vos/holdfast_pilot.py#prepared_bundle) checks the index,
the package frontend keys and digests, and each supplied group against the
pilot. The replay checks the packet reports and prints `prepared_native_sha256`
when the native group is present. After publication, use that value with
the [native replay](#native-ir-checks), `--prepared-native LANE/evidence`
and `--prepared-pilot LANE/evidence/review`. Each consumer rechecks the bytes
it uses. The prepared proofs run once.

A fresh Q25ba run prepares HoldFast against the previous full replay revision.
The [pilot reader](vos/holdfast_pilot.py#verify) checks both source inventories
and binds the portable handoff, decision proof, clients, slot proof and Rocq
projection to that review. Observer builds use the contained Q39 switch under
the FreeHold build root unless `HOLDFAST_Q39_SWITCH` selects another location.
The [typed manifests](vos/holdfast_pin.py) bind the absolute compiler path.

For a combined
HoldFast `prepare-freehold --with-replays --base <previous-full-revision>`
build, preserve the output and its original run directories. Pass
`--prepared-pilot <output>/review --prepared-replays-sha256 <reviewed-digest>`
using the SHA-256 of `<output>/replays.json`. The
[index reader](vos/holdfast_pilot.py#prepared_replays) checks the base and
target revisions, location, development claims and all three report digests.
Replay uses the checked header and histories and verifies the pilot against
its two source inventories. Keep both per-report options unset in this mode.
For a pilot prepared in the parent checkout, the [profile check](vos/holdfast_pilot.py#receipt_model)
accepts its recorded absolute path only when that file and the worktree's
profile both match the receipt. The portable verification uses the worktree.

If the same producer lane also supplied the supplemental Clight reports,
review their revision, input receipt and compiler. In the guest lane root,
compute the inventory from the exact files under `evidence/`.

```sh
{
    git -C source rev-parse HEAD
    (cd evidence && sha256sum packet-caller.json packet-clight.json packet-loop.json \
        packet-read.json packet-representation.json)
} | sha256sum
```

Pass `--lane <guest-lane> --prepared-clight-sha256 <digest>` together
with the prepared replay index. The [reader](vos/holdfast_pilot.py#prepared_clight)
checks the revision and all five report digests before replay. The same
Clight readers check the receipt, compiler, observations, assumptions and
refusal controls in either mode. The comparison names the reports reused
from the producer. Reuse supplies no new proof execution.

If that lane has already run `prepare-freehold` alone, preserve its build directories and pass
`--prepared-pilot <guest-directory>`. Two reports from that build can be
reused independently. Save the exact JSON output of `check-packet-instance`
beside the pilot directory as `packet-header.json` and pass
`--prepared-header-sha256 <reviewed-digest>`. For
`packet-protected-entry --all-exits`, use `protected-history.json` there
and pass `--prepared-history-sha256 <reviewed-digest>`. Keep the original
protected run with its assembly, ELFs, proof input and simulator logs.
Omitting a digest reruns that producer. `--fresh` requests a new pilot.
The [header reader](vos/holdfast_clight_header.py#verify_header) still checks
the decision, compiler, dump, proof context and negative controls.
The [operation inventory](vos/holdfast_clight_coverage.py#verify_coverage)
reconstructs each builtin's signature, type theorem, external premise and
memory effect. The [success reader](vos/holdfast_clight_success.py#verify_success)
checks the header writes, payload copy and view publication in the same
joint proof report. The specialized proof uses the exact observed function
bodies and dispatcher. It still requires successful memory preparation.
The installed compiler and caller need separate evidence.

The [Clight checks](vos/holdfast_clight.py) compare the retained dump,
compiler, memory evidence, proof assumptions and refusal controls with the
same decision. See the checks for the [checksum call](vos/holdfast_clight_read.py#verify_read),
[caller](vos/holdfast_clight_caller.py#verify_caller),
[loop](vos/holdfast_clight_loop.py#verify_loop),
[decision](vos/holdfast_clight_decision.py#verify_decision),
[framing](vos/holdfast_clight_framing.py#verify_framing),
[rejection paths](vos/holdfast_clight_reject.py#verify_rejections) and
[complete instance](vos/holdfast_clight_instance.py#verify_instance).
The [history reader](vos/holdfast_packet_history.py#verify) replays retired
instructions across all exits. For the scheduled handoff it also checks
the [schedule theorem](vos/holdfast_packet_execution.py#_schedule_subject)
for each exit against the caller's trace. The
[stack monitor](vos/holdfast_packet_stack.py#PhysicalStack) follows the same
retirements, checking live parent and link capabilities, restoration and
the final host store. The [packed packet reader](vos/holdfast_packet_execution.py#_owner_source)
reconstructs the entry and return proofs for each caller and the truncated
descriptor refusal. The [consumer replay](vos/holdfast_packet_loans.py#exercise)
checks an indexed load for each payload byte and refusal at the end of a
nonempty payload. Reading and clearing registers must preserve every byte
and tag. The writer receives the memory left after cleanup. While any reader
is still active the caller must withhold the writer's destination capability,
even on an empty success. The [verdict reader](vos/holdfast_packet_execution.py#_verdict_subjects)
binds the progress, control, stack and verdict laws to each exit, including
guard refusal. External call premises remain open.

#### Protected packet package

`packet-package` checks the standalone component's guards, transfers, frame
bounds, stack saves, returns, scalar profile and translated `FirstClass`
placement. It excludes raw entry exports. With `--compose-dir` it can build
a fixed package and ELF. After a successful active check retain the staged
`packet-package.json`, `verification.json` and `recipe.json` with the
[call layout](../interfaces/holdfast-packet-call.json) as `call-layout.json`.

When composing the active packet package, pass `--active-q25ba`,
`--protected-dir <original-run>`, `--compose-dir out/<package>`,
`--encoding-table <holdfast-checkout>/tools/generated/dialect-table.json`,
`--history-dir <all-exits-run>`, `--guard-dir <guard-branches-run>` and
`--simulator <sail_riscv_sim>` in the guest. On Windows, invoke
`wsl -u root -e python3 tools/run.py holdfast-pin packet-package` for
guest paths. Use the original run directories from the protected entry,
history and entry audit reports. For older pins without the branch matrix,
omit `--guard-dir`. The [placement check](vos/holdfast_packet_placement.py#projection)
runs every exit and guard probe at the primary and translated bases. The defaults keep
the checked code clear of the fixture caller and its data. Each normalized
trace must match the original through exit after translating code addresses
and the entry derivation, including a sealed argument pointing at the guard.
Offline readiness reconstructs the trace and per-word count digests from
the original logs and [predicted guard calls](vos/holdfast_guard_branches.py#verified_cases).
It does not invoke the simulator.
The [encoding comparison](vos/holdfast_packet_encoding.py#projection)
checks each linked word, including unexecuted branches, against the two
projects' tables. It checks the instruction, operand layout, resolved
targets and reconstructed bytes. Source locations may differ. Offline
readiness verifies the table and component digests and the extent from
every protected history. Repeating the word comparison requires the
producer table and executable bytes.

To combine independent `replay --only` runs, use the same dedicated
`--staging-dir` under `out/` and rename each `staging.json` before the next
run. Repeat `--staging <manifest>` on one `holdfast-pin publish` command.
The manifests must cover each scope once and agree on the current pin,
target, licensing, Menhir fork and live replay driver. When both clients
run in full, use the same `--lane` for both runs and for pilot preparation.
Independent Menhir builds can embed different build directories. Before
retaining a split replay, require both provider locks to match the
packet run's Menhir and generated parser digests. A mismatch must leave
the staged reports available to repeat just the affected scope. Use
`--keep-staging` to preserve the directory after successful publication.

#### Native IR checks

Use `native-ir --holdfast <checkout>` for a fresh Q25dd comparison of both
export formats, their inputs and the projected Rocq terms. Checks cover
bounded loops, acyclic calls, borrows, frame slots and write authority.
The [slot controls](vos/holdfast_native_slots.py) include invalid spans,
reclamation, publication order and missing permissions. The command stages
IR and execution records under `out/holdfast-native-ir/`. To recheck the
exports and projections, pass the reported `native_work` directory to
`native-ir --ir-dir <guest-directory>`. Both modes run the
[bounded interpreter](vos/holdfast_native_execution.py) against packet
observations and the [frozen copy caller](vos/holdfast_native_copy.py#copy_trial).
The [interleaved caller](vos/holdfast_native_copy.py#_interleaved) predicts
FIFO results from snapshots while the ring wraps and request IDs return
to service. The [refusal checks](vos/holdfast_native_copy.py#_authority)
compare every access up to refusal, including the metadata reads before
a short destination is rejected.

After publication, `holdfast-pin native-ir --prepared-pilot <guest-directory>`
reads both schema 2 clients, the slot proof report and the projected
Rocq input from the same review. All four digests must match the active
packet replay before any file is staged. By default the command runs the
Stage 0, packet, payload and service qualifications. The
[service reader](vos/holdfast_native_service.py#verify_projection) compares
the dispatch table and static calls with the executed program and requires
the same slot projection. Omitting the option requests fresh exports and a
new slot proof.

If the same build already ran those qualifications, preserve the JSON
reports, both schema 2 exports and both frame files together. Review
the producer revision and these files before computing the inventory
digest. In the guest, set `SOURCE` to the producer checkout and run this
command from the directory containing the reports.

```sh
{
    git -C "$SOURCE" rev-parse HEAD
    sha256sum copy-ir.json copy_service-frames.v first_slice-frames.v \
        native-opt.json native-packet.json native-payload.json native-service.json \
        native-stage0-ir.json packet-ir.json
} | sha256sum
```

Pass `--prepared-native <reports-directory> --prepared-native-sha256 <digest>`
with `--prepared-pilot`. The [staging check](vos/holdfast_native_replay.py#_stage_native)
binds the inventory to the active revision and compares the client bytes
with the checked pilot. Both modes regenerate schema 1 and the projections,
check the proof reports and run the bounded interpreter. Reusing a report
provides no new proof execution.

The current inventory includes the output of `holdfast-parser check-native-opt`
in `native-opt.json`. The [resource check](vos/holdfast_native_resources.py#verify)
uses the frame proofs, register spans and inlining decisions to check
spill and private storage peaks. It checks statement counts at both
packet capacities. With the raw projections, the
[register reader](vos/holdfast_native_registers.py#verify) checks every
function's span under both assignments. The
[caller-save check](vos/holdfast_native_resources.py#_caller_saves)
reconstructs each save, restore and clearing instruction and checks how
many registers each caller needs. The
[service comparison](vos/holdfast_native_service.py#mask_reuse) checks
which callers need rebuilding after the slot mask changes. The
[work counter](vos/holdfast_native_work.py#verify_routes) reconstructs the
statement and call transfer bounds for both clients before and after
optimization. It evaluates both register assignments. The
[package check](vos/holdfast_native_opt.py#_package_reuse) distinguishes a
caller that copied a provider body from one that calls through the link.
These bounds describe IR work. Earlier receipts predate the allocation checks.
The [relocation check](vos/holdfast_native_link.py#verify) reassembles
calls, control frames and the linked word writer from the checked routes.
Pass `--writer-simulator <sail_riscv_sim>` to `holdfast-pin native-ir` to
compare the writer's actual instructions and effects with the
[development caller](vos/holdfast_native_writer.py#compare). It uses the
simulator and profile identities in the packet histories. The output
includes one trace digest per writer input and a separate digest for
the [two-level call](vos/holdfast_native_writer.py#_predict_nested).
That digest covers the linked instructions up to the stop PC. The
development caller replaces the unused stop word with a host exit.
The [writer](tests/test_holdfast_native_writer.py#_writer) and
[nested call](tests/test_holdfast_native_writer.py#_nested) controls
compare the predictions with the recorded Sail digests offline.

Fresh qualifications request `--frames-output` for each schema 2 client.
The [native reader](vos/holdfast_native_ir.py#verify_active) checks the
canonical annotated and erased bytes embedded in the frame proofs against
the export. It reconstructs the erasure sites from the source and checks
the erased program used by the interpreter. It compares the packet access
proof with the ordered arena effects and the extracted service evaluator
with both the frozen caller and refusal controls. During live execution
the [copy order check](vos/holdfast_native_copy.py#_check_order) records
the number of arena accesses before each descriptor read and scalar
store. It checks short-circuit refusals and requires the staging or
delivery and metadata writes to finish before the cursor moves.
The [helper probes](vos/holdfast_native_history.py#exercise) also
check the last stored value of each byte after a trap. The
[successive packet trial](vos/holdfast_stream.py#exercise) runs the
erased validator repeatedly on one arena. It checks the unread suffix,
cursor, accessed bytes and released payload view after each call.
Offline readiness regenerates the expected histories from the frame
sequences and compares their digest with the execution receipt. The
[guard controls](vos/holdfast_native_history.py#guard_controls) deny a
late access on a caller loan or at the physical memory boundary and
check the preceding access sequence and the entire private arena. For
mixed loans, allow shared readers to overlap. Refuse writes into a shared
range and both reads and writes into an exclusively borrowed range.
Restore earlier loans on success and refusal. Offline readiness
reconstructs the expected histories from the retained inputs. The generated
proof units and raw exports stay in the native work directory.

The Q25ba replay exercises two FreeHold clients alongside the frozen packet
and copy workloads.

- [StageInto](holdfast/Stage.hf) borrows writable destination elements and
  uses the iteration index to fetch a prefix of a disjoint source. The
  [host observer](vos/holdfast_stage.py#observe) compiles the plain lowering,
  an instrumented copy and each defect separately. It compares the result,
  entire arena and ordered accesses with an independent model. A duplicate
  source read changes the access log even when it preserves every byte.
  For the native surface index, match both writable element bindings, the
  second loop's index, both conditions and each exit to the exact source
  bytes. The [expression check](vos/holdfast_stage.py#verify_index) also
  matches the negation, comparison, child order and Boolean returns.
  Bind the parser inputs to the reviewed revision. Require the readiness
  tests to reject a moved operand, a dropped exit, a changed binding or
  an index produced from different inputs.
- The [pool comparison](vos/holdfast_pool.py#specs) projects the host
  allocator's transitions onto `check-pool --rocq`. It checks the state
  at refusal, the retained copy and peak and final memory charges. The host
  fixture owns the reader identities and its barrier and sweep sequence.
  It rejects duplicate, fabricated and wrong-holder closes and checks that
  a stale close cannot release a reader after the slot is reused.

#### Offline readiness

`readiness` compares Q25ba, Q25bb and Q35 toolchain and profile identities,
Q35 handoffs, the Q35d reduction, copy-service bindings, packet metadata and
native observations with the active pin. A stale selection needs a refresh.
It reports outstanding producer and hosted checks with `primetime_ready: false`.

For `readiness --portable-bundle <directory>`, provide matching lowered C,
preprocessed input, Clight, assembly, ELF and normalized protected traces.
The [frontend checks](vos/holdfast_frontend.py) compare loan exits, proof
erasure and [guarded additions](vos/holdfast_frontend.py#verify_lowering)
with the source and [producer inventory](vos/holdfast_handoff_census.py).
The [scalar control](vos/holdfast_cold_branch.py) requires rejection of
a single changed instruction even when Sail observations agree. The
[first-slice comparison](vos/holdfast_packet_memory.py) checks ordered arena
accesses and checksum calls against the retained execution. Proof replay
and verification of ELF and CAS bytes require the original inputs.

Offline `holdfast-pin readiness` reconstructs these expectations from the
local source and pool model and checks the retained reports and transcript
digests. Compiling the C and replaying the proofs require the guest.
Add `--switch-cuts` to run the [packet switch](vos/holdfast_packet_switch.py#Switch)
before every protected trace instruction in that same pass. The local
interpreter saves each register according to its tag, clears the bank,
reloads it after a simulated clobber and erases the private window.
It assumes trap banking of the PC and c31, accurate tag selection and
exclusive access to the low 256 bytes of the fixture stack. Unobserved
registers use zero only during the interruption. The JSON scorecard
counts these instructions separately from the recorded Sail retirements.
The installed trap path and its cycle cost remain open.
In the guest, add `--switch-simulator <sail_riscv_sim>` for the
[straight-line comparison](vos/holdfast_switch_sail.py#compare).
The privileged caller banks the window in MTDC, overwrites the cleared
registers and reads back all slots after the scrub. Alternating tag
masks exercise both transfer forms in each slot. A third case saves a
backward sentry. The [host controls](tests/test_holdfast_switch_sail.py#_traces)
compare the complete predicted traces to the recorded Sail digests.

The [copy provider reader](vos/holdfast_copy.py#verify_providers) also
checks the package locks, imported calls and release effects against the
pilot producer. Keep the installed call path and the held-out comparison
under the [adoption decision](../PLAN.md#holdfast-adoption-decision).

The [pin](holdfast-pin.json) keeps full replays for the active clients,
their comparison inputs and tests that verify original manifests. Reader
tests that exercise individual reports use selected records from earlier
revisions. The fixture manifest binds each original file, including the
stored and decoded bytes of native gzip members. Full runs remain in Git
history.
[Historical HoldFast reader fixtures](../docs/implementation/retained-evidence/holdfast-reader-fixtures/manifest.json), SHA256 `cd2752fc6fa375e1e3e1df39c63f8f2f51d628e6eedaaa57a0c9387416d0954e`.

### Offline HoldFast interface export

Run these commands at the FreeHold checkout root. Use a fresh directory for
each export. The comparison leaves that directory unchanged.

```text
python tools/run.py holdfast-interfaces export out/holdfast-interfaces
python tools/run.py holdfast-interfaces check out/holdfast-interfaces
```

Use the parent directory of `freehold/` as the HoldFast workspace. Put
the consumer's own lock and other outputs outside the exported tree.
The [host exporter](vos/holdfast_interfaces.py#run) checks each declaration
against its FreeHold owner on a private snapshot of the inputs.

| HoldFast module | Decoder | Declaration and FreeHold check |
| --- | --- | --- |
| `FreeHold.Ring` | `freehold-ring-v1` | [Ring IDL](../interfaces/ring-reference.json) and [copy-service bounds](vos/copy_service.py#configuration) |
| `FreeHold.Registers` | `freehold-registers-v1` | [Register declarations](../interfaces/device-registers.json) and [reviewed model bindings](../docs/implementation/contracts/device-registers.md#model-correspondence-and-changes) |
| `FreeHold.Packet` | `freehold-packet-v1` | [Packet arguments](../interfaces/holdfast-packet-call.json) and [protected call layout](../docs/implementation/contracts/fixed-packages.md#protected-holdfast-packet-call-layout) |

Each JSON declaration must fit the consumer's limits of 65,536 bytes,
24 nested object or array levels and 8,192 values. Count the root, each
member value and each array element. Keys do not count toward the value
limit. Use UTF-8, Unicode scalar strings, unique keys and integer numbers.
Ring world names must fit the decoder's 64-character limit.

The exporter publishes the declarations' exact bytes and a `math-2`
manifest together in `freehold/v1/` under `out/<workspace>/`. The manifest
maps each input to the named decoder and module. The package has no
authored modules or dependencies. The checker recomputes this tree from
the checkout and refuses missing, extra, aliased or changed files. Both
operations recheck their inputs before returning success and report
SHA-256 digests for the inputs and package files. Neither operation runs
HoldFast, visits a sibling checkout or updates the [pilot pin](holdfast-pin.json).

In a HoldFast checkout with interface mapping support, replace `WORKSPACE`
with the exported directory and run the following commands. Use the
standalone `freehold` package as the lock root.

```text
python tools/run.py holdfast-parser lock-package WORKSPACE freehold v1 --output interfaces.lock
python tools/run.py holdfast-parser check-freehold-interfaces WORKSPACE interfaces.lock > interfaces-report.json
```

The second command uses Rocq to check ring bounds and slot indexing
modulo capacity, block register directions and the packet descriptor
extent. Copy the lock and UTF-8 report to the FreeHold checkout's `out/`
directory, outside the workspace. Run the following read-only comparison.

```text
python tools/run.py holdfast-interfaces compare out/holdfast-interfaces --lock out/interfaces.lock --report out/interfaces-report.json
```

Each lock, report and linked bundle must be a regular file under `out/` of at most 1 MiB.
`compare` checks the export again and reconstructs the standalone package instance,
typed definition digests and UTF-8 byte ranges from the FreeHold inputs.
The [mapped unit reader](vos/holdfast_interface_review.py#_mapped_unit)
also reconstructs the Gallina for each natural number and Boolean from
the same declarations. It checks each unit digest, including the source
identity, module namespace, binder numbers, result types and literal values.
It matches the report to the exact lock and input bytes, checks the ring
end of each copy-service link and rejects overlaps between distinct
copy-source ranges. It requires a kernel-checked report of
`copy_bounds`, `slot_modulo`, `block_direction` and `packet_extent` with
no assumptions. A successful comparison establishes local consistency only.
HoldFast owns lock and proof replay. FreeHold does not authenticate the producer.

To verify both sides of each link, copy the exact bytes of HoldFast's
`examples/copy_service.hf` into `out/copy_service.hf` and add
`--copy-source out/copy_service.hf` to either comparison. The source must be
a regular UTF-8 file outside the export, at most 65,536 bytes. The
[comparison](vos/holdfast_interface_review.py#compare) matches its
digest to the standalone report. The [source reader](vos/holdfast_interface_review.py#_copy_origins)
checks the typed bounds against the ring.
It follows the `SlotIndex` mask and guard and checks the opcode order, named
limits and default in both `SpecPayloadLimit` and `PayloadLimit`. The
[controls](tests/test_holdfast_interfaces.py#_copy_comparison) redirect a
mask to a comment and exchange equal-valued limits. Only a source check
returns `checked_copy_origins`. The reader recognizes the reviewed forms
with line comments. Quoted literals, block comments and division are
outside this profile. The full language check stays with HoldFast.

The [lock reader](vos/holdfast_interface_review.py#_producer) checks each
parser format's [source inventory](vos/holdfast_frontend.py#parser_inputs),
the Menhir revision and archive digest formats, and the `ocamllex` version
against `ocamlc`. Native builds require a matching `ocamlopt` version and
identify the loader and shared libraries in `parser_runtime_sha256`.
Bytecode builds identify `ocamlrun` and repeat its digest in `ocamlrun_sha256`.
Mixed inventories fail comparison. HoldFast checks the runtime files during
replay. FreeHold requires the same producer in both locks.

Run `python tools/run.py test --only test_holdfast_interfaces` to check the
reader against the export from FreeHold `b5d940121` and the lock and report
returned by HoldFast `e81775977d77d8dfe36a05e1ec3507ec1404501e`.
The test detects changes to the interpretation of those historical bytes
even when the current declarations or pilot pin have changed.
[HoldFast interface mapping fixture](../docs/implementation/retained-evidence/holdfast-interfaces-e817759-20261220/manifest.json), SHA256 `e7788eabe18622d5d902fc8537cc25d6f723bf109ac5b1a8a9e9fd564f00e291`.

To check an importing client, copy the export to a separate `CLIENTS`
workspace. Put HoldFast's `examples/interface-packages/review/` beside
`freehold/` in that copy. Run the following commands in HoldFast.

```text
python tools/run.py holdfast-parser lock-package CLIENTS review v1 --output review.lock
python tools/run.py holdfast-parser check-assurance CLIENTS review.lock --preset safe --replay-rocq > review-assurance.json
python tools/run.py holdfast-parser build-package CLIENTS review.lock --linked-proofs --output review-bundle.json > review-build.json
```

Copy the lock, both reports, the bundle and the reviewed `examples/copy_service.hf`
to FreeHold's `out/` and include them in the comparison.

```text
python tools/run.py holdfast-interfaces compare out/holdfast-interfaces --lock out/interfaces.lock --report out/interfaces-report.json --client-lock out/review.lock --client-report out/review-assurance.json --client-build out/review-build.json --client-bundle out/review-bundle.json --copy-source out/copy_service.hf
```

The [client reader](vos/holdfast_interface_review.py#_client) rebuilds
the lock from the standalone producer and package, and the reviewed
`Review.Interfaces` manifest and source digests. It checks Safe coverage
of every mapped definition, the client declarations and the reported
kernel proofs of `Slot` and `Boundaries`. It requires explicit empty lists
of foreign grants and requirements. Only the retained `5a30781` client
lock predates both inventories.

For each imported definition the reader reconstructs the signature,
including the type's position in the [mapped source](vos/holdfast_interface_review.py#_projection).
It recomputes the claim binding using that signature, the module's Gallina
digest from the standalone report, the client lock and dependency closure,
the Safe policy and the reported assurance engine. This detects claims
exchanged between equal payload limits even after the claim list is rehashed.
With `--client-build`, the reader also checks graph order, file names and
instances, matches imported source and Gallina digests to the standalone
report and verifies the client's own claim bindings. HoldFast owns kernel
replay and source navigation.

Add `--client-bundle` to [check the linked files](vos/holdfast_interface_review.py#_client_bundle)
against that build. The reader checks file order, hashes the UTF-8 bytes of
the shared prelude and every unit, and verifies the client's declared source,
namespace and imports. The [comparison](tests/test_holdfast_interfaces.py#_bundled_comparison)
checked the full bundle and the copy source against an export from
FreeHold `5ccef0cb6`.
The receipt keeps their digests. Rechecking those bytes requires the
external files. The [file controls](tests/test_holdfast_interfaces.py#_bundle_files)
use local stand-ins for the prelude and client body.
[HoldFast linked proof bundle and interface comparison at `fd5e173`](../docs/implementation/retained-evidence/holdfast-interfaces-fd5e173-20261229/manifest.json), SHA256 `0d9e2289507fbd132121a22b1c692bdb348df709633a212b38ebf799d460f004`.

The [bundle comparison](tests/test_holdfast_interfaces.py#_compare_bundle)
also checks the copy source with occupancy and generation postconditions
against the same declarations. Its parser inputs and copy source must
match the [reviewed producer inventory](vos/holdfast_handoff_census.py).
The linked client uses the new frontend. Substituting the prior lock or
build report must fail even when the mapped values agree.
[HoldFast interface and copy postcondition review at `76297bf`](../docs/implementation/retained-evidence/holdfast-interfaces-76297bf-20261230/manifest.json), SHA256 `b5ac94950e0dc669c558e808dc49d8ad02e27d0593077c460c740922ef14ffc0`.

The [client reader](vos/holdfast_interface_review.py#_client_terms)
reconstructs the slot proposition with its quotient and remainder witnesses,
the two imported-field tests and the ordered boundary assertions with their
reflexivity proofs. The arithmetic support and slot proof must match the
reviewed bytes. The live comparison checked the four interface laws and
the linked client's claims against a fresh export.
[HoldFast interface witness and boundary review at `5827a8a`](../docs/implementation/retained-evidence/holdfast-interfaces-5827a8a-20261231/manifest.json), SHA256 `692997ddd3a3c4358aad08a4cef916950f20a4fdd1470ee0a969c9753906862d`.

For each join, append `--reviewed-revision <full-holdfast-commit>` to
the linked comparison. The [producer check](vos/holdfast_interface_review.py#_reviewed_producer)
uses the selected handoff to check the parser, assurance engine, reviewers
and copy laws. It [recomputes the frontend identity](vos/holdfast_copy.py#frontend_digest)
from the same sources. Without the option the comparison checks agreement
within the supplied records. The fresh export matched the prepared client
and copy source under the selected producer.
[HoldFast interface and producer comparison at `d1c0dda`](../docs/implementation/retained-evidence/holdfast-interfaces-d1c0dda-20261231/manifest.json), SHA256 `5ef509332beaed3bb70d1d3de0c4c9000026ed3ab0a074b3c85f7d1af57a9098`.

The [producer controls](tests/test_holdfast_interfaces.py#_reviewed_sources)
reject the previous frontend even when the parser inputs agree and the
report carries the recomputed lock digest. The linked client and copy
locations matched the fresh export at the reviewed revision.
[HoldFast interface and linked client comparison at `a756d08`](../docs/implementation/retained-evidence/holdfast-interfaces-a756d08-20261231/manifest.json), SHA256 `e1f70abea8933284ccb4701c02b6595f7be8627abb8dace5722de8f66c0fa165`.

The [inspection environment comparison](tests/test_holdfast_interfaces.py#_check_reviewed_sources)
checks the parser inputs and package frontend independently. Substituting
either identity from the previous lock fails even after recomputing the
lock digest. The linked client and copy source matched the fresh export.
[HoldFast interface and parser input comparison at `4004a2d`](../docs/implementation/retained-evidence/holdfast-interfaces-4004a2d-20261231/manifest.json), SHA256 `cc597efeb15e88c805cefc2e4439a02ad0d80f48d2b121b7d93a328bc7b52b6e`.

The fresh export and linked client matched the package frontend with
the loan solver included. The [producer check](vos/holdfast_interface_review.py#_reviewed_producer)
also matches the parser, runtime, build tools and Python to the packet
receipt. Menhir may use a different build root. The [interface controls](tests/test_holdfast_interfaces.py#_check_reviewed_sources)
reject an omitted solver, the previous solver and substituted tool digests
even when the standalone report matches the changed lock.
[HoldFast interface and loan solver comparison at `4396493`](../docs/implementation/retained-evidence/holdfast-interfaces-4396493-20270101/manifest.json), SHA256 `98e253fe4ad4a76093e1deda3ee11326146459c1b5577e850f7cfa38881719e1`.

The [linked comparison](tests/test_holdfast_interfaces.py#_linked_comparison)
checks the proofs of `Slot` and `Boundaries` and the definitions of
`ReadsStatus` and `ContainsPermission` against the linked unit. The live
comparison also checked the copy source against a fresh export at `0605006f0`.
[HoldFast interface, linked client and copy-source comparison at `64253b0`](../docs/implementation/retained-evidence/holdfast-interfaces-64253b0-20261229/manifest.json), SHA256 `1d41c19509d08d254cb762c3a36ac79ca32a909d6245a090330b2f117a58aef8`.

The [earlier comparison](tests/test_holdfast_interfaces.py#_prepared_comparison)
checks that the export still matches the earlier native package, rejects
the previous client lock and matches the recorded source locations to the
report. Rechecking the source requires the external file.
[HoldFast interface and copy-source comparison at `b8b4875`](../docs/implementation/retained-evidence/holdfast-interfaces-b8b4875-20261229/manifest.json), SHA256 `34eab659a97a5acb1ad0ffff93f3feedd6e5c63ef6a8f454caa7ebf1d9ff43f1`.

The [native parser controls](tests/test_holdfast_interfaces.py#_native_comparison)
reject stale bytecode claims and substitutions of each mapped proof unit.
[HoldFast native parser interface comparison and client replay](../docs/implementation/retained-evidence/holdfast-interfaces-c010e0b-20261228/manifest.json), SHA256 `12b9eddb14e8ab7332dbe8406e5e43109c089b81906506f21467baed759fcde2`.

The bytecode fixture includes the UART declarations that moved the block
register fields without changing the mapped definitions. Its previous
input and both previous locks failed comparison.
[HoldFast interface comparison and client replay at `36bfa91`](../docs/implementation/retained-evidence/holdfast-interfaces-36bfa91-20261227/manifest.json), SHA256 `32fa4972316af87e6cce4a59a92a8b1b91a2d8df02b5adf8a9a3d8ecd34c7a70`.

The earlier register input is retained with the
[HoldFast interface comparison and client replay at `aa48543`](../docs/implementation/retained-evidence/holdfast-interfaces-aa48543-20261224/manifest.json), SHA256 `6420d02f500969a52da6f7eb3c120d0e1c1659afb520de63ec54085856dcc376`.

The test for the earlier client lock uses the same export in the
[comparison at `5a30781`](../docs/implementation/retained-evidence/holdfast-interfaces-5a30781-20261221/manifest.json), SHA256 `024a7af30447aa64947510b869d8ca70c7bd47f6cccd5f42df534fbb371c6108`.

These projections carry no MMIO or call authority. They cannot discharge
receiver validation, prove device behavior or qualify an installed component.
The [adoption decision](../PLAN.md#holdfast-adoption-decision) still requires
independent comparisons.

## Running them

EditorConfig defaults to UTF-8, LF and final newlines and defines whitespace and
Python/YAML indentation. Markdown keeps hard-break spaces and patches keep context
whitespace. Imported trees, retained evidence, outputs and nested worktrees keep
their own settings. Git owns checkout normalization, byte-preserving exceptions
and untracked exclusions. Generators and checks own their bytes and verdicts.
[Editor defaults](../.editorconfig) · [Attributes](../.gitattributes) · [Ignore rules](../.gitignore)

Install the pinned Python and uv releases natively on both Windows
and WSL. The runner manages environments and packages.
[Version declarations](pyproject.toml) · [uv installation](https://docs.astral.sh/uv/getting-started/installation/)

Keep `required-version` exact. Patch releases can change lockfile bytes,
`setup-uv` takes the highest release in a range, and guest bootstrap checks
equality. Move the pin for relevant fixes or coordinated refreshes. Update the
manifest and both shared binaries together. Checkouts with the old pin stop
until updated. [Guest bootstrap](ci/bootstrap_guest.py)

The three-day `exclude-newer` cooldown gives new files time to be reported or
yanked. The lock stores `exclude-newer-span = "P3D"` and an inert timestamp.
`uv lock --check` and `uv run --locked` compare spans without reapplying the
current cutoff. With unchanged inputs, `uv lock` without `--upgrade` keeps the
bytes. Upgrades and changes to pins, dependencies or cooldown trigger resolution
and can replace an excluded locked release with an older eligible one.
[Lock options](uv.lock)

Install a missing interpreter with the platform installer or
`uv python install --no-config --default <major.minor.patch>` using
`requires-python`. Put the selected `python` on Windows PATH and `python3` on
both the interactive and root non-interactive WSL PATH. Ubuntu 26.04's
distribution-managed interpreter can coexist with the project interpreter.
Put uv on those paths too. Normal commands keep `python-downloads = "never"`.

The runner selects an installed matching interpreter. Ordinary commands,
including `check` and `gate --docs`, install the locked runtime packages.
The full gate, tests, typecheck, Python preparation, provisioning and fanout
completion also need the `dev` group. They use a sibling environment so an
exact runtime sync cannot remove tools from an active development command.
Children can reuse a settled development environment for the same checkout,
manifest and lock. [Launcher](run.py#main) · [Environment selection](vos/toolenv.py#bootstrap)

Each checkout shares only the manifest, lock and per-OS uv download cache
with other checkouts. For WSL on a Windows checkout,
`PYTHONPYCACHEPREFIX` sends bytecode to the guest lane's `pycache`; the outer
bootstrap uses `-B` to avoid competing over `__pycache__` across 9p.
[Environment paths](#where-a-file-lives-and-which-lane-touches-it)

The [worktree command](#updating-gitfanout) uses the pinned Python standard
library and Git directly. So do `fanout status`, `fanout init` and
`fanout integrate`. `fanout complete`, `fanout finish` and direct `check.py`
require a current lock before dispatch so the validation tools are ready.
Children inherit the environment. Read-only gates write only ignored
environments and caches.

### Local examples

Use the examples that match your change under the
[local check schedule](#check-scheduling-during-fan-out).
The script can also run by absolute path and locates its own checkout.

```console
$ python tools/run.py help
$ python tools/run.py test --only test_lanes
$ python tools/run.py selftest --rule K-110     # requires a clean checker baseline
$ python tools/run.py blast --field spatial_safety
$ python tools/run.py coread                    # list pending pairs
$ python tools/run.py coread --show R-15-073c   # read both texts
$ python tools/run.py coread --show --all       # read all pending pairs
$ python tools/run.py coread --where R-15-073c  # locate both texts
$ python tools/run.py coread --bless R-15-073c  # record agreement after review
$ python tools/run.py view                      # read the spec with its register entries
$ python tools/run.py rtl provenance
$ python tools/run.py rtl filelist
$ python tools/run.py testrig protocol
$ python tools/run.py oracle list
$ python tools/run.py oracle emit --spec keccak
$ python tools/run.py seed list --file model/model/core/cap_common.sail
$ python tools/run.py ring emit                 # regenerate the ring contract
$ python tools/run.py ring check                # compare against the tracked contract
```

Use [Guest CI](ci/README.md) for `model build` and its bundled CTest suite.
QuickChick switch checks use the [hosted instrument route](ci/README.md#instrument-switch-route).

```console
$ python tools/run.py provision --check          # report the state of every prerequisite
$ python tools/run.py provision --only gate      # probe host-gate prerequisites
$ python tools/run.py model typecheck
$ python tools/run.py model bundle               # regenerate the model's own bundle
$ python tools/run.py model bundle --check       # verify the tracked bundle
$ python tools/run.py model rocq                 # the canonical Rocq term and its identity
$ python tools/run.py model lane                 # where this checkout builds
$ python tools/run.py model wait                 # wait for the build verdict
$ python tools/run.py model oracle
$ python tools/run.py model corpus cap-memory
$ python tools/run.py model devicetree
$ python tools/run.py model reference
$ python tools/run.py model trace-diff --corpus --min-matching-records 67
$ python tools/run.py rtl install                # verified release in the project toolchain prefix
$ python tools/run.py rtl lint                   # lint authored RTL
$ python tools/run.py rtl vectors                # generate Sail reference vectors
$ python tools/run.py rtl crosscheck             # compare RTL against those vectors
$ python tools/run.py rtl elaborate --background
$ python tools/run.py rtl wait                   # read the elaboration verdict
$ python tools/run.py testrig handshake          # the emulator, over RVFI-DII
$ python tools/run.py testrig run --seeds 100 --defect none
$ python tools/run.py testrig run --defect tag-dropped --shrink
$ python tools/run.py testrig bridge             # compare packets and traces
$ python tools/run.py testrig gpr-probe --controls  # framed writes from the staged scalar register file
$ python tools/run.py oracle vectors --spec capformat
$ python tools/run.py quickchick vectors         # enumerate Gallina test vectors
$ python tools/run.py quickchick freeze          # compare freeze models
$ python tools/run.py seed coq --sample 20
$ python tools/run.py seed sail --spec keccak --sample 14
```

The dispatcher uses WSL's default distribution. After installing another
distribution, check `wsl -l -v` and use `wsl --set-default <distribution-name>`
to select the toolchain installation. The tools require no specific distribution.
[Current host configuration](wsl-migration.md#current-host-status)

`rtl elaborate` retains its curated and stock Verilator diagnostics in
`rtl-elaborate/curated.log` and `rtl-elaborate/baseline.log` under the native
lane root. The curated arm fails on width truncation and expansion in authored
RTL or on changed lines of staged imports. The [RTL lane in Guest CI](ci/README.md)
checks standalone RTL and the model comparison without this imported-core step.

`run.py model build` writes its complete hosted run to a log. Its
`--background` form detaches and returns the log location. Use `run.py model wait`
to wait on the lane lock and read the completion verdict; an `ALL_DONE` marker
alone cannot establish that the build and its current receipt passed. Ninja edge
lines give seconds since the build began. When the recorded memory budget permits,
the Sail test `smt_properties_rv64d` starts after configure alongside compilation,
with a private Sail memo. The CTest stage collects that early run and the rest of
the suite, and the evidence sweep sums their tallies.

`run.py test` reserves slow cases for `--slow`. Spawned workers isolate module
overrides, patches and output. Restore temporary state for later modules in the
same worker. Workers import modules locally, so callbacks can be closures.
Cases run sequentially within a module. Reports preserve module order, include
output for failing modules and tracebacks for case or load failures, and count
slow/lane skips and empty modules. Intentional empty shard shares succeed.
`--jobs N` caps concurrency, defaulting to available CPUs up to eight.
`--native-controls` selects only slow toolchain cases and requires a guest
toolchain and a nonempty selection. Guest CI runs it serially after model evidence.

For `model trace-diff`, `--min-matching-records N` (`--floor N`) reports a
regression if the traces diverge before N matching records. Each executor
has an instruction cap set by `--instruction-limit N` (`--limit N`) and a
time limit set by `--timeout SECONDS`. A timeout yields a SHORT finding.

`model corpus --refresh` rewrites manifest record counts and trace digests.
Use it only for intentional manifest edits. Investigate failures before refreshing.

`model corpus --capability-traffic` runs the existing `cap-memory` and
`cap-revoke` members and reports completed capability accesses after the normal
exit and manifest checks. Name either member to narrow the run. The report joins
the assembled instruction sites to the commit trace and distinguishes read tags
from result tags. [Capability workloads](../docs/assurance/differential-corpus.md#97-generated-workloads-that-complete-capability-memory-accesses)

Add `--workload-pairs N` to run two generated ordinary-fetch ELFs after both
members pass. Each arm alternates `N` store/load pairs across the same two
aligned granules, with `N` from 2 to 64. The receipt and checked input and trace
files go in a fresh directory under the selected output path. This run reports
observed functional events. Target timing uses a qualified executor and its
own observation path.

Full `model corpus` adds write/reopen and flush/reopen across emulator processes,
retaining programs, traces, images and event receipts in a fresh lane directory.
Either campaign can fail the command. The manifest tally covers its own programs.
`--persistence-only` isolates the persistence check and refuses named members,
`--assemble-only` and `--refresh`. [Persistence campaign](vos/block_persistence.py)

`model typecheck` inherits `sail --just-check` output. A silent exit 0 passes.

`coread --bless` writes one requirement per line in `tools/co-read.json`.
Disjoint blessings merge. Resolve conflicts by hunk to keep other blessings,
then run `coread --show` and `--bless` on each conflicted pair's merged text.

### Host tool discovery

Sandboxed PowerShell can hide executables or their parent directories despite
`PATH`. Check `Get-Command git,python,uv` and access to the user's
`AppData/Local/Microsoft/WinGet/Links/git.exe` and
`AppData/Local/Programs/Python/` installations. If blocked, use the execution
tool's escalation and repeat discovery in the assigned checkout. Keep existing
installations, system `PATH` and host/guest placement.

## One toolchain, several checkouts

For host status, backups and architecture-dependent restoration, see the
[WSL migration guide](wsl-migration.md#current-host-status).

Each checkout has a **lane** for its CMake cache, simulator and logs. The
linked checkout's `.git/worktrees/` metadata name sets
`/root/build/lane-<name>/`. Lanes share installed tools and M0.4's pinned
stock oracle tree, which has its own lock. `run.py model lane` reports paths,
filesystems and active builds. `sweep`, `corpus`, `trace-diff`,
`devicetree` and `reference` use the current lane.

The WSL keepalive runs from its native pidfile directory so Windows can retire
a checkout during a lease. [Launch requirement](ci/failure-prevention.md)

A lane build holds an exclusive `flock` until exit. After release,
`run.py model wait` checks the log and, if all stages passed, the receipt.
Missing, malformed, unsuccessful, incomplete and stale receipts fail.
Freshness binds sources, tools, options, artifacts and logs.

`emit` locks its CMake tree. `typecheck` locks Sail's writable SMT memo.
`oracle` locks the shared tree for updates. `trace-diff` holds a shared lock
on live simulator inputs. `corpus` writes ELF images in its own lane.

On first use, `build`, `emit` and `bundle` seed the lane before configure.
The model command selects donors and records evidence. It copies riscv-tests
after manifest verification and copies separate SMT memos for the build,
property tests, typechecking and `smt`, because Sail rewrites them.
[Download verification](../THIRD-PARTY.md#fetched-at-build-time) · [Corpus library](vos/model_corpus.py)

## Where a file lives, and which lane touches it

Keep Windows sources and evidence exports on NTFS. WSL reads sources under
`/mnt/<drive>` and writes build outputs on native storage. A developer
working entirely inside WSL can keep the checkout there too. Inspect paths
and filesystems with `run.py model lane`.
[WSL filesystem guidance](https://learn.microsoft.com/en-us/windows/wsl/filesystems#file-storage-and-performance-across-file-systems)

| What | Where it sits | Who touches it, and from which side |
| --- | --- | --- |
| The checkout and worktrees under `.worktrees/` | The Windows filesystem, at the path the editor opens | The editor and host gates use native paths. WSL reads sources across `/mnt/<drive>` |
| Python environments | Windows uses `out/venv-win32`, native Linux uses `out/venv-linux` and WSL reading a Windows checkout uses `<lane_root>/venv-linux` with `<lane_root>/pycache`. Add `-dev` to the environment name for development tools. | That checkout's `run.py` bootstrap, on the filesystem native to its interpreter |
| Build trees, fast trees, SMT memo caches, and the work directories of the bundle, oracle, seed, QuickChick, RTL and evidence loops | `/root/build`, in a `lane-<name>` directory per linked worktree | Guest loops only; no host tool opens them |
| Logs | `/root/logs`, the lane in the file name | Guest loops write them; a person reads them through `run.py model wait`, `run.py rtl wait` or `wsl -e cat`, never through a host tool pointed at the share |
| The opam switches, the pinned solver, ccache | `/root/.opam`, `/root/z3-<version>`, `/root/.ccache` | The guest toolchain |
| Proof staging, compiled `.vo`, audit scratch, lock and full `proofs/proof-evidence.json` | `<lane_root>/proof-gate/` | The proof gate, `proofs status` and `proofs export`, reached through the guest hop; source identities still bind the original checkout |
| Portable [proof receipt](../proofs/proof-evidence.json) | `proofs/proof-evidence.json` in the checkout, tracked by Git | Successful proof runs and `proofs export` publish it atomically; `proofs export --check` compares it with the native run |
| Exported evidence in `out/evidence/` and tracked generated artifacts | Inside the checkout | The evidence exporter and artifact generators; host readers consume their explicit outputs |
| Disposable agent scripts, probes, notes, captures and commit messages | A unique session directory under the system temporary directory, outside repositories and worktrees | The agent's host tools; native diagnostics use an explicit absolute temporary working directory |

On Windows, get the temporary root from `[System.IO.Path]::GetTempPath()`.
Preserve inherited system and profile variables. Isolate child `TEMP` and
`TMP` when needed. For COM activation, set both the PowerShell location and
`[Environment]::CurrentDirectory` to the temporary directory, then restore
both in `finally`. Resolve output paths before launching and reject relative
paths and unexpanded `%NAME%` tokens. Correct the launch configuration if it
creates a literal `%SystemDrive%` or `ProgramData/Microsoft/Windows/Caches`
tree in the checkout.

On the 2026 Snapdragon X Elite test host, CMake reconfigure took
17.0–20.4 s over `/mnt/c` and 0.9–1.1 s on ext4. A status query
with submodules excluded took 3.2 s from WSL and 0.14 s from Windows.
The Windows checker took 1.0–1.6 s over NTFS and 11.4–18.5 s over
`\\wsl.localhost`. The measurement record is in
`git show 1bdf14fa:tools/vos/env.py`.

- Create Windows worktrees from the host. Keep them off `\\wsl.localhost`,
  where host Git requires `safe.directory` and the checker pays the 9P penalty.
- Run repository queries on the host. Guest build commands use Git where
  needed, such as `git describe` for configure and `git ls-files` for receipts.
- Keep `VOS_BUILD_ROOT` and `VOS_LOG_DIR` on native ext4.
  `run.py provision` refuses roots on `/mnt/` or tmpfs. WSL idle termination
  clears `/tmp`.
- Restrict guest writes into the checkout to designated commands.
  Reserve it for `seed properties` while it mutates `model/`.
  `model bundle` writes the tracked bundle. Successful proof runs and
  `proofs export` publish the portable receipt.
- Lane names are lowercase. NTFS ignores case, while ext4 distinguishes it,
  so [.gitignore](../.gitignore) excludes both `.Codex` and `.codex`.

## The lane as a fact list, and what no provisioner reaches

[run.py provision](vos/cli/provision.py) checks the toolchain and lane layout. Its `FACTS` table declares each dependency's consumer, source of truth, probe and optional installation command. It covers opam switches, the pinned solver and checkers, Python, distribution packages, per-lane memo caches and native guest output placement. **Versions and switch names come from their defining artifacts**, and [pyproject.toml](pyproject.toml)'s `requires-python` owns the Python release. Historical completion records retain their original measurements. The [opam snapshots](opam/README.md) record complete package resolutions, including the lowering experiment's separate switch and [installation recipe](bedrock2-lowering/README.md).

The prover and model toolchains build natively in the guest. WSL Containers (`wslc`) are declined without a revisit condition: they retain the Windows-filesystem crossing described in the [placement table](#where-a-file-lives-and-which-lane-touches-it), and would introduce an environment absent from Guest CI. The [M1.5 completion record](../docs/implementation/completion-log.md#m15-run-the-certicoq-to-wasm-oracle) records that decision.

Python and uv must already be installed. The runner synchronizes locked Python packages before provisioning, so those rows need no separate recipes. `--apply` executes only declared commands. It cannot replace its own interpreter; cache isolation requires separate copies, not deletion of a warm cache.

`run.py provision --install-opam` uses the verified installation and root-creation routes in [vos/opam_client.py](vos/opam_client.py). It installs the reviewed client only when none is on `PATH` and doing so cannot upgrade an older root. It creates a missing root before switch recipes run. Earlier rows install the required distribution packages; if any prerequisite remains missing, root creation names it and refuses before installation.

The command never replaces an installed client. It modifies an existing root only when it matches a partially completed creation route: the root must use the reviewed format, contain exactly an initial sequence of the route's repositories at their declared URLs, retain the first repository's metadata stamp, and leave at least one required repository unfetched. Completion runs only the remaining steps; it skips `opam init`, which would rewrite shell setup.

Other client/root problems are reported without a repair plan: a different client release; a missing client over an older root; or a root with no format, a newer format, a required repository missing or at the wrong URL, or missing repository metadata. Switch installation is also blocked by a different client release or an older root format. The reviewed client can irreversibly upgrade an older root on its first write, or even its first read when an in-memory upgrade is insufficient, so that migration requires a deliberate step.

[Guest CI bootstrap](ci/README.md) uses the same route to create an isolated opam root and install the Sail and proof snapshots with native prerequisites. CertiRocq has a separate [native recipe](wasm-oracle/README.md#build-and-run) and [hosted qualification](wasm-oracle/README.md#hosted-oracle-qualification).

The [oracle archive preparation](ci/oracle_archives.py#prepare) seeds the private
native and Docker caches with the original releases. It verifies Menhir from
the opam cache and Flocq from the [openSUSE archive](https://api.opensuse.org/public/source/openSUSE:Factory/flocq?rev=37645c6bb76a550c19d43d957cd52ab4)
against the frozen recipes. The GitHub rename of WasmCert-Coq changed the
directory prefix in its release archive. The bootstrap verifies the renamed
archive, restores the original Git tar headers without extracting files, and
uses GNU gzip to reproduce the exact compressed bytes. Only an exact match
with the original opam digest can enter the cache.

The report lists two external settings as **not reached**: WSL2 memory reclamation, configured per user across distributions, and whether editing happens on the host or in the guest. Neither affects the verdict. [vos/env.py](vos/env.py) uses the same boundary for the idle timer.

## The three generators, and what each answers

Validation is generated wherever an oracle exists. The three standing instruments
below cover model inputs, mutation sensitivity and Gallina inputs; their owning
findings explain the blind spots each addresses.

| Generator | The finding it answers | What it does |
| --- | --- | --- |
| [run.py oracle](vos/cli/oracle.py) | **M0.12**: its corpus found an encoding defect that `$[test]` harnesses cannot reach because `$[test]` calls `execute` on an already-decoded AST and never decodes raw instruction words | Reads a JSON spec naming model sources and an input domain, emits and compiles a Sail harness, and runs it over the domain |
| [run.py seed](vos/cli/seed.py) | **M0.8d**: a hand-written property never ran because the test harness executed alphabetically and an earlier failure aborted the binary first | Applies systematic mutation operators across Sail or Gallina sources and checks that an oracle detects each live mutant |
| [run.py quickchick](vos/cli/quickchick.py) | **M0.8d** (in Gallina): known-answer vectors caught two transcription defects that had no corresponding structural property | Exercises Gallina definitions via exhaustive enumeration in the proof switch and seeded QuickChick random testing in the QuickChick switch |

Every mutant run classifies each mutant into one of four disjoint verdicts via [seeded.py](vos/seeded.py):

- **Stillborn:** Failed to compile; the oracle never ran, so nothing is decided about oracle sensitivity. Stillborn mutants are excluded from the live denominator so they cannot inflate mutation scores.
- **Killed:** Compiled and changed the oracle's verdict (or raised an uncaught runtime exception in a QuickChick set that passed at baseline).
- **Survived:** Compiled and left the oracle's verdict unchanged. This is a finding: the oracle does not cover the mutated site.
- **Undecided:** A Gallina compile or QuickChick execution hit a per-file timeout, died on a signal (such as OOM), or terminated with an unclassifiable runner status. Undecided mutants are journaled with their cause and fail the run because the population was not fully decided.

Gallina mutation scores measure how often the proof or executable oracle detects
changes to definitions. During proof review, compare each definition with its
cited register entries. Check for arbitrary numeric constants, a queue where the
register specifies only readiness, a total function where the register permits
refusal, and equalities that replace bounds.

`run.py selftest` uses mutants authored per rule in `check-registry.json`. If a
mutation's target text is missing from the corpus, selftest reports a failing
**unseeded** verdict. Table-driven rules such as K-88 need a mutant for each distinct
reader row so that new rows receive the same coverage. See [selftest](vos/cli/selftest.py)
and [the common verdicts](vos/seeded.py).

`seed`'s three subcommands reflect their compilation cost: `seed coq` runs the prover on a Gallina file, `seed sail` compiles a small subset of Sail files for an oracle spec, and `seed properties` re-emits and recompiles the full C simulator. **`run.py seed properties` temporarily mutates `model/` in place**, verifying byte-for-byte restoration after each mutant and rebuilding the lane's build tree before exiting. **Nothing else may read or write the checkout while `seed properties` runs**, or concurrent `git add`, `check.py`, or `selftest` invocations will observe a mutated `model/` tree.

## Generated host tests

The development environment includes Hypothesis. The
[test helper](tests/harness.py#run_generated) runs explicit examples first,
generates a bounded deterministic sample and shrinks failures. A private
temporary directory isolates its cache. Keep a minimized failure as an explicit
regression when repairing the implementation.

- Run `python tools/run.py test --only test_schema` for
  [schema comparisons](tests/test_schema.py#_generated_comparisons). Both
  adapter paths must preserve the Python oracle's decisions and ordered
  diagnostics after a referenced definition changes.
- Run `python tools/run.py test --only test_package_admission` for
  [generation histories](tests/test_package_admission.py#_generated_histories).
  The last committed subject determines reuse after restoration. The tests
  vary location, source, policy and failures and check which verifiers ran.

### Checking saturation, interruption and recovery

Use `python tools/run.py test --only MODULE` for these bounded host cases.
The [qualification plan](../PLAN.md#q49) keeps installed evidence separate.

- `test_ring_capacity` fills both [declared rings](../interfaces/ring-reference.json)
  through wrap. Unread replies retain their slots across cancellation.
  [Timed copy replay](../docs/implementation/contracts/roster-measurement.md#checking-the-served-visit-for-every-publication)
  checks the observed service visits and caller reads on both placements.
- `test_desktop_composition` exercises [paired launches](../docs/implementation/contracts/product-gate.md#launch-order-under-pool-pressure).
  The local floor must fit in both classes together or leave both unchanged.
- `test_storage_patrol` interrupts [patrol](../docs/implementation/storage-recovery-policy.md#patrol-across-short-sessions)
  at persistence boundaries. `python tools/run.py storage-index --json`
  reports the maximum visits over the generated histories.
- `test_replay_record_recorder` checks that the [sentinel fixture](vos/health_reports.py)
  sees a lost report after the producer falls silent. Rechecking current
  health cannot repair a missing replay record.
- `test_tal_copy_origins` checks [loop bounds](vos/tal_copy_induction.py#affine)
  against small-width executions and changed charges. `test_tal_copy_wire`
  checks the byte range and charge together in detached replay.

## JSON Schema validation

[The shared validator](vos/schema.py) uses `jsonschema-rs` for eligible
decisions and [ordered findings](vos/schema_diagnostics.py). Strict readers
bind Draft 2020-12 and require decoded integers. [Sail configuration](vos/config.py)
selects the declared draft, including its integer policy. The cache separates
these bindings. Private schemas can reuse a binding with `owned=True`. For
mutable schemas the default checks the current contents on each call.
Use `findings` for paths and messages. A rejection through `iter_errors`
requests full Python exception objects. Unsupported schemas, values and
ambiguous diagnostic sets also use `jsonschema`. Both engines resolve
references offline.
The focused controls include integral floats, decimal multiples, large integers
and regex behavior. Full native census timing stays with its hosted contract.
[Compatibility and Rust-only migration](jsonschema-rs.md) ·
[Schema controls](tests/test_schema.py) · [Hosted performance checks](performance.md)

## Release assembly and dependency advisories

For [R-13-029](../docs/requirements-register.md#13-packaging--supply-chain),
the release producer supplies an inventory outside the staging directory. The
inventory has `schema: 1`, `name`, `version`, `files` and `components`. Its
`files` mapping names each shipped path and gives its `sha256`, `kind` (`payload`
or `proof`), and incorporated `components`. Its `components` mapping keys each
incorporated component by ID and records `name`, `version`, `source` and
`depends_on` using IDs from that same mapping. Populate these fields from the
actual build and proof receipts. Source inputs that contributed shipped bytes
belong in this graph, including statically linked libraries and generated code.

```console
python tools/run.py release emit --stage out/release --inventory out/release-inputs.json
python tools/run.py release check --stage out/release --inventory out/release-inputs.json
```

Publish the checked stage with `release-manifest.json` and `release.cdx.json`
alongside its payload and proof artifacts. The check recomputes both documents,
refuses extra or missing files, verifies content hashes and requires proof
artifacts. Both commands independently check the producer's SBOM against
the [pinned CycloneDX 1.5 schemas](cyclonedx/) with an offline `jsonschema-rs`
Draft 7 registry. A missing or changed schema or an unsupported producer
value stops validation before publication.
To update the schemas, review [the upstream terms](../THIRD-PARTY.md#vendored-and-redistributed-here),
take the BOM and both references from one revision, update the commit and
file hashes in the [release tool](vos/cli/release.py#_validate_sbom) and run
`python tools/run.py test --only test_release`. Actual proof acceptance
remains with the proof gate.

[Dependency checks](../.github/workflows/dependency-qualification.yml)
queries OSV from `main` weekly. To request the same report manually,
select `advisories` on `main`. Its JSON report binds
results to the lock or selected commit that supplied each identity. It covers
the locked Python, Cargo and opam populations, the CycloneDX schema commit,
tracked upstream gitlinks, reviewed actions and hooks, standalone tool releases,
opam repositories, identified source archives and selected build packages on the
Ubuntu runner. The inventory checks reviewed editions against executable owners.
ELFIO and SoftFloat queries use upstream base commits. Local manifest hashes
identify the working bytes for separate review. Coverage gaps name absent packages and source populations that
need separate advisory review. A failed or incomplete OSV response fails the
report. Reported advisory IDs still need review against actual consumers.

`python tools/run.py dependency-audit --out out/dependency-inventory.json`
lists the local identities without network traffic. `--query` sends those
identities to OSV. `--runner-packages` also includes the supported Ubuntu
package population.

## Model build inputs

The upstream-derived model keeps CMake and Ninja. The supported CMake floor lives
in [the model project](../model/CMakeLists.txt); provisioning reads that owner.
The shared [configure recipe](vos/cli/model.py) selects the native lane, build
profile, Sail executable and dependency inputs, and disables CMake package
registries. The optional static-library experiment uses the same recipe.

```console
python tools/run.py model dependencies
python tools/run.py model build --offline
python tools/run.py model dependencies --offline
```

`model dependencies` acquires missing pinned inputs and materializes them on the
guest's native filesystem without configuring or compiling the model. `--fast`
selects the iterate tree. Full emulator builds and `model dependencies` prepare
the emulator sources and the `riscv-tests` suite. The focused `model simulator`
build disables the sweep in CMake and needs only the selected emulator sources.
The `model emit` and `model rocq` commands configure a sibling `-source` tree for
source generation with Sail and its installed libraries and plugins.
They can run offline without preparing emulator archives or the test corpus.
`model emit --emulator-graph` prepares the regular build graph for subsequent native
targets. `--offline` on `build`, `emit`, `rocq`, `simulator`
or `dependencies`, or `VOS_MODEL_OFFLINE=1`, requires inputs already available;
`VOS_MODEL_OFFLINE=0` permits acquisition and any other value refuses.
Build profiles and fresh focused outputs share the lane's authenticated archive
cache. Offline preparation can materialize absent derived trees from those archives;
it refuses a missing archive or an existing tree whose contents changed.

[The acquisition helper](vos/model_dependencies.py) reads URLs and archive hashes
from the existing model declarations, verifies archive bytes and compares each
materialized source population with the authenticated archive. Corrupt or
substituted inputs refuse rather than being silently repaired. Archive extraction
rejects escaping paths and special files. Source directory aliases become ordinary
copies. The RISC-V tests also use three linker script aliases under `src/env/`.
Preparation copies the authenticated `p/link.ld` file to `pm`, `pt` and `v` and
rejects other test archive links. No filesystem links are installed.
Preparation supplies verified source overrides and disconnected settings to CMake.
Configuration refuses a missing or invalid offline suite before deleting or
fetching anything. Acquisition is the network-using phase; these settings do not
enforce OS-level network isolation on arbitrary upstream build code.

[The generation graph](../model/cmake/sail_toolchain.cmake) hashes the selected
Sail executable, installed library and plugin population and selected solver at
build time. A changed identity invalidates generated outputs even when input
timestamps are preserved; an unchanged identity preserves incremental reuse.
The Python configure recipe also binds the native plugin enumeration order into
that identity and rechecks installed generator inputs when consuming receipts.
Standalone CMake checks the sorted file population; accepted model evidence uses
the Python recipe's stronger loader binding.
Local evidence commands require the managed Z3 pin. Each reusable SMT memo
has a sibling identity file binding its bytes to the solver executable.
Legacy, changed or mismatched memos are discarded before evidence execution.
Completion stamps are published only after successful generation. The canonical
Rocq command additionally forces a new emission for its run-specific receipt.

[Native input evidence](vos/native_build.py) records CMake's actual compiler and
tool selections, compiler support files, used native source/header population and
linked runtime libraries. A previous native population that changed, or existing
objects without that evidence, requires cleaning before reuse. Successful model
receipts bind this closure and later consumption revalidates its membership and
bytes. Missing inputs or changes during the observed build interval refuse the
receipt. These checks improve freshness and provenance; they do not establish an
independent bit-for-bit rebuild, constrain every OS input or discharge the checker
bootstrap's diverse-compilation obligation.

Model receipts derive their local Python implementation from the launcher's and
selected model command's transitive imports through
[the shared dependency reader](vos/python_dependencies.py). The
[model receipt owner](vos/cli/model.py) separately declares consumed data,
toolchain locks and gitlinks. Unrelated tool modules and generated proof views
do not join that identity. A later unrelated commit does not invalidate unchanged
build inputs: the observed build revision remains provenance beside the reuse
identity, and artifact hashes retain the actual built bytes and version stamp.

## Updating CheriAsm

[CheriAsm](https://github.com/symbiogenesis/CheriAsm) owns the assembler,
table-driven encoder and ELF reader and writer.
FreeHold owns [Sail table generation](vos/dialectgen.py) and supplies the
[generated table](generated/dialect-table.json) through its [binding](vos/dialect.py).
The [pin](cheriasm-pin.json) records a full Git commit and SHA-256 for each file.
Before importing the package, the [loader](vos/cheriasm_pin.py) checks the
ignored cache in `tools/cheriasm/`. For an empty cache it reads the pinned
Git objects from a sibling `CheriAsm` checkout or fetches that commit from
GitHub. A checkout's uncommitted edits and current branch do not affect the
selected bytes.

Set `CHERIASM_REPO` to a local Git clone to select it explicitly. Set
`CHERIASM_OFFLINE=1` to disable remote fetching. With either setting, the
Windows runner prepares the shared cache before dispatching into WSL, except
for `prepare model`. Reading the [guest installation recipe](ci/bootstrap_guest.py#recipe)
also works without the assembler. RTL operations that consume assembly load
the checked binding on first use.
A populated cache works offline. If its files differ from the pin, investigate the changes before
removing that cache and rerunning the command.

Make shared changes upstream. Review the commit, license and notice under the
[incorporation rules](../AGENTS.md#before-incorporating-an-upstream). In a FreeHold
worktree with an empty cache, use a local CheriAsm checkout and the full reviewed commit ID.

```console
python <CheriAsm>/scripts/sync.py tools --revision <commit> --pin-only
python <CheriAsm>/scripts/sync.py tools --revision <commit> --pin-only --check
python tools/run.py test --only test_cheriasm
python tools/run.py test --only test_asm
python tools/run.py test --only test_dialect
python tools/run.py test --only test_image
python tools/run.py corpus-images check
```

Review and commit the [revision and hashes](cheriasm-pin.json). Leave the package ignored.
The exporter checks against Git. The offline test checks local bytes and the
[assembly input inventory](vos/assembly_sources.py). Review changes to that inventory
against the [copy installation](vos/composition_copy_install.py) and
[Q35d verifier](vos/holdfast_q35.py#_stage0). Preserve the original evidence and
verify the exact transition to the new sources, including byte-for-byte regeneration
of the kernel image and reduction source. Refresh the composition source bindings.

```console
python tools/run.py composer bind-sources
python tools/run.py composer project tools/composer/m8a-composition.json --output tools/composer/generated
python tools/run.py test --only test_composition_copy_install
python tools/run.py test --only test_holdfast_q35
```

## Licensing checks

`python tools/run.py check` runs [K-52 and K-53](vos/checks/marks.py) using
the [pinned MarkGuard package](markguard.json) and [FreeHold policy](../licensing.toml).
The [loader](vos/markguard_pin.py) verifies the package outside the checkout
before import. It caches each commit under `~/.cache/markguard/<commit>/`
or `$MARKGUARD_CACHE/<commit>/`. On a cache miss it fetches the pinned
commit from [GitHub](https://github.com/symbiogenesis/MarkGuard). Set
`MARKGUARD_REPO` to use a local checkout containing that commit instead.
Set `MARKGUARD_OFFLINE=1` to require a verified cache or an explicit local
checkout. An altered or incomplete cache fails verification.

To check only file marks, trace a ruling or list the indexed files, run

```console
python tools/run.py licensing check
python tools/run.py licensing explain proofs/campaigns/mlkem_driver.ml.in
python tools/run.py licensing inventory --json
```

The [license map](../COPYRIGHT.md#the-map) takes precedence over any inference
from an extension. In `marks` mode, the inventory identifies files by comment
syntax or exemption. It preserves the curated model and retained evidence as
separate groups for provenance review. Gitlinks point to separate projects.
A clean result establishes the [file marking rules](../COPYRIGHT.md#marking-a-new-file).
It cannot establish REUSE compliance or assign copyright to upstream material.

For a separate REUSE audit, install `reuse[charset-normalizer]==6.3.0` in
an isolated environment and put its `reuse` executable on `PATH`. Run
`python tools/run.py licensing audit --json`. This invokes the
[FSFE reference tool](../THIRD-PARTY.md#optional-reuse-audit) on the whole checkout.
It includes material outside the opening checks. Review missing copyright,
license texts and declarations against the original sources before making
assignments. This diagnostic is separate from the offline host gate.

### Updating MarkGuard

Review the selected MarkGuard commit, license and notice under the
[incorporation rules](../AGENTS.md#before-incorporating-an-upstream).
From a FreeHold worktree, use a trusted MarkGuard checkout and the full
reviewed commit ID to refresh the [pin](markguard.json). Commit the pin
and update the [third-party record](../THIRD-PARTY.md#markguard) if needed.

```console
python <MarkGuard>/scripts/sync.py tools --revision <commit> --pin-only
python <MarkGuard>/scripts/sync.py tools --revision <commit> --pin-only --check
python tools/run.py licensing check
python tools/run.py test --only test_marks
python tools/run.py selftest --rule K-52
python tools/run.py selftest --rule K-53
```

## Updating GitFanout

[GitFanout](https://github.com/symbiogenesis/GitFanout) provisions worktrees,
integrates batches and retires lanes. FreeHold supplies the
[build lane mapping](vos/cli/worktree.py), [local preparation and CI selection](vos/cli/fanout.py)
and [guest output policy](vos/fanout_retire.py).

The [pin](gitfanout-pin.json) records a full Git commit and the SHA-256 of
each Python module. The [launcher](gitfanout_bootstrap.py#prepare) checks
the digest of GitFanout's standalone loader before running it. That loader
prepares and verifies the package under `out/gitfanout/<commit>/`. Windows
and WSL share this cache. Each run checks it offline and refuses missing,
extra or altered modules.

With Git 2.53 or newer and the pinned Python, run
`python tools/run.py worktree list --json` in the primary checkout before
installing uv or going offline. Each new worker can then copy that revision
into its own cache without a clone or network access. It checks the loader
and every module against the worker's own pin before publishing the copy.

On a cache miss, `GITFANOUT_REPO` selects a local clone in preference to
the primary cache. Otherwise, if the primary lacks the pinned revision,
the launcher checks for a sibling GitFanout clone. With no local source,
`worktree`, `compiler-build`, `test` and `typecheck` can use a temporary bare
clone of just the pinned revision from GitHub. Set `GITFANOUT_OFFLINE=1` to
forbid network access for this dependency.

`fanout` and its preparation checks always keep GitFanout offline.
Before integrating a pin change, make the new commit available locally.
To prime an empty cache, run the listing command in the checkout that needs the pin.

Make shared changes upstream. Review the selected commit, license and
notice under the [incorporation rules](../AGENTS.md#before-incorporating-an-upstream).
From a FreeHold worktree, run the following against the reviewed GitFanout clone.

```console
python <GitFanout>/scripts/sync.py tools --pin-only --revision <commit>
python <GitFanout>/scripts/sync.py tools --pin-only --revision <commit> --check
python tools/run.py test --only test_gitfanout
python tools/run.py test --only test_worktree
python tools/run.py test --only test_fanout
```

Commit the updated pin and review the
[distribution record](../THIRD-PARTY.md#worktree-management).
Keep the generated cache out of Git.

## Worktree isolation during fan-out

Give each writer and each worker running builds or mutating tools a separate
worktree. This includes nested workers. Read-only reviewers may share a
clean, idle checkout while no one modifies it. They run no gates or builds.

Any host or guest Git that opens the repository must be
2.53 or newer. The command finds the primary checkout with
`git worktree list --porcelain -z`, creates lanes under its `.worktrees/` and
uses `--relative-paths` with
`extensions.relativeWorktrees` so Windows lanes work through WSL.
[Ownership](../AGENTS.md#worktree-isolation-and-ownership) · [Worktree command](vos/cli/worktree.py) · [Git worktree](https://git-scm.com/docs/git-worktree/2.53.0)

Create lanes serially (or in one pre-validated `worktree create` batch) at the
intended committed base before dispatch. Land
required uncommitted inputs first or record their explicit transfer.
[Filesystem placement](#where-a-file-lives-and-which-lane-touches-it)

```console
$ python tools/run.py worktree list --json
$ python tools/run.py worktree create fh-review-a fh-review-b --base HEAD --dry-run --json
$ python tools/run.py worktree create fh-review-a fh-review-b --base <full-commit-id> --json
$ python tools/run.py worktree verify <absolute-worktree> --base <full-commit-id> --exact --json
```

The optional preview checks the requested paths and branches without reserving
them. Use the full commit ID from its `base` field for creation and verification
to keep the same starting point if `HEAD` moves. Creation repeats the checks.

Use a unique lowercase lane name across all projects that share the guest build
root. For example, use a `fh-` prefix here and `hf-` in HoldFast. Git derives lane
names from worktree metadata, so matching names can share a guest directory.
Creation requires a fresh path and branch
(default `work/<lane>`) and checks the exact starting commit. Symbolic bases
resolve in the invoking checkout. For the contained compiler, pass
`--repo <absolute-checkout>` to `create`, `list` or `verify`. The explicit
path must identify that licensed repository. The command resolves its refs
there and requires its `/.worktrees/` to be ignored.

Verify a host-provisioned lane's Git membership, expected revision and
exclusive assignment. It keeps its path, branch or detached HEAD, and the
host manages its lifecycle. `--exact` requires the base commit. Ordinary
verification accepts descendants. Inspect uncommitted changes separately.

Creation and verification require nested checkouts to be ignored and absent
from each containing registered index so selftest excludes duplicate inputs.
The commands discover each checkout's Git metadata, refuse `VOS_GIT_DIR`
and translate existing Windows paths in WSL. [Worktree exclusions](../.gitignore)

Give each worker the absolute path, branch or detached HEAD, base revision,
owned files, focused checks, integrator and, for guest work, the reported
`lane_root`. Have the worker verify `git -C <worktree> rev-parse --show-toplevel`,
set each call's working directory to the lane and resolve file paths there.
Use `git -C <worktree>` for Git calls. Coordinate shared toolchain writes
and report out-of-lane writes to the integrator before merging.
[Lane derivation](vos/proofenv.py)

Stop workers before integration. Use the fan-out workflow to merge and retire
eligible lanes. [Fan-out usage](fanout.md#usage) · [Retirement](fanout.md#required-behavior) · [Validation handoff](../AGENTS.md#tool-execution-and-validation)

## Check scheduling during fan-out

Assign narrow authoring checks before dispatch and verify once. Workers run
only targeted checks needed to guide their own edit, skipping whole-corpus
sweeps (`check`, `check --fix`, whole-repo `typecheck`, `markdown`, bare
`run.py`, full-corpus `proofs`) unless debugging a failure that requires them.
Scouts inspect without running gates. Skip redundant pre-merge vetting loops on
unmerged worker branches unless a merge-blocking design question requires them.
[Worktree handoff](#worktree-isolation-during-fan-out)

| Changed surface | Feedback during lane work |
| --- | --- |
| Documents and cross-artifact facts | Leave whole-corpus `python tools/run.py check` to integration (`fanout complete` / `fanout finish`), running it in a worker only when diagnosing a rule interaction. |
| A checker rule | `python tools/run.py selftest --rule K-110`, substituting the changed rule, once the whole checker baseline is clean. This supplies only the selected rule's mutation evidence. |
| Tool behavior | `python tools/run.py test --only gate`, substituting a module-name substring for the affected tests. |
| Python sources or checker configuration | `python tools/run.py prepare python --path FILE` on edited files during authoring; leave full `typecheck` to `fanout complete` unless diagnosing cross-module type errors. |
| Model, RTL or proofs | Use targeted single-file or local checks only when needed for debugging (`model typecheck`, single `.v` compile, etc.); do not run full `proofs` / `model` / `rtl` sweeps in worker lanes and again on `main`. Record the affected Guest CI lanes for the user under the [change-selection policy](ci/README.md#change-selection); retain separate checks for requirements outside its contract. |

Before checks, use `python tools/run.py prepare python --path FILE` for
locked import ordering or `prepare model --path FILE` for pinned hooks on
authored model files. Repeat `--path` and review diffs. Preparation shares
CI settings and needs no model or proof build.

Selftest, including `--rule`, requires a clean checker baseline. Workers
report findings that require `--fix` and avoid bare `run.py`. Record the
reason, scope and verdict of focused local checks and builds. Use GitHub
Actions for complete suites, proof gates and benchmarks, including during
outages. [Validation handoff](../AGENTS.md#tool-execution-and-validation)

Run independent checks concurrently only with stable inputs and sufficient
CPU and memory. Cap workers with `selftest --jobs N` and `test --jobs N`.
Keep selftest sandboxes private and respect build, proof and oracle locks.

The integrator follows the [batch procedure](fanout.md#usage). Resolve shared
edits, findings and co-reads together on `main`. Review status and diffs,
stage only the intended files and resume the same batch after repairs.
Repeat a worker's focused check only if inputs overlap, conflict resolution
changed them or acceptance requires a joined check outside CI.
[Validation handoff](../AGENTS.md#tool-execution-and-validation)

Follow the item's acceptance predicate and landing tier. Reserve the checkout
exclusively throughout `seed properties`. [Landing tiers](../PLAN.md#checklist-conventions)

## Checking the tools themselves

Performance changes follow the [tool performance acceptance](performance.md):
measure equivalent work, preserve failure behavior, and share parsed owner facts
within an explicit input snapshot rather than caching decisions by path.

[check.py](check.py) validates the repository documents, and [run.py selftest](vos/cli/selftest.py)
tests the checker against seeded mutants. To validate the Python tooling itself,
[run.py typecheck](vos/cli/typecheck.py) enforces static typing and lint rules across
both platforms, and [run.py test](vos/cli/test.py) runs the behavioral test suite.

The default `gate` command runs `check`, `selftest`, `typecheck` and `markdown`
in parallel, collects their reports in a fixed order and returns one exit code.
The corpus check includes K-110's validation of the shared instructions.
`--check` names the default read-only mode explicitly. `--tests` adds the
behavioral suite. CI partitions the mutation and behavioral cases using
`--shard INDEX/TOTAL` with platform-specific counts and runs the remaining
members in a separate `--unpartitioned` job on each OS. For prose-only changes,
the workflow runs `gate --docs` on both operating systems. It starts `check`
and `markdown` together after one locked environment setup. Both reports
appear in declaration order and both must pass. This selection rejects
`--fix`, `--tests`, `--shard` and `--unpartitioned`.
[Change selection](ci/README.md#change-selection)

Model hooks run when the selection includes their inputs. The host verdict
rejects unexpected skips as well as failures on either platform.
`--rule` and `--only` cannot narrow a shard. A partition count larger than its
mutation or module population is refused.

`gate --fix` runs repair before validation. A crash or timeout stops the run.
The fresh checker verdict covers the repaired tree. Repair cannot be combined
with `--shard` or `--unpartitioned`.

The selftest copies the working tree into its sandboxes, so finish edits before
it starts. The baseline, repair passes and any mutation whose group depends on
generated artifacts pay the cost of their generators. Keep generators small
and measure them before adding work to these checks.

Tooling consolidation preserves each consumer's complete input population and
acceptance decisions. The [retirement plan](../PLAN.md#coverage-preserving-tooling-retirement)
tracks qualified replacements and conditional workarounds. Shared generation and
parsing belong in libraries; the independent model/RTL comparison, assumption
audit, recursive kernel check and checker mutation controls retain their own
verdicts. Optional integrations earn a change of default through their existing
qualification and equivalent-work measurements.

Holder-citation and landing-declaration mutants select their targets by document
structure, so completion prose can change without maintaining test literals.
After changing those declarations, `python tools/run.py selftest --rule K-84`
checks the affected controls; a missing seed remains a failure. See the
[CI failure-prevention contract](ci/failure-prevention.md#generated-behavioral-checks).

| Checker | What it decides |
| --- | --- |
| [ty](https://github.com/astral-sh/ty) | Type-checks every expression reachable under `--python-platform linux` and `--python-platform win32` with all rules at error severity |
| [ruff](https://github.com/astral-sh/ruff) | Enforces complete function type annotations (`ANN`) and the lint rules enabled in [ruff.toml](ruff.toml) |

Both tools are required because `ty` infers types without requiring function signatures
to be annotated, whereas Ruff's `ANN` rules enforce annotation coverage. Both are pinned
to exact versions in [pyproject.toml](pyproject.toml)'s `dev` dependency group; version
mismatches fail the gate.

Ruff's `ISC001` catches same-line implicit string concatenation, including a
missing comma between subprocess arguments. Deliberate function-local imports
are permitted, with the separate platform-import guard described below.

Runtime dependencies (JSON Schema validation, CommonMark parsing, file locking) and
development tools share a single cross-platform resolution in [uv.lock](uv.lock).
Workflow and hook pin readers use [vos/yamlutil.py](vos/yamlutil.py) (backed by locked
`ruamel.yaml`) to parse YAML AST nodes with source locations while rejecting duplicate keys,
aliases, merge keys, and nonstandard tags. Structured entries in
[development-tools.json](development-tools.json) (validated by
[development-tools.schema.json](development-tools.schema.json)) own development-tool
license editions, owner references, and generated rows in
[THIRD-PARTY.md](../THIRD-PARTY.md). K-118 verifies workflow and hook membership,
source-literal tool versions (including Verilator's `assign` binding), and generated
display bytes; if an upstream pin moves past its recorded license review, `--fix`
refuses repair until the new license reading is recorded.

The ring emitter uses a cached JSON Schema validator to check declaration shapes
before exposing typed records; fields outside the emitter's scope remain intact.
[run.py typecheck](vos/cli/typecheck.py) reads the pins from the manifest, runs only
the environment's executables, and explicitly gives ty that environment's Python.
The launcher's `uv run --locked --exact` refuses stale resolution before dispatch.
Global checker shims and an unrelated activated environment cannot select different tools.

The [checker registry](check-registry.schema.json),
[work-order data](../docs/implementation/work-order.schema.json) and calibration
[owner](../interfaces/calibration-owner.schema.json) and
[field declarations](../interfaces/calibration-field.schema.json),
[device-register declarations](../interfaces/device-registers.schema.json) and
[wire-format inventory](../interfaces/wire-formats.schema.json) also have authored
schemas. Their readers validate structure through [vos/schema.py](vos/schema.py),
then decide semantic relationships against live owners. VS Code's
[schema associations](../.vscode/settings.json) use those same files. Duplicate
JSON keys remain errors. Calibration digest lengths require actual integers;
integral floats and booleans cannot stand in for byte counts. Generated views
remain products of their existing owners.

Ordinary local links and fragments use the pinned offline
[Lychee adapter](vos/lychee.py). It reads the indexed corpus explicitly, validates
headings and declared anchors, and accepts a tracked submodule root without fetching
its contents. Its archive and executable hashes are verified in the managed Python
environment, shared by mutation subprocesses. Cold installation has one process
owner through archive extraction and executable publication; waiting consumers
recheck the pinned executable after acquiring the installation lock.
The lock path stays present, and unsupported native locking refuses, preserving
the retirement tool's ability to exclude a live producer.
Corrupt cached bytes remain a finding.
It does not contact external links.

The Python project lives in `tools/`. From the repository root, add a dependency
with `uv add --project tools --no-sync PACKAGE`, or edit the manifest and run
`uv lock --project tools`. Review and commit the manifest and lockfile together.
When either changes, review the dependency delta for
[standalone copy replay](composer/README.md#standalone-copy-installation).
Bind the new pair in the [exporter](vos/composition_copy_install.py#_python_changes),
preserve the original lowering hashes and check both placements with
`python tools/run.py test --only test_composition_copy_install`.
The settled revision requires the Windows and Ubuntu Host CI gates.
To refresh resolution within the declared constraints and the
[release cooldown](#running-them), use `uv lock --project tools --upgrade`. The
cooldown binds the dependency groups' exact `==` pins too: a pin to a release
uploaded within the cooldown does not resolve, and uv reports the requirement
unsatisfiable because the release was published after the cutoff. Wait until a
new release has aged past the cooldown. Do not add `exclude-newer-package`
entries for upgrades.
Normal commands synchronize each checkout on its next
invocation, so no manual reinstall window exists across worktrees or OSes.

The manifest sets `no-build = true`, so uv installs published wheels only and
refuses a package that would need a source build instead of running its build
backend or requiring a compiler. The project itself is virtual and is never
built. Each locked package needs a wheel compatible with the CPython minor in
[pyproject.toml](pyproject.toml) and each platform that synchronizes it. This
includes Windows ARM64 on the development host, Linux aarch64 in its WSL guest,
and Windows x64 and Linux x86_64 on the CI runners. Pure Python wheels, platform
wheels and compatible stable ABI wheels can satisfy this requirement.
The x64 runners cannot reveal a missing ARM64 wheel, Windows or Linux, so read a new
dependency's wheel list in [uv.lock](uv.lock) before committing it. Only requested
groups are installed, so a non-default group without one platform's wheel is
refused on that platform alone and the default synchronization is unaffected.

The optional `model` group pins the `prek` runner used by the curated model's
hook configuration. In Linux set `UV_PROJECT_ENVIRONMENT` to
`<lane_root>/model-hooks/venv-model`, then run
`uv run --project tools --locked --exact --only-group model prek --version`.
For a WSL-mounted checkout, `run.py model lane` supplies the guest lane root.
The gate step itself synchronizes only the default dependency groups, and
[uv.lock](uv.lock) is one resolution covering every group, so each `run.py`
bootstrap's `uv run --locked` refuses a lockfile the manifest would change. Host CI's
model-hooks job synchronizes the group alone and runs it, as
[the model's hooks](#model-hooks) describe, which checks that it installs and runs on
Linux x86_64; no gate installs it on Windows or on either ARM64 platform.
`uv sync --project tools --locked --only-group model --dry-run` lists what a
synchronization would install without installing it.

The optional `workflows` group pins zizmor and Pyflakes. Host CI syncs this group
into a separate environment on Ubuntu for [workflow analysis](#workflow-analysis).

<a id="model-hooks"></a>**Model hooks run in the locked Linux model group.**
[Host CI](../.github/workflows/host-gates.yml) runs the
[hook configuration](../model/.pre-commit-config.yaml) across the checkout.
Use `python tools/run.py prepare model --path model/README.md` for selected
authored files. The launcher checks those paths with the standard library
and synchronizes only the model group. The shared filters cover `model/`
except `model/dependencies/`.
Inspect `git diff -- model` after preparation because formatters can edit bytes.
Do not run `prek install` or `pre-commit install`. They install a shared hook
across worktrees, binding every checkout to one operating system.

<a id="model-hook-dependencies"></a>**Reviewed model tools.** The
[model group](pyproject.toml) installs the hash-locked `prek`, `clang-format`
and `typos` wheels directly. The [tool dispatcher](ci/model-tool.sh) invokes
the exact environment's binaries. It preserves the upstream C and C++ file
types and style lookup. Spelling findings remain advisory and visible. Tool
errors fail the run. Prek runs the pinned pre-commit-hooks checks and
the tab check in process. The [shared driver](ci/model_hooks.py) verifies
standalone Oxfmt against its archive and executable digests. It formats
Markdown, YAML and commented JSON with the [model settings](ci/model-oxfmt.json).
Local preparation and ordinary Host CI model hooks need no Node or npm installation.

Select `model-hooks` in [Sail and model checks](../.github/workflows/sail-runtime-qualification.yml)
on `main` to compare both Linux architectures. Only this comparison fetches the hashed
Prettier archive, using the [oracle runtime](wasm-oracle/node.sh) in a fresh
directory. [Formatter controls](ci/model_hook_comparison.py) compare reviewed
comments and output bytes, refusals, the second pass and repeated check times
on the same tracked input files. The timings cover formatter processes and
exclude installation. They supply no end-to-end performance verdict.

K-118 checks the remote hook revisions and their frozen tags against
[reviewed identities](development-tools.json), verifies the exact local
tool entries and requires reviews for all [locked Python packages](uv.lock),
including transitive dependencies. Review wheel hashes for Linux x86-64
and aarch64 together on updates.

[ty.toml](ty.toml) enables every ty rule at error. Its admitted tables, exact
values and keys are declared in [the configuration schema](ty-config.schema.json);
[Ruff's schema](ruff-config.schema.json) declares its admitted settings. The
[typecheck command](vos/cli/typecheck.py) decodes TOML and delegates structural
policy to [the shared strict JSON Schema validator](vos/schema.py). Missing,
malformed or policy-violating configuration and schema files are findings. The
schemas refuse per-file suppression settings and changes to ty's required
coverage and import-resolution tables, including unreviewed top-level ty keys
and diagnostic baselines. Schema findings
carry configuration paths and remain visible beside each tool's verdict.

Both TOML files carry a local schema directive for editors supporting
[Taplo's schema directives](https://taplo.tamasfe.dev/configuration/directives.html).
To prevent ambient environment overrides, `run.py typecheck` fails if a user-level `ty.toml` (`%APPDATA%\ty\ty.toml` on Windows or `$XDG_CONFIG_HOME/ty/ty.toml` / `~/.config/ty/ty.toml` on Linux/macOS) or `PYTHONPATH` is present, and clears `TY_LOG` and `TY_LOG_PROFILE` before invoking `ty`. Excluded Ruff rules must be documented in [ruff.toml](ruff.toml). Line-specific suppressions must name a specific rule and rationale; blanket `# noqa` and `# type: ignore` comments are rejected by Ruff's `PGH` rules, and `typecheck` additionally rejects file-wide or multi-line suppressions (`# ruff: noqa` except for `N999`, `# flake8: noqa`, `# ruff: file-ignore[...]`, `# ruff: disable[...]` / `enable[...]`, and `isort` action comments). Single-line `# ruff: ignore[...]` and trailing `# noqa: <RULE>` comments remain allowed.

The gate gives both ty platform runs and Ruff every indexed Python source under
`tools/`. Missing sources stop dispatch. UTF-8 argument files keep long lists
within Windows command-line limits. POSIX names containing line breaks travel
as individual arguments. Explicit targets bypass directory and ignore-file
discovery, and Ruff receives `--no-force-exclude`. Both tools report GitLab Code
Quality JSON. The gate checks each finding's rule, path, position and message
and rejects a diagnostic exit without findings.

[pyproject.toml](pyproject.toml)'s `requires-python` pins one release as
`==major.minor.patch`. Workflow setup reads that file. Provisioning and bootstrap
use the shared [manifest reader](vos/pyversion.py) to reject version ranges and
other interpreter releases. Ruff and ty use the pin's major and minor as their
language target. Editors infer the same target from the manifest.

`python tools/run.py markdown` checks table syntax with the pinned
[rumdl adapter](vos/markdownlint.py) implementation of MD055 and MD056 using
[.rumdl.toml](../.rumdl.toml). Its archive and executable hashes are verified in
the managed Python environment under a serialized installation lock, and its
NUL-framed `--stdin-batch` input lints the indexed Markdown population without
temporary document trees. Only MD055 and MD056 run, and inline document comments
cannot disable them. This mandatory
host-wave member runs once in each unpartitioned CI job, outside semantic-rule
mutation replay. K-39 retains the separate check for pipe-led text with no table
separator, which a standard Markdown table rule does not recognize.

In VS Code, open `tools/` as a workspace folder so ty finds its
configuration. Select the checkout's managed Python interpreter. On Windows
it is `Scripts/python.exe` under the environment directory. On Linux and WSL
it is `bin/python`. The directory depends on where the checkout lives.
[Environment locations](#where-a-file-lives-and-which-lane-touches-it)

The editor uses the Linux platform configured in [ty.toml](ty.toml).
`run.py typecheck` checks both Linux and Windows so it also reaches
Windows-only branches. Import platform-specific modules such as `fcntl` and
`msvcrt` inside the functions that use them, behind a `sys.platform` check.
Ruff and the AST check enforce the module-level import ban. The tests compare
the ban list with the standard library available on each platform.
[Ruff configuration](ruff.toml) · [Typecheck tests](tests/test_typecheck.py)

The local `redundant-cast` suppression in [vos/config.py](vos/config.py)
addresses ty's recursive-JSON narrowing behavior, not
package discovery. The negative test in [tests/test_mutate.py](tests/test_mutate.py)
also suppresses `invalid-argument-type`. Unresolved imports remain errors.

## Cleaning local output

`out/` holds disposable output alongside environments and retained evidence. Before
removing an entry, use `run.py worktree list --json` to identify registered work,
check running processes for consumers, and search tracked documents for evidence
paths. Age alone does not establish that an output is unused. Keep each checkout's
active `venv-*` environments, unfinished work's inputs and reproduction recipes,
and evidence that a current completion record explicitly retains.

Completed migration scripts, copied validation checkouts, superseded bootstrap
executables and redundant logs can be removed after their changes are accounted
for in Git and their outputs have no remaining consumer. Review scripts before
discarding them: recurring assertions belong in maintained validation with private
fixtures and inputs discovered from the repository. The [selftest repair
phase](vos/cli/selftest.py) checks stale manifests across the indexed proof corpus,
authored-source preservation and dependent-export convergence. It runs under plain
`run.py`, `run.py --check` and `run.py --fix`; `run.py selftest --rule K-109` is the
focused route. `run.py test --only proofheaders` covers the smaller fixtures,
including missed findings and premature writes, without repeating the corpus sweep.

Keep a cleanup inventory and its retention reasons in the session's temporary directory.
Use explicit paths beneath the inspected `out/` root, recheck them before deletion,
and do not follow links into other directories. Worktree retirement remains the
separate [owned-lane procedure](#worktree-isolation-during-fan-out).

## Current evidence and generated documentation

A model build records the selected source bytes and git revision, tool executable hashes,
build options, output artifacts, stage exits and test-log digest. The revision excludes
Git's repository-wide dirty flag; the input manifest binds working bytes, so publishing
the proof receipt does not invalidate the model build. The evidence sweep
checks that record before and after consuming the model and holds the build lock while
it runs. After all members finish it revalidates and embeds the proof receipt, including
compiled output hashes. It also binds the device-tree compiler's identity. Its JSON
output identifies one execution; a missing result, a failed process
or an input change prevents successful measurements from being published. These records
identify evidence and do not certify a translation or replace the proof kernel.

`model bundle` relocates the selected Sail switch's absolute library hash keys to
the canonical prefix in [vos/sailbundle.py](vos/sailbundle.py), then writes compact
UTF-8 JSON. Source text, locations and digests remain intact. Regeneration and
`model bundle --check` use the same transformation; an unrelated library root is
refused, and changed library bytes still fail comparison. Regeneration publishes
atomically after successful emission and validation.

`proofs headers` reads the sources on either OS. `proofs status` takes the guest hop
on Windows, holds the proof workspace lock, and hashes staged sources and compiled
outputs in the native lane against the current original source inputs.
The proof receipt names the compiled constants, their types and audited assumptions,
the local dependency graph, source identities and compiled output identities. A claim
must resolve to an audited proposition. Matching metadata does not decide whether that
proposition expresses the English requirement; that remains the requirement-to-contract
review. Status checks freshness without invoking Rocq; the receipt records the prover
identity measured during the proof run.

The tracked [portable proof receipt](../proofs/proof-evidence.json) records the last
successful run's source, gate-input and compiled-object hashes, prover version and
executable hashes, module constant counts, dependencies, witnesses and timings.
It includes the SHA-256 of the complete native receipt and digests of each symbol
inventory and the cache context. Schema 2 also records the modules kernel-checked
in this run, the modules whose checked results were reused, and the prior native
receipt's SHA-256 when reuse contributed. Those JSON-value digests use UTF-8, sorted keys,
literal Unicode and comma/colon separators without whitespace. Guest executable and
library paths stay in the full native receipt, alongside the complete symbol types
and assumptions. The portable record is historical evidence, not a cache authority
or a claim that today's checkout has been rechecked.

`python tools/run.py proofs export` validates the recorded staged sources and compiled
objects, then publishes the portable receipt without compiling or invoking Rocq.
It retains the original input hashes even after gate or source edits. The full native
receipt is never rewritten by export. `proofs export --check` checks agreement with
that native run without writing; `proofs status` separately checks current inputs.
New successful runs, including cache hits, automatically publish the portable receipt.
Publication failure fails the command but preserves the native evidence, allowing an
export retry without a proof recheck. A failed proof run leaves the previous portable
receipt intact; its recorded input hashes still identify only the earlier run.

The requirements register remains the authored normative source. K-109 holds each
non-generated proof's compact reference manifest against the entries selected by its
authored citations. The manifest records the owner, IDs and a SHA-256 fingerprint of
their normative text; it does not copy that text. `check --fix` refreshes the manifest
after arithmetic repairs. K-108 excludes it from citation discovery, so generation
cannot invent new dependencies.

Use `proofs headers --show proofs/PartitionContext.v` to read the selected entries as
Markdown on demand. A current fingerprint records byte agreement, not semantic
agreement between a requirement and a theorem. Authored modeling rationale, criteria
and claim annotations keep their own roles; RingContract keeps its existing generator.

The document parser supports top-level CommonMark fences using backticks or tildes,
with matching delimiter characters and sufficient closing length. Unsupported container
and deeply indented fence forms are refused with a file and line, so an example cannot
silently become a requirement. Ordinary prose, tables and links remain Markdown.

`seed sail`, `seed coq` and QuickChick hold their oracle workspace through staging,
execution, journaling and output publication. Independent oracle workspaces can run
concurrently. `seed properties` mutates the checkout and still requires exclusive access
against every reader of that checkout.
Proof compilation starts each module, within a bounded worker limit, once every module
it Requires has compiled and been audited, preserves report order, and does not compile
a dependent against a failed prerequisite's stale output.

Every source compiles under the gate's [pinned settings](vos/cli/proofs.py), and a
successful compile prints no diagnostic. Default-enabled warnings are errors, except
the notice for a `nat` literal above the unary threshold, whose only fix would change a
statement's type. The `!` goal selector refuses a tactic that would act on the first of
several unfocused goals. SProp is refused, which holds the
[checker profile's](../docs/assurance/cic-checker-qualification.md#the-published-profile-and-metatheory-decision)
exclusion of definitional proof irrelevance. A source that configures warnings, resets
a pinned setting or a kernel checking flag, sets `Indices Matter`, enables definitional
UIP or sets a wall-clock timeout or allocation limit is refused before compilation,
whatever control flags or attributes precede the command. The gate's own generated
queries open every interactive proof with `Proof`, whose absence Rocq 9.3 reports by
default as `missing-proof-command`.

The kernel recheck runs `rocqchk -o` and parses its stderr context summary:

- **Context summary audit:** The summary covers the entire loaded environment (including admitted modules) and must report no axiom outside the declared set and no `type-in-type`, unsafe `(co)fixpoint`, or assumed-positivity entries. Any axiom declared by a checked library (such as Stdlib's `Program` or `FunctionalExtensionality` closures) is refused even if unused. The summary ends with inductives that rely on `indices_matter=false` (including Corelib's `eq`), which the gate requires with qualified names and accepts under the checker profile.
- **Sealed modules under `-admit`:** `rocqchk` records which axioms a sealed module's hidden proofs use only while checking that module (`mod_checking.ml`: `check_structure_field`, `check_constant_declaration`, and `constants_of_opaques`). When an installed library is loaded under `-admit`, the fields of structure bodies sealed by a module type (such as in Stdlib's `PeanoNat` or Corelib's `ssrunder`) appear as body-less axioms. When a worker with admitted roots reports an undeclared installed-library axiom, the gate runs a shared load-only pass over those admitted roots alone; any name also reported by the load-only pass is covered by the peer worker or prior accepted run that recursively checked those roots. Proof-module axioms are never covered.
- **Algebraic and functor-sealed module fields:** Fields of algebraic module ascriptions (`Module M : T := N` or `Module M : T := F X`) and functor results sealed by their result signature have no body in `rocqchk` (and module aliases retain the aliased module's canonical names), so `rocqchk` lists them as axioms even when it checks the library. For any such installed-library name not explained by the load-only pass, the gate queries the compiler with `Print Assumptions` in the environment that `Require`s the worker's roots. The name is covered only when `Print Assumptions` reports `Closed under the global context` or lists only declared axioms; an admitted proof, `Axiom`, or `Parameter` under the seal—or a failed/missing query—fails the gate. Combining `rocqchk -o` with `Print Assumptions` also catches definitional UIP, which `rocqchk`'s summary omits.

The default run reuses compiled objects, native assumption audits and kernel verdicts
only from a successful native receipt with matching source bytes, compiled-object
hashes, dependency resolution, gate inputs and toolchain context. A changed source
or object invalidates its transitive dependents. Adding or removing a source retains
unaffected components; any change to a module's local dependency resolution invalidates
that module. A change to the gate's implementation invalidates all objects. That
implementation is every checkout module Python runs to import
[the gate](vos/cli/proofs.py), derived from their import statements, including imports
inside functions and parent packages. The launcher, the [command table](vos/commands.py)
and the Python lockfile choose and start the process without deciding anything in it;
the environment identity below covers the process they start, including the token the
tool environment derives from its manifest and lockfile. Register prose is
recorded in each receipt but does not invalidate native checks: annotations still
bind the exact proof source, K-109 holds its reference manifest, and semantic
agreement with a requirement remains a review obligation. Timestamps do not establish
freshness. Portable receipts alone never authorize reuse.

When the entire proof set is unchanged, the gate validates and reuses its previous
kernel evidence without rewriting the native receipt, and republishes the portable
receipt. The cache also hashes installed
library and runtime files discovered through the compiler configuration and actual
load paths, the checker library, the system libraries that `ldd` resolves for both
executables and every loadable plugin, and the environment (each variable's value
is recorded only as a digest; shell launch bookkeeping and WSL's per-launch interop
socket are excluded). Unknown load-path formats, directory symlinks, dynamic source/ML
loading, unsupported wrapped Require commands or an unresolved system library disable
reuse and parallel kernel checking. The first run after upgrading the gate needs a
full check to establish this identity. When an earlier receipt authorizes no reuse at
all, the gate prints why, naming the differing toolchain part, context entries or gate
modules but never their values. `proofs identity` prints the digest of the toolchain
and context that reuse requires, so a cache keyed by it offers only candidates with
an acceptable context; it authorizes nothing.
`proofs --fresh` forces all work; `--jobs N` bounds compilation, auditing and kernel
workers. Per-phase wall times and reused-object/audit counts are recorded in the
receipt and printed.

A module's compile and audit start once every module it Requires has finished both,
beside any other ready module within the worker limit. Among ready modules, the one
heading the longest chain of dependents starts first, then dependency-wave and name
order. A module whose prerequisite failed is reported blocked and never compiled. The
log gives each compiled module's start and end in seconds from the phase's start.
Beside the phase's wall seconds it gives the makespan of a wave schedule, in which
each dependency wave finishes before the next starts, replayed over those seconds at
the same worker limit, so a run is read against that schedule on its own machine.
A wrapped Require, which the dependency parse does not read, may name a module in
any wave, so a source holding one runs the phase as that wave schedule.

Without `--jobs`, each phase selects as many workers as the available logical CPUs
and its memory planning budget permit. The guest samples `MemAvailable` immediately
before compilation/auditing and again before kernel checking, after acquiring the
workspace lock. [The resource policy](vos/proofenv.py) owns the headroom, per-worker budgets
and conservative fallbacks when memory cannot be read. The compile/audit budget is an
estimate from the [recorded prover measurements](../docs/performance/toolchain-residency.md#the-prover-and-which-of-its-two-acts-the-device-performs).
Ordinary kernel batches use `PROOF_KERNEL_WORKER_MIB` (2 GiB), while isolated
memory-heavy batches (`PROOF_KERNEL_MODULE_MIB`, currently `HmacDrbg`) use
`PROOF_KERNEL_HEAVY_WORKER_MIB` (10 GiB), sitting above the recorded runner peaks
that `proof_jobs` states. The kernel dispatcher admits concurrent workers only while
their combined batch budgets stay within `MemAvailable - PROOF_RESERVE_MIB`, allowing
up to four ordinary workers on a 16 GB runner while preventing concurrent heavy
workers from exceeding memory. Guest CI's
proof log records each run's peak single-process resident memory
([Guest CI contract](ci/README.md)). The selected limits are printed, each automatic one
beside the usable CPU count and the `MemAvailable` reading it was sized from. An explicit
`--jobs N` overrides automatic CPU/memory sizing and memory throttling for both phases;
the single-process fallback for an unknown library identity still applies.
Help, status, export and whole-set cache hits do not sample worker capacity.

Changed runs use Rocq's documented
[`-admit` incremental checking](https://rocq-prover.org/doc/V9.3.1/refman/practical-tools/coq-commands.html):
byte-validated, previously kernel-checked modules and their unchanged dependency
closures may skip repeated type checking. Every changed module must be an explicit
check target in one worker, which overrides admission in that worker. A target
overrides only its own admission: a library that an admitted root reaches stays
admitted inside a target's closure, so a component's changed modules are targets
together. A freshly
compiled empty joining module requires every current module, including disconnected
reused ones, so the checker still loads one joint environment and checks dependency
consistency. New external dependencies
are covered by recursive worker checks or a reused module's checked closure.
Cached object hashes are verified after staging, after compilation/auditing and after
the kernel pass; source and toolchain identities are verified again before publishing.
A failed run cannot publish new success evidence. When rebuilding with reusable modules,
the prior successful native receipt is retained only as private cache input. Unchanged
staged objects can be recovered on retry; no current receipt is published until the
whole run succeeds.
This follows the pinned checker's
[selection algorithm](https://github.com/rocq-prover/rocq/blob/V9.3.1/checker/checkLibrary.ml);
the native regressions exercise incremental success, incompatible objects,
contradictory universe constraints across separately valid libraries, an admitted
root that loads a sealed installed module, and a checked library whose alias-sealed
and functor-sealed fields the compiler's reading covers or, over an admitted
implementation or a genuine axiom, refuses.

The launcher partitions changed modules in topological `Require` order across
bounded `rocqchk` batches, isolating memory-heavy modules (`HmacDrbg`) into
singleton batches and balancing contiguous ordinary segments by compile duration (or
compiled `.vo` size when compile spans are absent); sizes never authorize reuse.
Each intermediate batch type-checks its targets recursively and admits the reused
and earlier targets in their transitive local `Require` closure. An installed
dependency outside an admitted closure is checked recursively. The final batch
loads every module in the proof set, verifying dependency identities and combined
universe constraints for all roots without a separate consistency pass.

The launcher verifies complete, disjoint target coverage and topological batch
ordering before any worker starts.
A provisional admission supplies no reusable evidence: acceptance requires every
worker's context summary to pass the audit above plus unchanged object, source,
toolchain and library hashes.
The joint worker may finish first, but a peer failure still refuses the entire run.
The pinned checker's admission path still checks dependency identities and inserts
universe constraints through
[`Safe_typing.import`](https://github.com/rocq-prover/rocq/blob/V9.3.1/kernel/safe_typing.ml).
The launcher composes these verdicts over identical bytes; there is no separate
consistency pass after the workers finish.

`--fresh` checks all proof modules during the current run. `--jobs 1`, a single changed
component or an unavailable installed-library identity keeps the single-process path.
Whole-set cache hits still avoid invoking the kernel. The pinned tool's default kernel
conversion remains in use: enabling its bytecode compiler would also trust the
bytecode it compiles from the checked declarations and the VM that runs it, so that
option is left disabled. The pinned checker never reads the bytecode a `.vo` carries. The launcher supplies
parallelism; the checker itself offers no parallel worker option.

`placement consistency --plan demo_plan --max-candidates 64 --timeout 5` exercises
the finite consistency pilot. It uses the memory plan's candidate domains and existing
predicates, with other islands fixed. Its `sat`, `unsat` and `unknown` results concern
that declared grid, not arbitrary placements or all natural-language requirements.

## Agent instructions

[AGENTS.md](../AGENTS.md) owns shared agent rules; K-110 requires it to be a tracked,
nonempty UTF-8 regular file. Edit shared rules there. Personal preferences should
link to repository procedures instead of copying them. Existing worktrees retain
the instructions at their own revision; a new session loads changed instructions.

## Checked references in source comments

Write a local cross-reference as a Markdown link in a comment or Python docstring.
K-12 checks these alongside ordinary document links during `run.py check`.
The source scan covers Python, Gallina, Sail, C, C++ and SystemVerilog.
Paths are relative to the source file carrying the link and must name an indexed
file or a directory with indexed descendants; directory links have no fragment.
Use forward slashes and the exact filename case. Use a fragment when the
comment depends on a particular section or declaration:

```python
# In tools/vos/checks/links.py:
# [source reference validation](../source_refs.py#findings)
# [validation handoff](../../../AGENTS.md#tool-execution-and-validation)
```

```coq
(* In proofs/KernelInstance.v:
   [register restoration](PartitionContext.v#RestoresRegisters) *)
```

```systemverilog
// In rtl/vos_scalar_width_pkg.sv:
// [register conversion](../model/model/core/reg_type.sail#regval_into_reg)
```

Markdown fragments name headings or explicit anchors. Source fragments name a
Python declaration (including qualified class/member names), a Gallina declaration
supported by the shared source-name reader, or a Sail declaration recorded for
that file in the current compiler bundle. Python targets are parsed without
importing or executing them. Sail references require the existing bundle's
source identity to agree with current sources. Other target kinds support file
references without a fragment. C and RTL comments can link to declarations in
these supported languages; their own declarations do not yet have a resolver.

Inline and reference-style Markdown links are supported in source comments;
Python docstrings also participate. Ordinary strings and fenced examples do not
introduce references. Retained source snapshots are historical evidence and stay
outside this live-source check. External URLs remain outside offline validation.
Keep generated references in their generator and preserve frozen campaign bytes.
Existing requirement-ID checks remain responsible for requirement citations.

Renaming or deleting a referenced file, section or supported declaration makes
the corpus check fail at the referring source and line. Resolution establishes
that the target exists; review still decides whether it supports the comment.
Prefer these links over bare filenames, line numbers or symbol names when
directing readers to an owner. The host gate runs the corpus check even for
prose-only changes, so moving a document heading also checks source backlinks.

## The conventions

All tools must follow these rules:

- **Exit 0 is clean, 1 is a finding.** `argparse` exits `2` on usage errors, and unhandled exceptions produce tracebacks; no command exits `0` after reporting a finding.
- **Discover the repository root from `__file__`.** `vos.corpus.find_root` walks up from the tool's own file path; tools do not depend on the caller's working directory.
- **Print one verdict line per rule.** Checks emit `ok <rule>: <summary>` or `FAIL <rule>: <n> <summary>` with findings indented beneath it.
- **Accumulate verdicts in memory.** Check runners return structured verdict records so callers such as `selftest` can inspect results directly without parsing stdout.
- **Preserve line endings on repair.** Write files with `newline=""` and explicit UTF-8 so token edits do not rewrite line endings across a file.
- **Repair derived arithmetic; report judgment mismatches.** `--fix` updates computed sums and generated views, but leaves judgment-dependent mismatches as findings.
- **Share parsers in [vos/](vos/).** When two tools read the same artifact, the parser lives in `vos/` rather than being duplicated.
  JSON object readers use [vos/jsonutil.py](vos/jsonutil.py)'s ordered duplicate-key
  hook while keeping domain-specific numeric, encoding, and shape checks in each reader
  ([consolidation evidence](../docs/implementation/completion-log.md#shared-json-duplicate-key-rejection)).
  The [certificate reader](vos/cli/memory_planner_certificates.py#read_json) uses
  the [planner reader](vos/planner/cli.py#read_json)'s duplicate-field diagnostic and also rejects nonfinite numbers.
- **Use atomic publication.**
  [vos/atomic.py](vos/atomic.py) handles sibling temporary files, atomic replacement, and
  cleanup on failure, while callers supply containment, serialization, and locking.
  Whole-file SHA-256 digests use [vos/receipts.py](vos/receipts.py)'s `digest`.
- **Declare source-binding owners in one place.**
  [vos/source_bindings.py](vos/source_bindings.py) declares the composer and
  admission entry points and non-Python inputs used by package inventories,
  composition inputs, and receipt manifests, while
  [vos/python_dependencies.py](vos/python_dependencies.py) statically resolves local
  transitive Python imports. The copy-service recipe supplies its complete source
  closure; authored interface paths retain their choices while their digests regenerate.
  Regenerate owned fields with `composer bind-sources` before
  `composer project`; K-88 checks those views.
- **Annotate all functions and type all dispatch tables.** Use `Protocol` for dispatch families, `TypedDict` for configuration rows, and explicit type parameters for containers and `re.Match`.
- **Admit letter suffixes in ID regexes.** Inserted requirement and artifact IDs use letter suffixes (e.g., `R-15-073c`) rather than renumbering. Patterns such as `A-\d+` or `A-\d+(?![\w-])` silently miss or skip suffixed IDs; audit both enumeration and citation patterns.
- **Raise explicit exceptions instead of `assert` for validation.** `python -O` strips `assert` statements, so checks guarding artifacts must raise exceptions explicitly and pass `strict=True` to `zip` over parallel sequences.
- **Avoid expensive full-document regex scans.** Prefer line-by-line `.match()` with a substring precheck over `(?m)^` across full document text, check word boundaries in Python on matches instead of using leading lookbehinds (`(?<![\w-])`), and prefilter case-insensitive alternations with `str.find` on lowered text (benchmarking candidates against an equality check).

## Adding a rule to the checker

The [document-count maintenance contract](../docs/implementation/contracts/document-counts.md) keeps narrative counts optional while retaining checks on their owners.

Adding a check rule requires three edits:

1. Implement the check in the [vos/checks/](vos/checks/) module for its group (binding a new group in [vos/checks/__init__.py](vos/checks/__init__.py) if needed).
2. Register its metadata and reach class in [check-registry.json](check-registry.json). K-00 verifies that every registered rule is implemented, reported by a clean group run, and reflected in the generated views.
3. Add a mutant case in [run.py selftest](vos/cli/selftest.py), which fails if any registered rule lacks a case or has an unseeded mutation.

Regenerate [check-rules.md](check-rules.md)'s marked table and reach memberships
through `python tools/run.py check --fix`; never hand-edit those regions. Retire an
ID into the owner's inactive records instead of deleting or reusing it.

A rule that reads an enumeration supplies a member count to the floors group, unless it reports unreadable or missing sites itself. State that treatment in its authored metadata. A rule with several readers accounts for each separately; a fail-closed path lookup does not protect an unrelated symbol or command enumeration.

A **quarantined** rule keeps the same three parts inside [quarantine/](quarantine/): the check under [quarantine/checks/](quarantine/checks/), the row in [quarantine/check-rules.md](quarantine/check-rules.md), and the mutant in [quarantine/gate.py](quarantine/gate.py). See [quarantine/README.md](quarantine/README.md) for the deferral criteria and un-quarantine conditions.

For a new rule, Host CI supplies the checker and typecheck verdicts. Follow
the [local check schedule](#check-scheduling-during-fan-out) during authoring
and [record the hosted checks](../AGENTS.md#tool-execution-and-validation)
at handoff. Document-only lanes need no separate typecheck.
