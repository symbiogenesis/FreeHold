# Contained compiler port decisions

Production uses [Q45 build 1](#q45-contained-compiler-candidate) and the
[contained compiler lock](../../tools/opam/contained-compiler.lock). The
[original Q39 lock](evidence/q39-20261203/contained-compiler.lock) identifies
the two earlier sealed builds for the [Q39 consumer results](#consumer-qualification-and-restaging-verdict).
The archived copy, roster and HoldFast checks still use that lock.
New target receipts must identify the selected production toolchain.

## Q45 contained compiler candidate

The [Rocq 9.3.1 candidate](evidence/opam-20261224/contained-compiler.lock)
passes two fresh, sealed compiler builds and complete VM kernel audits at
private revision `916797e3d57b71d659f54ef0dbf72927357c543d`. The first build
used an isolated copy of the candidate installation with explicit library
paths. The second imported the lock in an empty opam root with the reviewed
repository metadata. Both switches re-exported the candidate bytes exactly.

The [Rocq 9.3.1 contained compiler qualification](retained-evidence/q39/rocq-931-qualification-20261227/manifest.json),
SHA256 `038d226f10df40357380a2f8617366f57fd87954c96e1feff068a3a28fde4a0f`,
records the distinct executable identities and their successful provenance
checks against the candidate lock. Both builds agree with
[`qual-v2-1`](#qualification-and-reuse-verdict) on the kernel roots, axiom
names, source classifications, admissions and every extracted OCaml source
and interface byte. Two independent [HELLO reproductions](../../tools/bedrock2-lowering/HELLO.md#q45-candidate-reproduction)
on the [hosted ARM64 snapshot](https://github.com/symbiogenesis/FreeHold/actions/runs/52224590044)
matched the Q39 client, including all tagged reloads and all three fault
controls. The [qualification record](../../PLAN.md#dependency-consolidation-and-qualification)
binds the private target comparisons and both HELLO receipts to that run.

Restaging [crypto](../../firmware/crypto/target/manifest.json) and the
[boot chain](../../firmware/chain/target/manifest.json) with the first sealed
compiler reproduced the rehearsal's manifest hashes. All ten assembly
streams and six signed images stayed byte-identical. The crypto recheck
and both independent manifest verifiers passed. The hosted target campaigns
own execution of these staged products.

### Firmware restaging rehearsal

The [Q45 firmware restaging rehearsal](retained-evidence/q39/rocq-931-firmware-restage-20261227/manifest.json),
SHA256 `6a5ecb295d6cd80646c8f978f3f2b937ffe6fa73c196c45e461c6b1341c814c7`,
records a passing local ARM64 run with build 1 and the candidate lock in a
disposable source tree. The crypto stage reproduced on recheck. The
[image-preserving chain stage](#preserve-signed-images-while-refreshing-compiler-bindings)
and independent verification passed. OpenSSL accepted every retained
signature and rejected every flipped control. Every assembly stream and
signed image stayed byte-identical. Only compiler provenance, receipt
hashes and the chain freeze's compiler binding changed in the private
manifests. This rehearsal supplies no boot execution or timing verdict.

To reproduce from the report's public revision, set `lane` to a fresh
absolute native output directory for this worktree, `ccomp` to the absolute
build 1 executable and `VOS_OPENSSL_ROOT` to the pinned OpenSSL installation.
Run in Bash at the checkout root and compare the final manifest hashes
with `candidate_sha256` in the report.

```bash
set -euo pipefail
root=$PWD
mkdir -p "$lane"
mkdir "$lane/source"
git -c core.autocrlf=false archive HEAD tools firmware kernel components rtl model interfaces \
  docs/requirements-register.md docs/implementation/contracts corpus \
  docs/implementation/evidence/opam-20261224/contained-compiler.lock | tar -x -C "$lane/source"
cd "$lane/source"
git init -q
cp docs/implementation/evidence/opam-20261224/contained-compiler.lock tools/opam/contained-compiler.lock
export PYTHONPYCACHEPREFIX="$lane/pycache" VOS_BUILD_ROOT="$lane/build" VOS_LOG_DIR="$lane/logs"
export VOS_OPENSSL_ROOT OPENSSL_CONF="$VOS_OPENSSL_ROOT/ssl/openssl.cnf"
export OPENSSL_MODULES="$VOS_OPENSSL_ROOT/lib/ossl-modules"
compiler=(--ccomp "$ccomp" --ccomp-arg=-conf --ccomp-arg="$(dirname "$ccomp")/compcert.ini")
python3 -B tools/run.py boot-crypto stage "${compiler[@]}" --out "$lane/crypto"
python3 -B tools/run.py boot-crypto stage --check "${compiler[@]}" --out "$lane/crypto-check"
python3 -B tools/run.py boot-crypto verify
python3 -B tools/run.py boot-handoff chain-stage --preserve-images "${compiler[@]}" --out "$lane/chain"
python3 -B tools/run.py boot-handoff chain-verify
diff -rq --exclude=manifest.json "$root/firmware" firmware
sha256sum firmware/{crypto,chain}/target/manifest.json
```

## Candidate selection

The upstream pairing, Rocq 9.1.0 with OCaml 4.14.2 and Menhir 20260209,
completed the compiler build but failed its complete all-`FILES` kernel audit
with exit 129 in `MenhirLibParser.Inter.ValidSafe.safe_is_validator`, reporting
`Modops.ModuleTypingError`. A parser-only diagnostic reproduces the failure.
This pairing supplies no passing kernel acceptance.

Q39 selected the Rocq 9.3.0 compatibility port with the original
OCaml 4.14.4 and Menhir 20260209 releases. Its portable lock contains released packages only. Q39
requires two independent clean qualifications, including the independent
lock-import build, before accepting that compiler.

## Repair and frozen-reading verdict

The thirteen compatibility-port files are committed at contained revision
`7093854d8ce8799826618024ee4847cf248766ea`; `make -k -j2 proof` passes. The
register-exclusion proofs use existing `preg_notin_charact` and `preg_of_not_PC`
lemmas while preserving declarations, transparent bodies, net transparency
settings, hypotheses, admissions and compiler flags.

The exact frozen comparison passes for 1,606 declarations across those thirteen
modules, 197 generic parser declarations with 105 transparent or inductive bodies,
and the three changed transparent bodies instantiated with `Parser.Aut`. The
generic query also instantiates the interpreter with arbitrary
`A : MenhirLib.Automaton.T`. Both readings use the same Rocq 9.1 prover identity
and printing settings, with zero exact differences.

The baseline was reconstructed from immutable pre-edit
`d08768db051ebb5cbe92ea24eeacbd63b9eaf84a` and its compiled-object checkpoint;
no pre-edit sealed print is claimed. Reader-only source uses `Zmod_0_r` in two
proof-script occurrences where the Rocq 9.3 build uses `Z.mod_0_r`, without a
statement or definition change. The native comparison receipt is
`/root/build/lane-checklist-20261010-c/q39/frozen-readings/frozen-comparison.json`,
SHA-256 `baab4b5975b5e3caa86ba62b7ff480d84a5066c999a6e6e2713d7390b9c9c928`.
This comparison supplies no separate clean-build, kernel or target verdict.

## Focused simulator dependency for compiler replay

Q39's HELLO and large-argument replay consume a focused simulator-build receipt.
The producer configures the current FreeHold profile and builds only the
explicit `sail_riscv_sim` CMake target with its normal dependencies. Its distinct
schema and profile identify successful configure and target-build stages, exact
commands, model-file population and digests, profile digest, simulator digest,
and actual Sail, CMake and C++ tool identities. Inputs and tools must match
before and after the build in the exclusive native lane. No `ctest` or complete
model verdict is represented.

The reader binds unique configure/build arguments to the recorded absolute roots
and retained CMake cache, CMake's selected Sail and C++ executables to their
measured identities, and the generated schema and validation log to their hashes.
It refuses missing or malformed identities, failed stages and command/cache/schema
drift. Original roots remain evidence identities after retirement; current model
bytes are checked without requiring the retired checkout to exist. General target
readers retain their complete-build contracts.

The bounded [fixed-package boot fixture](contracts/boot-roster.md#fixed-package-image-observation)
may also use this dependency for its finite translated-layout observations.
Validate the focused receipt before and after execution, binding the current
model, profile, native tools, logs and simulator. This use establishes only that
fixture's observations on the source-bound simulator. It supplies no complete
model verdict, qualified compiler, real-roster admission or final target acceptance.
Other target consumers retain their complete-build receipt requirements.

The reviewed implementation at FreeHold
`603bcd302fb194ae19886240134636b13ad16f49` has passing focused controls. Its
accepted focused build passes configure and the simulator target; the native
receipt is
`/root/build/lane-checklist-20261010-c/q39/simulator-dependency-2/simulator-build.json`,
SHA-256 `4b6e41da6f446e6e312397cc7fdb2b6c398c4ec6bceb2740533ca002f9139b0c`.
Tests are explicitly unrun. HELLO's actual execution and three controls, the
typed large-argument replay and a passing compiler kernel-bound receipt remain
required. Complete model acceptance belongs to GitHub Actions.

## Preserve signed images while refreshing compiler bindings

`chain-stage --preserve-images` recompiles every chain unit through the rebuilt
compiler and refuses any stream difference before writing. It preserves existing
image, key and header bytes, re-derives payload layouts and verifies retained
signatures with OpenSSL. Only successful joins may update source, include,
compiler and freeze identities. Missing or invalid artifacts, signatures or
layouts refuse publication. Unchanged image bytes alone establish no join.

FreeHold `528ebbda807cba456e268e191ec28fafdde26bb4` checks signer identity
before publication and actual OpenSSL executable and linked-library identities
before and after verification in both staging routes. All nineteen focused
chain cases pass, including signer/verifier drift controls that require refusal
without staged writes. This route supplies no new boot-chain execution or timing
verdict. Actual manifest refresh remains conditional on a passing compiler
kernel-bound build receipt.

## Complete qualification and source matching

Each independent qualification runs a complete `coqchk -o` over all 215 roots
independently derived from that tree's Make `FILES` and `COQINCLUDES`, preserving
recursive dependency scope. Before any metadata query or audit, the seal binds
the original receipt, stage logs, archives, source and generated object populations,
the copied population, lock, actual `coqc`, `coqtop`, `coqchk`, OCaml and Menhir
executables, producer, matcher and installed prover-library source/object inputs.
The copied population must match its authenticated compilation baseline. A
snapshot taken after an operation cannot replace its missing initial snapshot.

Each actual prover executable must report the locked release; another release
or an unknown format refuses acceptance. Each individual query's outputs are
captured and every sealed input checked immediately afterward and before the
next query. Later queries may not alter earlier outputs. The kernel run and
classification also require unchanged inputs. Only explicitly recorded new
query and audit outputs are allowed.

The matcher classifies every loaded axiom by its exact qualified declared source
name and retains the complete admission census, including module refinements,
apostrophes, `Module Import`, Program obligations and anonymous admitted goals.
Generated names require actual compiler-emitted metadata and exact source
locations. Missing, ambiguous or inconsistent metadata, unsafe summary entries,
unmatched names or input drift refuse qualification. Compilation stages and a
fresh kernel stage retain their distinct producer identities and actual commands,
logs, exits and timings; a corrected helper cannot relabel an old receipt.

The standard-mode infrastructure is
`ec5b8250bb9b895a3162375e8ac80cda2ccdcbee`, with thirty-one passing focused
controls. Its tool-state probe binds 10,248 installed-library files and reports
Rocq 9.3.0 for the compiler, query tool and checker. The
[query-binding census](evidence/q39-20261010-query-binding-census.json) retains
candidate outcomes, the exact source comparison and tool identities. These
infrastructure controls supply no compiler kernel or target verdict.

The standard-mode and VM-mode candidates preserve the same 1,430 non-helper
compiler/proof files and complete qualification scope. A successful pair must
come from two genuine complete original producers: do not mix revisions or modes,
pass an old seal through a newer helper, or relabel standard-mode execution as
VM-mode. Q39's compiler campaigns, argument replay, HELLO reproduction/refusals
and manifest restaging must use the actually accepted rebuilt digest. Both
independent qualifications and the hosted handoff remain required.

## Public compiler-report bindings

Both compiler-diff report routes check compiler identity before their campaign
and again before successful JSON or component publication. They reread native
provenance so source drift or an invalid partial receipt refuses publication.
An ordinary executable with both receipts absent is supported only while its
executable identity and receipt absence remain unchanged. This detects persistent
drift in the trusted exclusive lane; it claims no race-free executable pinning.
HELLO's description and wrong-compiler diagnostic name Q39's locked rebuilt
compiler.

The reviewed repair at FreeHold
`7e72e607a8ec3f1bca84d8de202b3c79837e58ff` passes twenty-one compiler-diff cases
and four HELLO cases, including actual child-written drift refusals and unchanged
present/absent-receipt positives across both routes. Focused Ruff and strict
Linux/Windows Ty checks pass. These controls supply no compiler kernel or
actual target-replay verdict.

## Locked checker VM configuration

The selected VM infrastructure is
`6409d0ed65fd07de4fb37aa9c8f7a9d5c317cc9d`, with forty-six passing focused
controls. Its explicit `-bytecode-compiler yes` selection is bound in the seal,
actual complete checker command, qualification and final build receipts. Missing,
old, duplicated, extra or mismatched settings, changed commands and globally
unsupported/disabled/ignored-option diagnostics refuse qualification, including
at exit 0. All standard-mode input, query and classification guards remain.
The project proof switch and its gates retain their existing settings.

The exact Rocq V9.3.0
[checker entry](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/coqchk_main.ml),
[safe checking](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/safe_checking.ml)
and [safe typing](https://github.com/rocq-prover/rocq/blob/V9.3.0/kernel/safe_typing.ml)
match installed package archive SHA-256
`3f0fc283e8644394aa9c7a6e3995b6d9ebbe1e6dda712bf431f9c372dcef95ad`.
The option rebuilds bytecode from checked declarations rather than trusting
serialized `vmlibrary` bytes, and retains module checking. VM compiler/runtime
correctness contributes to conversion trust; the option changes no proof
statement, guard, universe check, admission or dependency scope.

The positive library and lawful VM-cast equality pass; the mismatched serialized
bytecode fixture is rejected at `Evil.evil_false` with exit 129. The control
receipt digests are respectively
`f8cf1596076d5870513023e37c379b3ba051d8dfddf4bc5454d305ae47613e05`
and `4d5c964e3ddc5690161ab65afd58a07b7ce6de2a0c32781452346610035339b1`.
These finite controls supply no whole-compiler verdict or measured speedup.

`Typeops.check_cast` sends explicit VM casts to `Vconv.vm_conv`; default casts,
ordinary final type checks and module-subtype comparisons use closure conversion.
`Vconv.vm_conv_gen` can warn and use ordinary conversion for an individual
bytecode compilation exception. The profile records the selected option, not a
claim that every comparison executes in the VM. The source manifest digest is
`477f1f7c498607acd2d171c56ac6625444d694a3695964464a12e714b2efb849`.

<a id="investigate-future-audit-reuse-without-interrupting-current-runs"></a>
## Audit reuse boundary

The private `test/verifiedos-q39/qualify.py` can validate and reuse authenticated
completed compilation in a distinct qualification tree, then enumerate/query
again and launch a complete checker. It does not resume an interrupted checker.
The exact [Rocq 9.3 checker entry](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/coqchk_main.ml)
has no save/resume option; its
[library checker](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/checkLibrary.ml)
keeps the checked environment in memory. The
[release manual](https://rocq-prover.org/doc/V9.3.0/refman/practical-tools/coq-commands.html#compiled-libraries-checker-rocqchk)
states that checking does not mark proof objects as checked. A progress-log prefix
is neither a complete verdict nor a persisted validation certificate.

Q43's [reuse contract](contracts/contained-compiler-reuse.md) owns validated
compilation/whole-set reuse and cold operation. The contained compiler needs its
own validator because its declared axioms and admission census differ from the
project proof gate. Pending or interrupted audits cannot seed complete reuse,
and Q39 still requires its two independent complete qualifications. Portable
receipts alone authorize no reuse.

Separately completed dependency checks would require unchanged-byte evidence for
every skipped dependency, complete source-name classification and admission
census, and joint universe/dependency consistency. Unconditional `-admit` or
`-norec` is not equivalent full checking. No resumable checker, dependency-frontier
sharding, speed factor or automatic proof repair is accepted by this record.
Connected-component parallelism cannot split one expensive constant; profiling
and any prover/compiler change require their own bounded scope.

<a id="shelve-the-incomplete-audits-after-checkpoint-and-release-triage"></a>
## Interrupted-audit state

The four original standard and VM audits stopped before qualification.
Their in-memory checker states supplied no resumable checkpoint. The
[qualified pair](#qualification-and-reuse-verdict) comes from two fresh builds
with complete kernel audits.

## Relocated input readiness

The read-only 2026-11-09 inventory matches the retained VM candidates' catalog-bound
files, listed population and installed-library seal entries, tool identities, and
the explicitly mapped helper and lock bytes. The restored private worktree retains
the catalog's revision and is clean. The local `plan-next-20261109` handoff retains
the inventory and its native report identity; no private source is exported.

The original host helper and lock paths are absent. The
[read-only status check](#read-only-relocated-compilation-status) authenticates
the relocated bytes for compilation reuse alone.

### Explicit relocated-path verification

The `compiler-relocation` host command verifies the remaining helper/lock path
connection without invoking the private reuse validator. Its trusted input is an
explicit SHA-256 for the retained candidate catalog, supplied independently of
the relocation mapping. The catalog selects one named candidate and authenticates
its exact pre-query compilation seal, including the original native root. Neither
the mapping nor a newly edited seal can replace that digest binding.

The closed mapping has `schema: "verifiedos-contained-compiler-relocation/1"`,
`candidate`, and `files`, an object mapping each historical absolute helper/lock
path to its explicit restored absolute path. Coverage must equal every helper
and the lock named by that seal; missing or additional paths refuse. Every mapped
file must match its seal-owned SHA-256. Unsupported seal/catalog shapes,
substituted candidates, corrupt seals, malformed/duplicate JSON keys, linked or
escaping restored paths, and any input drift before return refuse the whole
operation. There is no prefix replacement, inferred fallback or receipt rewrite.

A successful report binds catalog, seal, mapping, verifier and every mapped file
identity. It states only that these exact historical helper/lock bytes are
available at those explicit restored locations. It performs no population or
library rescan, compilation, query, checker, qualification, copying or cache
publication. This standalone report supplies no compilation reuse, complete
kernel qualification, target acceptance or checker resume. The separately
reviewed status connection below supplies the bounded compilation-only check.

Acceptance requires independent fixture controls for exact coverage, positive
mapping, catalog/seal/candidate and mapped-byte substitutions, malformed inputs
and final recheck drift, followed by a read-only run against the real retained
VM seal and restored helper/lock files. Preserve historical receipts and useful
prior output on refusal; retain only metadata mapping/report outputs in the
assigned lane. The integrator records focused local checks and leaves hosted
acceptance to the user.


### Read-only relocated-compilation status

The [bounded status connection](contracts/contained-compiler-reuse.md#bounded-relocated-compilation-status-connection)
is implemented in public revision `bd420567e2abc7b4023df775e219ddb0958a47d1`
and private helper revision `37c154a7a51123008aa940150cefaf8674e55662`.
The private validator parses exactly the catalog/seal/mapping bytes whose
identities it binds, independently repeats mapping validation, preserves all
existing compilation/source/tool/library checks and rechecks the connection
before return. It admits only explicit read-only compilation-tier status;
execution, priming, cold bypass, profile requests and implicit index lookup refuse.

The final native run revalidates the real retained `vm-clean-rebuild-1` candidate
using exactly the committed four-helper driver deployed in its assigned guest
lane. It reports compilation `reused` and `inputs_stable: true`; queries, kernel
and classification remain `not_run`. The original receipt remains SHA-256
`fdd3e16a7268cf07338ce44df6d0c91a8838e2ad7a496ad459be266b0f79577b`,
and the original raw seal remains
`efccc80f0186b5686753cf9e9620ea66f8a5ca978fad6cd8d9b7143321564828`.
Both are unchanged after the run. The local handoff retains the exact connection,
mapping, deployment/driver identities, command inputs and final status metadata;
no contained compiler source, object, executable or installed library is exported.
The native deployment contains only the four reviewed helper scripts.

Focused public connection and controller controls, private positive/refusal
controls including transient mapping substitution/restoration, original-path
regressions and public typing/import checks pass. These checks establish this
finite status boundary, without a complete compiler qualification or target
verdict. No compilation, proof query, kernel audit, staging or cache publication
runs. Q39 and Q43 retain their actual complete-qualification/default-reuse joins.

The supported entry is an isolated public checkout. The controller's
[native-path validation](../../tools/vos/compiler_build.py#Settings.validate)
requires the compiler source, helper, opam and native output roots to be outside
that invoking checkout. The explicitly selected restored private Git source is
outside a dedicated public lane, and the successful status above uses that route.
Direct invocation from the primary checkout refuses that same source because it
resides below the primary's `out/migration-retained/` directory. Direct primary
invocation is not a qualification prerequisite: subsequent work uses its assigned
public lane and integrates its public changes into local `main` through the
ordinary fan-out handoff. No source move, copy, path alias or containment
relaxation is needed for this route.

The [continuation handoff](contracts/contained-compiler-reuse.md#continuation-from-an-isolated-public-lane)
specifies the inputs for an isolated checkout. Historical status arguments
refer to a retired lane. A new invocation binds its own absolute paths and
revalidates every retained input.

## Bounded Parser diagnostic

The [Parser diagnostic manifest](retained-evidence/q39/bounded-parser-profile-20261013/manifest.json),
SHA256 `813cb9697c5284b13ff8686e99d03441de54baae658db32b4919901470a31d8e`,
binds the isolated profiling attempt and verifier. The checker is interrupted
with SIGINT and exits at -2 after 85.034 seconds; all 14,490 sealed input identities
match before and after. The last printed declaration is
`Complete.Valid.is_validator_forall_items`. Buffered, truncated profiling output
identifies no active unfinished event, cause, forward progress or nontermination.
This diagnostic supplies no kernel acceptance and justifies no unbounded restart.

### Capture prerequisite at the locked checker

The selected diagnostic basis remains the retained
[Parser-only operation](retained-evidence/q39/bounded-parser-profile-20261013/operation.json):
the copied `vm-qualified-build-1/compiler/cparser/Parser.vo`, its original
`compile-seal.json`, and that operation's locked `q39-port` checker. The
[compressed binding manifest](retained-evidence/q39/bounded-parser-profile-20261013/bindings.json.gz)
owns their exact identities and those of the inspected `newProfile.ml`,
`newProfile.mli`, `coqchk_main.ml`, `mod_checking.ml` and `conversion.ml` sources.
Read-only inspection of the restored files matches those retained identities.
This is a selected basis for defining a future observation, not a fresh complete
seal or permission to rerun the operation. A later invocation must still bind and
revalidate its complete inputs under the
[continuation handoff](contracts/contained-compiler-reuse.md#continuation-from-an-isolated-public-lane).

The locked [profiler implementation](https://github.com/rocq-prover/rocq/blob/V9.3.0/lib/newProfile.ml)
queues begin/end records through a `Format.formatter`; `output_event` requests no
formatter flush. `format_footer` flushes the formatter. The
[checker entry](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/coqchk_main.ml)
registers `NewProfile.finish` and channel closure through `at_exit`. Its inspected
argument parser exposes profile-file selection, without an unfinished-event
snapshot or flush command. The retained signal-terminated fragment therefore
cannot identify the active event from its last unmatched begin record.

The [public profiling interface](https://github.com/rocq-prover/rocq/blob/V9.3.0/lib/newProfile.mli)
does expose `pause`, `resume`, `finish` and footer formatting. `pause` returns an
opaque accumulator rather than an active-stack export. In the implementation,
`finish` leaves a frame under the name `process`; it does not enumerate and label
all still-active frames. Calling it from a new signal handler cannot be assumed
to produce an accurate interrupted stack. Such a handler would also be a new
diagnostic executable/interface needing its own reviewed contract and controls.

Two narrower observation levels remain distinct. `mod_checking.ml` includes the
constant name in `check_constant` profile arguments; its ordinary progress line
precedes type and body checking. `conversion.ml` wraps closure conversion in a
`Conversion` event without term arguments. Even a flushed constant/conversion
stack would locate activity, not identify the compared terms, a defective
reduction, forward progress or a completion bound.

| Proposed route | Current disposition |
| --- | --- |
| Repeat the retained command with its default signal termination | Refused: the retained run already lacks the unfinished buffered event; no new capture mechanism is supplied. |
| Enable more profile components | Unselected: extra events do not guarantee that the last active frame is flushed, and `Conversion` carries no compared-term arguments. |
| Add a signal handler that calls `finish` | Unselected: the inspected API does not establish an interrupted-stack export or safe handler behavior. |
| Repeat the passive native stack sample | Unselected: the existing symbol sample already establishes closure-conversion activity; it supplies no compared-term identity or progress bound. |

The immediate missing input returns to Q39: a scoped, qualified observation
adapter or separately justified external capture method. Its acceptance must
distinguish a completed event, a still-active nested event and a truncated stream
on a bounded independent control before any real Parser attempt. It must preserve
the raw event prefix, label interruption explicitly, and never synthesize successful
event completion. If its hypothesis concerns a particular reduction, it must bind
the actual term/environment evidence needed to decide that hypothesis; a function
name alone is insufficient. Exact executable/source identities, output ownership,
supported stop/cleanup behavior and a wall-time/resource cap belong in that
adapter's landed predicate before implementation or use.

The [external observation qualification contract](contracts/contained-checker-observation.md)
fixes bounded independent `perf`/DWARF controls for native stack localization.
The installed tool lacks supported DWARF/ELF unwinding. A privately extracted,
license-reviewed Ubuntu candidate supplies those features without a shared
installation, but its single bounded run refuses the prescribed `cpu-clock:u`
sampling event before control activation. The C and historical locked-OCaml
controls compile; the recorder exits unsuccessfully, both owned process groups
are empty after cleanup, and bound inputs remain unchanged. No active sample,
replay, interruption/truncation qualification or complete observer verdict is
accepted. No real checker or proof object was launched. This rejects the tested
tool/event/kernel tuple without deciding whether another tuple could work.

The one-worker GDB tuple passes the bounded C and locked native OCaml stack
controls. The matched Parser capture and offline replay locate the sampled
conversion in body inference and reject the final-comparison hypothesis at
that stop. The [timed Parser observation](contracts/contained-checker-observation.md#timed-control-qualification-and-parser-observation-outcome)
identifies a long conversion in the first application argument.
[Debugger controls](contracts/contained-checker-observation.md#bounded-debugger-worker-count-comparison) · [Matched Parser stop](contracts/contained-checker-observation.md#matched-stop-and-phase-decision)

## Bounded MenhirLib Validator_complete proof-script repair replan

Based on the [static root-cause diagnosis](contracts/contained-checker-observation.md#static-root-cause-diagnosis-of-the-parser-argument-stall),
this bounded Q39 replan commissions a proof-script-only repair in
`MenhirLib/Validator_complete.v` inside `is_validator_forall_items`:

- **Authorized edit:** Keep `im` abstract in `is_validator_forall_items` using
  `intros Him` + `rewrite -Him in Hlookahead` + `clear Him` instead of
  `intros ->` (and update `items_map ()` references inside that proof script
  to `im`). Preserve every statement, definition, transparency/opacity setting,
  hypothesis, admission, compiler flag, and extracted OCaml output.
- **Bounded repair budget:** At most 3 proof-script candidate edits or 30 active
  minutes for the repair and frozen-reading/extraction verification, under the
  [portable proof workflow](../assurance/proof-assistance.md#bounded-repair-workflow).
  Stop immediately on any frozen-reading difference, extraction difference, or
  unexpected kernel failure.
- **Required gates:**
  1. Exact `Set Printing All` and `Set Printing Universes` frozen-reading
     comparison in the same locked Rocq 9.3.0 switch across generic
     `Validator_complete.Make A`, generic `Interpreter_complete.Make A`, and
     concrete `compcert.cparser.Parser`, with zero differences.
  2. Byte-for-byte identical extracted `.ml` and `.mli` files across all
     `extraction/` outputs.
  3. Two fresh sealed Q39 qualifications on the resulting private revision
     against [the original Q39 lock](evidence/q39-20261203/contained-compiler.lock)
     (SHA-256 `982f22ed4165415d83b9fc73fd0337b6c49e9db732dd930c00e1d53726506cdf`,
     OCaml 4.14.4, Dune 3.24.2, Rocq 9.3.0, Menhir 20260209, `-ignore-coq-version`,
     `-bytecode-compiler yes` VM profile) across two independently lock-imported
     switches.
  4. Genuine unchanged Q43 complete-tier default-index reuse (zero compilation,
     query, or kernel execution) and read-only status verification.

Consumer campaigns, HELLO reproduction/refusal controls, 270-argument
typed/untyped target replay, manifest restaging, and hosted validation remain
required before closing Q39 or Q43.

### Approved extension to MenhirLib.Main.Make.parse_complete

- **Diagnostic basis:** With `Validator_complete.is_validator_forall_items`
  repaired, `coqchk -o -bytecode-compiler yes -norec compcert.cparser.Parser`
  passes all of `Complete.*` in `2.71 s`, checks `MenhirLibParser.parse`
  (`53.34 s`) and `MenhirLibParser.parse_correct` (`57.79 s`), and reaches
  `MenhirLibParser.parse_complete`, where `Complete.Valid.complete_is_validator H`
  triggers `coqchk`'s `l2r = false` right-hand unfolding of
  `Complete.Valid.is_complete ()`.
- **Authorized edit:** Keep `Definition parse`, `safe_validator`,
  `complete_validator`, and `parse_correct` byte-for-byte untouched, and apply a
  proof-script-only repair in opaque `Qed` theorem
  `MenhirLib.Main.Make.parse_complete` using
  `@eq_ind (unit -> bool) Complete.Valid.is_complete (fun f => f () = true -> Complete.Valid.is_complete () = true) (fun x => x) complete_validator (eq_refl Complete.Valid.is_complete) Hcomp`.
- **Extended gates:** Gate 1 additionally compares exact `Set Printing All` and
  `Set Printing Universes` frozen readings across generic `MenhirLib.Main.Make A`
  and concrete
  `Parser.MenhirLibParser.{complete_validator,safe_validator,parse,parse_correct,parse_complete,unambiguity}`
  and
  `Parser.{safe,complete,translation_unit_file,translation_unit_file_correct,translation_unit_file_complete}`;
  Gate 2 compares all files under `extraction/` (334 `.ml`/`.mli` files; 337
  files total); Gates 3 and 4 remain two fresh sealed Q39 qualifications across
  the two independently lock-imported switches and genuine unchanged Q43
  complete-tier default-index reuse plus read-only status.
- **Budget:** At most 3 candidate edits or 30 active minutes for the repair and
  frozen-reading/extraction verification under the
  [portable proof workflow](../assurance/proof-assistance.md#bounded-repair-workflow).

### Approved classification-matcher repair in private test/verifiedos-q39

- **Diagnostic basis:** Qualification 1 (`qual-1`) on private revision
  `fed311f12316792afa3928f9a6ca720519f0c85d` passed all 7 clean compilation
  stages (`proof` `236.02 s`, `extraction` `7.57 s`, `ccomp` `7.04 s`), Make
  enumeration (`215` roots), Program-obligation metadata queries
  (`compcert.cheririscV.CapAsmgen`, `compcert.cheririscV.CapGlobalenvs`,
  `compcert.cheririscV.CapMemory`, `compcert.security.Backtranslation`), and
  full 215-root `coqchk -o -bytecode-compiler yes` (`exit 0` in `573.72 s`),
  reporting `<none>` for type-in-type, unsafe (co)fixpoints, and assumed
  positivity, `ec_public_first_order` absent, and `171` `* Axioms:` entries,
  then failed closed in `audit.environment(...)` (`passed: false`,
  `cache/index.json` untouched).
- **Identified lexical-matcher gaps:** Three gaps in private `audit.py`
  (`61c8f0f67c1975b3f4a1b73828dd40b9e2562c1ac8656f066fb692b5e1502138`):
  1. Nested `Stdlib` module resolution
     (`Stdlib.Logic.Eqdep.Eq_rect_eq.eq_rect_eq` declared inside
     `Stdlib/Logic/Eqdep.v` rather than `Stdlib/Logic/Eqdep/Eq_rect_eq.v`).
  2. Rocq proof-structuring braces and bullets immediately preceding
     `Admitted.` / `Qed.` / `Defined.` / `Abort.`
     (`compcert.security.BtBasics.genv_def_to_ident` and
     `compcert.security.BtInfoAsm.match_mem_external_call_establish1`,
     bringing `admitted_count` from `60` to `62`).
  3. Opaque-sealed functor instantiations (`52` interface members across
     `compcert.backend.Allocation.DS`, `compcert.backend.Deadcode.DS`,
     `compcert.backend.Liveness.DS`, `compcert.backend.CSE.Solver`, and
     `compcert.backend.Tunneling.U`, instantiated from opaque-sealed
     `compcert.lib.UnionFind.UF : UNIONFIND`,
     `compcert.backend.Kildall.Backward_Dataflow_Solver : BACKWARD_DATAFLOW_SOLVER`,
     and `compcert.backend.Kildall.BBlock_solver : BBLOCK_SOLVER`).
- **Authorized bounded scope:** Edit only private
  `test/verifiedos-q39/{audit.py,reuse.py,test_audit.py,test_reuse.py,test_relocation.py}`
  with zero compiler or proof source changes from
  `fed311f12316792afa3928f9a6ca720519f0c85d`; preserve `HISTORICAL` `seal/1`
  and `seal/2` `audit.py` digests at
  `61c8f0f67c1975b3f4a1b73828dd40b9e2562c1ac8656f066fb692b5e1502138` while
  updating `AUDIT_SHA`; classify opaque-sealed functor members explicitly as
  `SealedFunctorInterface` (binding both instantiation and functor/module-type
  source sites, refusing unknown or ambiguous functors/module types and
  refusing any `Admitted`/`Axiom`/`Parameter` inside sealed functor bodies,
  while keeping `admitted_census` and `admitted_count` strictly `Admitted`);
  pass all private unit/refusal controls and the `qual-1` 171/171 dry-run
  classification; then run the two fresh sealed Q39 qualifications and Q43
  default-index reuse.
- **Budget:** At most 3 candidate edits or 30 active minutes for the matcher
  repair and unit/refusal controls.

### Qualification and reuse verdict

- **Frozen comparison and extraction parity (`fed311f12316792afa3928f9a6ca720519f0c85d`):**
  In switch `verifiedos-contained-compiler-9.3.0-ocaml-4.14.4` under
  `/root/build/q39-opam-root` against baseline
  `37c154a7a51123008aa940150cefaf8674e55662` (`MenhirLib/Main.v` baseline
  SHA-256 `60a12aa75f505b4beac075eb4c5e4cdbf113ed872b446149263adf21c96a3a8d` ->
  candidate `2f4bc1296d1b4abf6c6bee4f96be0dd3fb73cefa440c31d288be4dea669c6c7c`;
  `MenhirLib/Validator_complete.v` baseline
  `c7e1f4f25be2a4371d06dd1d01ea2adb21d889c1c18739ebf74afca8408b4f64` ->
  candidate `ba48b53576b8c150e2e015f3cf5b696805327b3e7c7cde1bf29f98bb43f039c`), all
  four frozen queries pass with zero non-location differences:
  `query_a_validator` (query
  `d1b6a8defbf83299bac56700b2aeec6de3960e39a16fb4e12d3bc2254e04a434`, baseline
  `0ce50888288713d2ea97c9e9cc24166a8a0c108443aa14856c8d823b74f8f368`, candidate
  `10c327c74ab68034ba872020970c16837550e79986aa091549851488f85e156f`),
  `query_b_interp_complete` (query
  `ed2129a3889b8ed52a3656cd82089a3dc3a35a0560bcfc23cfb94eecb4a3b331`, both
  `2b6bbba66a00b2f292986417f2c2410e4e0b90f1db9d1f4d4ffb06bc7d63dc39`),
  `query_d_main` (query
  `164dc34220a8c480e1c0405ac2e8372af99117d4c0fad1d06295e1ad3c88004f`, baseline
  `fd070b42ddb6155b6eefb3c39dc938721802433aaa18fbc4ec58a8dd46aa63a7`, candidate
  `af434aa4b0e6e997de42e256334ed035ca419d7b43af390e3e071cb92aaac0b3`), and
  `query_c_parser_full` (query
  `bd714b46ee89d6882b4ce583ba2a924a28b2ff8d9f6f2dc8b3062230f952255a`, baseline
  `27c00326a273cd8dc9a121c2e6dbeee1a6f73b61cbb6ad2f1ad8873f8ca8e24b`, candidate
  `9251c80e8397f5c7591ff07ff0fd0677d9bcb2b75bd45c5369aa8bb71c8b52be`). All
  `334` `.ml`/`.mli` files (`337` total pre-`ccomp` extraction files) are
  byte-identical, and `coqchk -norec compcert.cparser.Parser` exits `0` in
  `235.75 s` (log SHA-256
  `efba2122173f93c26daa27f33a6075cd020009155761cdb5c048a82ee5393811`).
- **Private matcher repair (`916797e3d57b71d659f54ef0dbf72927357c543d`):**
  All `139` unit and refusal tests pass (exit `0`), AST import closure is
  clean, and `qual-1` `171/171` dry-run classification passes. The reviewed
  driver manifest `driver-manifest-v2.json` has SHA-256
  `213daee0a1950fa8530a724598e008a6a21a0a15e2f5093c15492630b51df86c`
  (`audit.py` `27540a0252e7dfa9e1f651aeff4446f5c9e994c19ae5e2f097c6ac8bbf02ce6b`,
  `build.py` `54942b2c3899c8a51ba363dd46fbb6d15b3ac4bf41dee5bf40ec0737bce79f51`,
  `qualify.py` `9ebe3aebddc0f8c4104e8ef3ee523b99860c397628ebbad99642c55691de34f3`,
  `reuse.py` `ca95ff7b1044e9cff2c17ccb4d75e7b115053ef7657540311325e910c966839d`).
- **Dual independent fresh sealed VM qualifications:** Both `qual-v2-1` (switch
  `verifiedos-contained-compiler-9.3.0-ocaml-4.14.4`) and `qual-v2-2` (switch
  `verifiedos-contained-compiler-9.3.0-ocaml-4.14.4-replay`) build against lock
  `982f22ed4165415d83b9fc73fd0337b6c49e9db732dd930c00e1d53726506cdf` (archive
  `ca34a15d10eae0b6b4215bae444cc399bb43ec1f934a1610936ea1a2574b4d8e`,
  `-ignore-coq-version`, `-bytecode-compiler yes`) and both pass (`exit 0`,
  `passed: true`, `inputs_unchanged: true`, `compiled_count: 215`, `<none>`
  unsafe summary entries, `ec_public_first_order` absent). Both classify an
  identical set of `171` axioms (`8` Stdlib `Axiom`, `7` CompCert `Axiom`, `42`
  CompCert `Parameter`, `62` CompCert `Admitted`, `52` CompCert
  `SealedFunctorInterface`). Measured timings are `1074.29 s` total (`610.83 s`
  compile [`591.68 s` proof, `11.28 s` extraction, `7.36 s` `ccomp`], `91.66 s`
  queries, `350.47 s` kernel, `7.88 s` classification; `455.31 s`
  qualification) for `qual-v2-1` (`ccomp` `15,983,720` bytes, SHA-256
  `72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a`) and
  `1078.10 s` total (`620.17 s` compile [`607.23 s` proof, `6.85 s` extraction,
  `5.53 s` `ccomp`], `92.19 s` queries, `345.23 s` kernel, `7.88 s`
  classification; `450.15 s` qualification) for `qual-v2-2` (`ccomp`
  `15,983,776` bytes, SHA-256
  `6f0d0523cdb94a6861aba9c6f393be77e7850097a27086e72518a14652dc9159`).
  `vos.compiler_provenance.read` passes on both `ccomp` binaries, and all
  `334` extracted `.ml`/`.mli` files match byte-for-byte across both switches
  and the pre-edit baseline while the two switch-bound `ccomp` binaries carry
  distinct digests.
- **Retained metadata bundle and open scope:**
  [validator-repair-qualification-20261203/manifest.json](retained-evidence/q39/validator-repair-qualification-20261203/manifest.json), SHA256 `11c6b271505f330f6ab3576c557edc8acacf8e8ed222c32b1a9c259f9ef016e9`.

## Consumer qualification and restaging verdict

All remaining local Q39 consumer, target-replay and firmware-restaging checks pass on `qual-v2-1` (`72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a`) and `qual-v2-2` (`6f0d0523cdb94a6861aba9c6f393be77e7850097a27086e72518a14652dc9159`) against source-bound focused simulator builds (`bundled_model_tests: "not-run"`), leaving only user-owned Host CI and cold Guest CI open:

- **`Pld_arg` inspection and 270-argument replay:** Read-only inspection confirms `riscV/TargetPrinter.ml` (lines 332–335, SHA-256 `493f9d0012956796d6deafd1ad50f9cf4f38d5808e878b2fb1da0c80ffa88067`) carries the `Pld_arg` arms (`Mint32|Many32` and `Mint64|Many64`) used by untyped `-S`, while `-fverifiedos-typed` lowers `Mach.Mgetparam` through `riscV/TypedScalarAsm.ml` (lines 154–162, SHA-256 `bfd085668d24d46df2b250580b51d07716f0e331f69c2308915d6b01ca32c2a9`). A non-inlined 270-argument call passes untyped `-S` (`exit 0`), emits byte-identical typed `-fverifiedos-typed` streams across `qual-v2-1` and `qual-v2-2` (`51b8016c7976520f39104e37632b27ee8d8e64cd28bc6931b4e877d2c2ce21ee`), passes `compiler-diff program` (`verdict: "pass"`, `code: 0`, `12,552` records, trace digest `8ba4ae90f02d2f9c`, `-interp` `0`), and catches a perturbed-270th-argument control (`verdict: "fail"`, `code: 1`, `-interp` `1`).
- **M1.2f campaigns and switch parity:** `compiler-diff program` (`--generate 12 --seed 1 --interp`) passes `12/12` on both `qual-v2-1` and `qual-v2-2` (`green: true`, all 12 `capability_roundtrip: true`, 11 `-interp`-checked cases `0`) with identical assembly streams and trace digests across both switches; `--generate 6 --seed 1 --perturb --interp` detects all `6/6` shifted checks (`green: true`, `6/6` `fail`, `code: 1`, `interp: 1`); and `compiler-diff component` on `tools/wasm-oracle/ipc_oracle.c` passes purecap execution (`verdict: 0`, `"true\n"`, `source_disagrees: false`) with full locked toolchain provenance.
- **HELLO dual-checkout reproduction and refusal:** [hello.py](../../tools/bedrock2-lowering/hello.py) and [HELLO.md](../../tools/bedrock2-lowering/HELLO.md) bind `qual-v2-1` (`72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a`). Passing `qual-v2-2` refuses with exit `1` (`compiler differs from Q39's locked rebuilt executable`). Running `--check --controls` across two independent isolated checkouts in `verifiedos-rupicola-9.2.0-ocaml-5.4.1` reproduces [gallina-hello.s](../../corpus/gallina-hello.s) (`e126ecf0e0ef047c2669881fc5cd18955f0900d87d86ee4a32897c1c14b97975`) and its image (`bb5ccdfae4b64bfcc30c95d125477ca7d7fc8a3820da710598e0b770790811d0`, `5,045` records, digest `de14cb6d7364f336`) identically and detects all three negative controls (`wrong-gallina-character`, `untagged-client-slot`, `missing-client-store`).
- **Firmware manifest restaging and focused tests:** `run.py boot-crypto stage` (`--check` exit `0`) and `run.py boot-handoff chain-stage --preserve-images` (`chain-verify` exit `0`) refresh `firmware/crypto/target/manifest.json` (`5030dcdd083e25eb4a2f9a7c7856aba95a34e819d5300c3563344d74cc0fafac`) and `firmware/chain/target/manifest.json` (`4fa9d9bdb4b44caf2eba60304fe3dcf15deaaff5210724d59f58299f6329e626`) with full locked `toolchain` provenance while keeping every `.s` stream and all 6 signed images byte-identical. All 16 required focused test suites pass.
- **Retained metadata bundle:** [consumer-qualification-20261203/manifest.json](retained-evidence/q39/consumer-qualification-20261203/manifest.json), SHA256 `40bb52c296d7b3f896d8f97680219fbac6c9ba5a0e2f93718596d28b2cc9c688`. User-owned Host CI and cold Guest CI remain open.
