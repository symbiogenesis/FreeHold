# OCaml toolchain resolutions

Each `.lock` file records the complete compiler, root-package and installed-package versions of a project switch in the portable `opam switch export` format. Source pins and compatibility patches follow the qualification rule below. The current snapshots select released packages. Candidate recipes may advance under the refresh contract below. The package repositories supply release metadata and verify downloaded archives against their checksums. Updating repository metadata does not change the versions an import requests.

| Snapshot | Project switch | Key tool versions |
| --- | --- | --- |
| [sail.lock](sail.lock) | `verifiedos-sail-0.20.3-ocaml-5.4.1` | Sail 0.20.3, Dune 3.25.0, csexp 1.6.0 |
| [proof-gate.lock](proof-gate.lock) | `verifiedos-rocq-9.3.1-ocaml-5.4.1` | Rocq 9.3.1, Stdlib 9.2.0, Dune 3.25.0 |
| [certirocq.lock](certirocq.lock) | `verifiedos-certirocq-0.9.1-ocaml-4.14.4` | CertiRocq 0.9.1+9.1, Rocq 9.1.1, CompCert 3.18 |
| [quickchick.lock](quickchick.lock) | `verifiedos-quickchick-9.3.1-ocaml-5.4.1` | QuickChick 2.2.1, Simple IO 1.12.0, ExtLib 0.13.2, Rocq 9.3.1, Stdlib 9.2.0, Dune 3.23.1 |
| [rupicola.lock](rupicola.lock) | `verifiedos-rupicola-9.2.1-ocaml-5.4.1` | Rupicola 0.0.11, bedrock2 compiler 0.0.9, Rocq 9.2.1 |
| [contained-compiler.lock](contained-compiler.lock) | `verifiedos-contained-compiler-9.3.1-ocaml-4.14.5` | Rocq 9.3.1, Stdlib 9.2.0, OCaml 4.14.5, Dune 3.25.0, Menhir 20260209 |

The [December dependency review](#rocq-dependency-refresh) checked the
existing snapshots against refreshed repository metadata. The qualified
switches keep their tested package versions until the affected consumers
pass their checks. CertiRocq stays on Rocq 9.1.1 under its release bounds.
The [bounded 9.3 qualification](certirocq-compatibility.md#native-trial-verdict)
builds CompCert but stops at a WasmCert executable-definition adaptation.
CertiRocq's OCaml 4.14 closure also excludes Jane Street PPX packages that
require OCaml 5.1. Rupicola's Rocq 9.2 runtime and the QuickChick 2.2.1
package each require Dune below 3.24.

[Hosted qualification](https://github.com/symbiogenesis/FreeHold/actions/runs/52224590044)
at `41b52483276dd34511fc2bfb47cef31d03b70a76`, attempt 1, supplied the
proof, Sail, replay and QuickChick exports. Its production comparison used
the previous locks. Keep those results separate from acceptance of the
revision that installs the new defaults.

The Sail, proof, QuickChick and Rupicola switches use OCaml 5.4.1 and ocamlfind 1.9.8. OCaml 5.5.2 is available, but the [released findlib package](https://opam.ocaml.org/packages/ocamlfind/ocamlfind.1.9.8/) requires OCaml below 5.5.0; its 5.5-compatible package is `1.9.9~preview`, marked `avoid-version`.

The Sail switch locks Sail 0.20.3, and [Q37's note](../../docs/implementation/completion-log.md#q37-upgrade-the-sail-switch-to-sail-0203) compares its outputs over the model with 0.20.2's. Its [release notes](https://github.com/rems-project/sail/releases/tag/0.20.3) list reduced memory use in the Lean and Rocq conversion, colon-separated `SAIL_PLUGIN_DIR` lists, a `--tool` subcommand mechanism carrying a JSON comment stripper and moving `--fmt`'s arguments after it, and `where` reserved as a keyword. No project tool passes `--fmt`, `SAIL_PLUGIN_DIR` or `strip_json`, and the model's Sail sources use `where` only in comments and one string literal. The release's library declares in an implicit `corelib` project what 0.20.2 declared in `flow.sail` or built into the compiler: the integer comparisons, `__id`, `__size`, `__deref`, `internal_pick` and the `undefined_*` builtins. It also spells the Rocq externs of Euclidean division `e_div` and `e_modulo`. Sail is the model's acceptance compiler. Its paired Rocq support library, `rocq-sail-stdpp`, is published as 0.20.2 and 0.20.3, the latter tagged on 2026-09-24 and published in `rocq-released` on 2026-09-28 by [rocq-prover/opam#3872](https://github.com/rocq-prover/opam/pull/3872), each conflicting with every Sail version but its own and requiring `rocq-core` below 9.3, so the locked Sail's Rocq output pairs with 0.20.3. That bound is the published package's: the 0.20.3 source's own opam file requires `rocq-core` 9.0 or later with no upper bound. The proof, replay and Sail switches use Dune 3.25.0.
Rocq 9.3.1 retains `rocq-stdlib` 9.2.0 and the replay switch adds
`rocq-stdpp` 1.13.0.

The proof switch carries no Sail support library. The
[standalone hosted campaign](sail-compatibility.md#standalone-hosted-source-campaign)
built the reviewed package with its source patches and ran the package tests,
strict compilation, assumption audits and recursive checks. A second runner
imported the full frozen export, repeated acceptance and reproduced the export.
The campaign is separate from installing the published package or accepting
the full model's Rocq output. The [canonical-term record](../../docs/assurance/canonical-machine-term.md#routes-that-take-the-five-out)
owns the additional proof obligations.

The default proof snapshot contains the libraries loaded by the tracked proofs. The [specification](../../docs/spec.md#r-05-018b) makes qualified stdlib, stdpp and coqutil imports the first choice for new list, map, word or arithmetic helpers. Q35e's [private qualification switches](c-refinement-qualification-switches.md) keep their own stdpp dependencies. When a qualified Sail support or proof consumer needs stdpp, record its version and assumptions in that switch.

[The Rocq replay snapshot](rocq.lock) retains stdpp 1.13.0 and the exact
bytes consumed by the [Fiat-Crypto emission receipt](../../docs/implementation/fiat-crypto-emission.md)
and the standalone [Sail support qualification](sail-support-qualification.json).
Use the proof gate's snapshot for local provisioning and Guest CI.

The proof switch locks `rocq-core` and `rocq-runtime` 9.3.1 with
`rocq-stdlib` 9.2.0. Its source and kernel audits cover the following issues.

- **Fixed in Rocq 9.3.0 ([#21839](https://github.com/rocq-prover/rocq/issues/21839), [#22382](https://github.com/rocq-prover/rocq/issues/22382), and `Print Assumptions` type traversal):** Rocq 9.2.0's kernel and `rocqchk -o` accepted proofs of `False` in ordinary fixpoint code (listed on the upstream [critical-bug list](https://github.com/rocq-prover/rocq/blob/master/dev/doc/critical-bugs.md)); Rocq 9.3.0 rejects all three upstream counterexamples as ill-formed recursive definitions. Rocq 9.3.0 also makes `Print Assumptions` and `Print All Dependencies` traverse definition types ([changelog](https://github.com/rocq-prover/rocq/blob/V9.3.0/doc/sphinx/changes.rst)), adds the `indices_matter=false` section required by the [kernel recheck](../README.md#current-evidence-and-generated-documentation), reserves `is` and `of` as keywords, and defaults `missing-proof-command` to a warning.
- **Universe checking.** The regression for
  [#22287](https://github.com/rocq-prover/rocq/issues/22287)
  exercises the module-local setting leak. The source audit still rejects
  setting or unsetting `Universe Checking` under any locality prefix.
- **Module subtyping.** The regressions for
  [#22510](https://github.com/rocq-prover/rocq/issues/22510) and
  [#22387](https://github.com/rocq-prover/rocq/issues/22387) exercise
  inductive mismatches. The gate retains its module and assumption audits.
- **Cofixpoints.** The [reviewed release archive](../../docs/implementation/evidence/opam-20261224/rocq-regressions.md#inputs)
  carries the guard checks for [#22386](https://github.com/rocq-prover/rocq/issues/22386)
  and [#22389](https://github.com/rocq-prover/rocq/issues/22389).
  The source audit delegates cofixpoints to this exact release. On 9.3.0 and
  other unqualified pins it still refuses coinductive forms and notation
  tokens that could disguise them.

[Rocq 9.3.1](https://github.com/rocq-prover/rocq/releases/tag/V9.3.1)
includes the resolver-roots fix from [#22556](https://github.com/rocq-prover/rocq/pull/22556)
and the [reviewed backports](../../docs/implementation/upstream-prs.md#upstream-r-2).
The [object format](https://github.com/rocq-prover/rocq/blob/V9.3.1/doc/sphinx/changes.rst#changes-in-931)
changed from 90300 to 90301. Rebuild dependencies and proofs from source
in a clean switch for this release and for VST requalification. Check the
[remaining checker fix](../../docs/implementation/upstream-prs.md#upstream-r-1)
separately before retiring any restriction.

The qualification record retains the
measurements and reproduction for the affected checker.
[Upstream report](https://github.com/rocq-prover/rocq/issues/22555#event-32794329058),
[qualification record](../../docs/assurance/checker-resolver-anomaly.md).

The CertiRocq oracle switch selects OCaml 4.14.4 and ocamlfind 1.9.8. The unmodified CertiRocq 0.9.1+9.1 release fails its native `certirocqc` bootstrap with OCaml 5.4.1: the bootstrap's C wrapper includes its runtime's `Hd_val` macro beside OCaml's runtime header, and [5.2.0 defines that name as an inline function](https://github.com/ocaml/ocaml/blob/5.2.0/runtime/caml/mlvalues.h) the macro collides with. [OCaml 4.14.4 defines it as a macro](https://github.com/ocaml/ocaml/blob/4.14.4/runtime/caml/mlvalues.h) token for token identical to CertiRocq's, so the release bootstraps there without a patch. CertiRocq admits OCaml 4.13 or later and Rocq 9.1.1 requires 4.14 or later. The installed dependencies retain `ocaml-compiler-libs` v0.12.4.

In that switch the unpatched release and both native bootstraps build, and
the [recorded Wasm oracle checks](../wasm-oracle/README.md#build-and-run) answer
`true` for the demo and all 84 IPC cases and `false` for the seeded negative.
The current lock is the actual fresh-root export with its OCaml 4.14.4 compiler
invariant. The create-and-import form below is the reproduction route. Before
exporting an imported switch, explicitly set its compiler invariant with
`opam switch set-invariant --switch=SWITCH ocaml-base-compiler.4.14.4 -y` so
the export carries its `compiler:` section (F-496). The Gallina vector harnesses
load Stdlib alone and compile in the proof switch, so they exercise nothing in
this one. The Docker and native import recipes select this snapshot.

The merged bootstrap header fix has a [bounded backport qualification](certirocq-hdval-adoption.md#deferred-qualification).
Its initial complete build passes, but production adoption is deferred pending
the remaining consumer and reproducibility checks. This snapshot still selects
the qualified, unpatched release.

CertiRocq and its Wasm library require Rocq below 9.2, and the oracle switch's Coq 9.1.1 compatibility package fixes the standard library at 9.0.0. Those library constraints do not limit the proof gate, QuickChick or Rupicola switch.

The contained-compiler snapshot records OCaml 4.14.5 with an explicit
compiler invariant. The [sealed compiler builds](../../docs/implementation/contained-compiler-port-decisions.md#q45-contained-compiler-candidate)
reproduced its export and passed the complete VM kernel checks.

**Qualified compatibility sources.** A reviewed recipe may select an immutable upstream commit or a checksummed release archive with bounded compatibility patches when no released package serves the locked toolchain. This applies beyond QuickChick. Its contract must name the affected consumer, unchanged semantic guarantees, exact package versions, source and patch digests, actual licence readings, stopping condition and retirement condition. A mutable branch, unrecorded patch or resolver-selected downgrade is refused. Preserve the locked prover and every dependency version unless the owner separately approves and qualifies a change; a library downgrade is not a shortcut around a compatibility failure. Keep trials in the assigned native lane and preserve shared switches byte for byte. Compile the complete selected closure under the consumer's existing settings, compare frozen elaborated readings where source semantics change, audit exact assumptions and run recursive kernel checks. A changed statement, definition or assumption returns to its owner. The affected hosted acceptance, fresh when required, must pass before exporting a production snapshot. A metadata-only build supplies no semantic or assumption acceptance. The [Sail support trial](sail-compatibility.md) is the first bounded non-QuickChick route.

**Qualified QuickChick releases.** The
[retained comparison](../../docs/implementation/retained-evidence/out/instrument-ci/52224590044/artifacts/instrument-join-41b52483276dd34511fc2bfb47cef31d03b70a76/report.json),
SHA-256 `a322acae9591dad5af147cf6266f73f8dabf87cfa568f467a4b56ce2437862fe`,
records a fresh build, property checks and independent import. The
[tracked export](quickchick.lock) and re-export have SHA-256
`187b225dfe950b6154bfe3024a096d533938b6f7f32ccf76ee29ef6ca0958b81`.
The base and both candidate runs decided the same 20 mutants with matching
verdicts. QuickChick 2.2.1 and Simple IO 1.12.0 replace the former source
pins. The switch retains released `coq-ext-lib` 0.13.2.

The [earlier ExtLib qualification](../../docs/implementation/retained-evidence/out/instrument-ci/37571154640/artifacts/instrument-join-1f11f2be8a5c44fb3600675bd03e620ef0102f81/report.json),
SHA-256 `9eceede2ed458b4ce5a2ea7a5906a9103d27a5b026fbfc825b5f3b129eada89f`,
records the clean build, property checks and independent import of
0.13.2 with the former QuickChick and Simple IO pins.

The Rupicola switch uses Rocq 9.2.1. The released lowering packages
allow the solver to select Rocq 9.3.1, but Bedrock2 0.0.9 fails to compile
there. On the unmodified
[SuppressibleWarnings.v](https://github.com/mit-plv/bedrock2/blob/v0.0.9/bedrock2/src/bedrock2/SuppressibleWarnings.v#L3)
from the checksum-verified package archive, `rocq c -q SuppressibleWarnings.v`
with Rocq 9.3.1 and OCaml 5.4.1 rejected
`Arguments warning_marker {T} msg%message_scope.` The
[argument-scope-delimiter change](https://github.com/rocq-prover/rocq/pull/21849)
makes this syntax an error by default. The package does not override it.

[vos/opam_client.py](../vos/opam_client.py) defines the reviewed opam client release,
per-architecture SHA-256 digests, package repositories, root format (`OPAM_ROOT_FORMAT`),
and root-creation route. [bootstrap_guest.py](../ci/bootstrap_guest.py) downloads that
client, initializes an isolated root, records each repository's URL and metadata stamp in
`bootstrap.json`, and imports the Sail and proof snapshots without altering the
developer's active switch. `run.py provision` verifies the client version, root format,
and repository stamps, and can install a missing client or complete a partially
initialized root without running `opam init` (which would modify shell profiles) or
upgrading an older root format automatically. See [the CI guide](../ci/README.md) for
invocation, placement, and environment setup. QuickChick's switch is built and checked
only on [the instrument switch route](../ci/README.md#instrument-switch-route), and
the [Wasm oracle route](../wasm-oracle/README.md#hosted-oracle-qualification)
tests CertiRocq. Import the remaining experimental switches manually into an
initialized root.

## Local switch installation

From the repository root in the guest, register the repositories and import the
snapshot for the switch you need. This example installs Rupicola.

```console
$ opam repository add rocq-released https://rocq-prover.org/opam/released --dont-select
$ opam update --all
$ opam switch create verifiedos-rupicola-9.2.1-ocaml-5.4.1 \
    --repos=rocq-released,default --empty --no-switch -y
$ opam switch import tools/opam/rupicola.lock \
    --switch=verifiedos-rupicola-9.2.1-ocaml-5.4.1 -y
```

Use the corresponding switch name and snapshot for Sail and the prover. For Sail,
pass `--repos=default`. These commands preserve existing switches and the active
switch. Use the [Wasm oracle recipe](../wasm-oracle/README.md#pinned-environment)
for CertiRocq.

On a local guest, `run.py provision --apply` reports QuickChick without
installing it. QuickChick builds, checks and lock exports belong to the
[hosted instrument route](../ci/README.md#instrument-switch-route).

The contained compiler has its own switch and source-containment boundary. Import
`contained-compiler.lock` by the same create-and-import route, using the switch
name in the table. The [private builds](../../docs/implementation/retained-evidence/q39/rocq-931-qualification-20261227/report.json)
each use `contained-compiler` in a separate root. The table gives the portable
project name for a fresh import. The export records released packages only and
contains no compiler source. The [port decisions](../../docs/implementation/contained-compiler-port-decisions.md)
record the rejected Rocq 9.1 pairing, bounded compatibility work, frozen comparison
and separate acceptance requirements. Preserve the compiler's original build
flags and record any `configure` version override when building its contained
source through this lock.

If an import fails after creating its switch, retry `opam switch import` against
the existing switch.

To refresh a resolution, update repository metadata, review `opam upgrade --switch=SWITCH --dry-run`, and apply the compatible upgrade in that project switch. Recheck the compiler and library constraints when newer releases appear. Run the affected model, proof, oracle or lowering checks, then export the tested versions with `opam switch export --switch=SWITCH tools/opam/NAME.lock`. Keep the export and any changed version constants together. Record the package constraint or demonstrated build incompatibility whenever an older dependency is retained.

## Rocq dependency refresh

The 2026-12-24 review selects
[`da01f8fc`](https://github.com/ocaml/opam-repository/tree/da01f8fcf288d1fb5e87ecc68850f0c4b113f901/packages)
for the default opam repository and
[`39ff49be`](https://github.com/rocq-prover/opam/tree/39ff49be3a18fbb4e1b482004f793b3d7c026a0d/released/packages)
for `rocq-released`. Across the previous snapshots, the only change to a
locked release's definition or patches raises the
[mdx 2.7.0](https://github.com/ocaml/opam-repository/blob/da01f8fcf288d1fb5e87ecc68850f0c4b113f901/packages/mdx/mdx.2.7.0/opam)
OCaml minimum from 4.08.0 to 4.11.0. Both CertiRocq compilers satisfy it.
[Guest bootstrap](../ci/bootstrap_guest.py) uses the refreshed digests for
installation and cache reuse. The
[2026-11-27 enumeration](../../docs/implementation/evidence/rocq-dependency-refresh-20261127.json)
records the earlier candidate selection. The optional
[Sail LSP closure](../sail-lsp/sources.lock.json) already selects the latest
published releases of its dependencies at the review date.

The hosted recipe selects
[QuickChick 2.2.1](https://github.com/rocq-prover/opam/blob/39ff49be3a18fbb4e1b482004f793b3d7c026a0d/released/packages/coq-quickchick/coq-quickchick.2.2.1/opam)
and [Simple IO 1.12.0](https://github.com/rocq-prover/opam/blob/39ff49be3a18fbb4e1b482004f793b3d7c026a0d/released/packages/rocq-simple-io/rocq-simple-io.1.12.0/opam)
in `verifiedos-quickchick-9.3.1-ocaml-5.4.1-recipe`. Simple IO needs Dune 3.23
or later and QuickChick needs Dune below 3.24. The solver accepted Dune
3.23.1, Rocq 9.3.1, Stdlib 9.2.0 and the updated library versions in
[the recipe](../vos/cli/quickchick.py). QuickChick 2.2.1 changes extraction of `Nat.sub`,
`Hexadecimal.int`, `Number.int` and random draws over large ranges.
Simple IO propagates the universe state returned by
`interp_constr`. Qualification must exercise polymorphic extraction and the
existing property harness. [Selected licenses](../../THIRD-PARTY.md#development-tools-contained-by-use)

The default installation imports the qualified export and restores its
compiler invariant with `--no-action`. The `--recipe` mode resolves releases
in a separate switch. Both check the release identities and reject source
pins. Both exercise polymorphic extraction in the property harness.
Candidate adoption requires a passing fresh build, property checks, independent
import and seeded comparison against the qualified lock through the
[hosted instrument route](../ci/README.md#instrument-switch-route).
Only that passing run's export replaces the lock. Stop on
a changed statement, assumption, unsupported API or failed property. Compatible
released packages retire the source pins under the existing rule.

The [CertiRocq candidate](../vos/gallina.py#oracle_candidate_build) selects
OCaml 4.14.5, which keeps `Hd_val` as a macro. The solver resolved the
Rocq 9.1.1 closure with ocaml-version 4.1.6, Cmdliner 2.1.2, csexp 1.6.0,
Rocq-Elpi 3.8.0, Elpi 4.1.3 and Hierarchy Builder 1.10.4. The recipe
requests these versions only in the new switch. Trial the same upgrades in
a private native switch imported from `certirocq.lock`, preserving the
`4.14` compiler lineage and every bounded version.
For the fresh candidate build, use the [oracle bootstrap](../ci/bootstrap_oracle.py#native)
with `--candidate` and the [native recipe's private root](../wasm-oracle/README.md#build-and-run).
It uses a separate opam root, checks the requested package versions and
installed recipe and writes a full frozen export beside the activation script.
Use `--replay-candidate` with the same build directory to verify the receipt
and import the export in a fresh root under `replay/`. This step rejects an
existing replay switch or a changed re-export.
Pass that switch and export to the comparison with `--switch` and `--oracle-snapshot`.
Require an actual successful export, unchanged demo
and IPC kernel/Wasm answers, the negative IPC control, exact consumer
assumptions, recursive kernel checks, an independent clean import and the
[complete-vector comparison](../wasm-oracle/README.md#the-purecap-counterpart-ipc_oraclec-m12f)
before replacing that snapshot. This does not resume the deferred bootstrap
backport or the Rocq 9.3 compatibility trial.

The following 2026-12-24 candidate exports use Dune 3.25.0. To reproduce
a trial, use the [create-and-import procedure](#local-switch-installation)
in a private root with the linked export. Each aarch64 build preserved the
original package names, reproduced its export after the focused check and
matched an empty-switch import dry run at every installed version.

- [Sail](../../docs/implementation/evidence/opam-20261224/sail.lock) also
  upgrades csexp to 1.6.0. Sail 0.20.3 passed the curated project's strict
  typecheck with the [pinned Z3](../z3-requirements.txt).
- [Proof gate](../../docs/implementation/evidence/opam-20261224/proof-gate.lock)
  uses Rocq 9.3.1 and Stdlib 9.2.0. Strict compilation of
  [ProofSupport.v](../../proofs/ProofSupport.v) produced no diagnostics.
  The [replay candidate](../../docs/implementation/evidence/opam-20261224/rocq.lock)
  adds stdpp 1.13.0 and compiled a `From stdpp Require Import base.` probe.
  Recursive `rocqchk -silent -o` reported no axioms for either probe.
- [Contained compiler toolchain](../../docs/implementation/evidence/opam-20261224/contained-compiler.lock)
  pairs Rocq 9.3.1 with OCaml 4.14.5 and Menhir 20260209. The fresh install
  needed an explicit `opam install --unset-root coq-stdlib.9.2.0` to preserve
  the compatibility metapackage. A Stdlib list import passed `coqc` and
  VM-profile `coqchk` with no axioms.

Keep the proof and Sail snapshots together with the replay inputs.
The [Fiat-Crypto rebuild and vector checks](../../docs/implementation/fiat-crypto-emission.md#reproduction-procedure)
use the [replay export](rocq.lock). Its SHA-256 binds the
[emission manifest](../generated/fiat-crypto/manifest.json) and
[Sail support qualification](sail-support-qualification.json).
Refresh these identities and the Rocq and Dune reviews in
[development-tools.json](../development-tools.json) together.

The [Guest staging check](../ci/opam_candidate.py#trial_exports) verifies
the reviewed proof and Sail export digests before installation and again
at re-export. The replay base must contain exactly the proof packages plus
the selected stdpp release. The [Sail support workflow](../../.github/workflows/sail-support-qualification.yml)
uses that base for both the [support campaign](sail-compatibility.md#standalone-hosted-source-campaign)
and an independent [Fiat-Crypto replay](../ci/fiat_qualification.py#build).
Select `opam_candidate: false` to revalidate production on the same main
revision as cold Guest CI. Selecting `true` replays the reviewed trial.
The replay uses a private native mount and runs as the runner user. It
checks the pinned gitlinks, archives and license bytes, imports a fresh
switch, compares exports before and after building the generator, repeats
emission and checks both headers against the tracked bytes before running
the native vectors.

The `fiat-replay-<run_id>-<attempt>` artifact holds the exports, build log,
build receipt, manifest, emission and vector results. The [join](../ci/fiat_qualification.py#verify)
checks the job output digest and verifies these files against the exact
attempt, revision and selected lock. The candidate artifact also includes
a [review patch](../ci/fiat_qualification.py#review_patch) for the proof,
Sail and replay locks, expected prover, Sail support recipe and generated
Fiat manifest. Repeating the trial with the reviewed locks already adopted
produces an empty patch. A partial adoption fails verification.
No job applies the patch. Match its changes to the independently
re-exported Guest locks. Complete the QuickChick, CertiRocq and contained
compiler checks before adoption. Update the shared tool reviews and
version-specific test and mutation fixtures with the qualified exports.
Revalidate the settled production revision with Host CI, cold Guest CI
and the support workflow with `opam_candidate: false`.

**Qualification evidence**

- The [Rocq 9.3.1 regression and resolver checks](../../docs/implementation/evidence/opam-20261224/rocq-regressions.md)
  passed on the candidate proof switch, including the cofixpoint, inductive-subtyping,
  universe-checking and standalone alias-field cases. The cold Guest proofs lane
  [replays these checks](../ci/opam_candidate.py#regressions) after matching
  its switch export. It authenticates the source archive already in opam's
  download cache and checks the exact assumptions in both checker modes.
  The `rocq-regressions/` logs retain command outputs, fixture and tool digests
  and the resolver verdict. The private aarch64 replay passed with an unchanged
  proof export. The [separate serialized-alias fix](../../docs/implementation/upstream-prs.md#upstream-r-1)
  remains outside this release.
- For [VST Floyd](../../docs/assurance/checker-resolver-anomaly.md#disposition),
  a solver dry run on the proof candidate refused `coq-vst.2.17` because
  CompCert 3.18 requires Coq below 9.3. With `rocq-core.9.3.1` fixed, the
  solver accepted `coq-vst-zlist.2.13` and `coq-flocq.4.2.2` without changing
  an installed version. The [private bundled CompCert route](../../docs/assurance/c-refinement-foundation-qualification.md#identity-containment-and-method)
  installed those prerequisites in a separate switch. The [recursive Floyd check](../../docs/assurance/checker-resolver-anomaly.md#recursive-floyd-check-on-rocq-931)
  returned complete summaries for VST 2.17's `base` and `proofauto` modules.
  The reported assumptions still need an independent review.
- The [Q45 contained compiler candidate](../../docs/implementation/contained-compiler-port-decisions.md#q45-contained-compiler-candidate)
  passed two fresh builds and complete VM kernel checks. The second build
  imported the lock into an empty opam root. Both switches reproduced the
  candidate export exactly. Both builds matched `qual-v2-1` on kernel roots,
  axiom names, source classifications and admissions. Every extracted OCaml
  source and interface matched byte for byte. The [firmware rehearsal](../../docs/implementation/contained-compiler-port-decisions.md#firmware-restaging-rehearsal)
  preserved the signed images. Production restaging and consumer validation
  have separate receipts.
- The [Fiat-Crypto replay](../../docs/implementation/fiat-crypto-emission.md#current-2026-12-24-emission-and-replay)
  matched the replay export before and after the build, reproduced the
  original header bytes on repeated emissions and passed the native vectors.
- Opt-in `opam_candidate` runs select cold [Guest CI](../ci/README.md#q45-candidate-run),
  Sail support qualification and Fiat replay. The [QuickChick release recipe](../ci/README.md#instrument-switch-route)
  separately requires compiler-invariant restore, exact re-export and a
  20-mutant seeded comparison. [proofaudit.py](../vos/proofaudit.py) exercises Rocq's cofixpoint
  checks only on the regression-tested 9.3.1 pin while preserving refusal on
  9.3.0 and unknown versions.

The [compiler provenance check](../vos/compiler_provenance.py) binds retained
target receipts to the qualified lock's SHA-256. Preserve each lock with
its sealed compiler pair and corresponding consumer evidence.

Rupicola and CertiRocq retain Dune 3.23.1 because their `rocq-runtime`
packages require Dune below 3.24. CertiRocq's
[published metadata](https://github.com/rocq-prover/opam/blob/39ff49be3a18fbb4e1b482004f793b3d7c026a0d/released/packages/rocq-certirocq/rocq-certirocq.0.9.1%2B9.1/opam)
requires WasmCert exactly 2.2.0 and Rocq below 9.2; `rocq-equations.1.3.2+9.3` is
now published for Rocq 9.3, while MetaRocq (`1.5.1+9.2`, no `+9.3` release),
`coq-wasm` (`2.2.2`, `< 9.3~`) and `coq-menhirlib` (`20260209`, `< 9.3`) still
exclude Rocq 9.3. Stable findlib 1.9.8 still excludes OCaml 5.5 and later (`1.9.9~preview`
is marked `avoid-version`). The `rocq-sail-stdpp` 0.20.3 (`< 9.3~`) and
released lowering-package refusals above remain applicable.

[Q45-i](../../docs/implementation/completion-log.md#q45-i-separate-the-quickchick-candidate-recipe-from-the-qualified-lock)
accepts candidate and qualified source separation. Q45-ii in [the plan](../../PLAN.md)
owns native consumer checks, hosted qualification and lock adoption.
The CertiRocq producer stays on its qualified OCaml 4.14.4 export.

## Merged checker and printer improvements

Rocq [PR 22609](https://github.com/rocq-prover/rocq/pull/22609),
[PR 22611](https://github.com/rocq-prover/rocq/pull/22611) and
[PR 22614](https://github.com/rocq-prover/rocq/pull/22614) are merged into `master`
for milestone `9.4+rc1`. The proof switch locks Rocq 9.3.1, which contains
none of these changes. Their [tracker entries](../../docs/implementation/upstream-prs.md)
record the merge revisions and public checks. A qualified prover-lock move must
precede relying on these improvements in production.

The [conditional context-pass retirement](../../PLAN.md#coverage-preserving-tooling-retirement)
is tracked in the project plan. The current lock and extra pass remain required
until the comparison and hosted acceptance below pass.

The separate [CIC dependency census](../../docs/assurance/cic-checker-qualification.md#the-published-profile-and-metatheory-decision)
refuses a native report with an unchecked sort elimination diagnostic from
[PR 22294](https://github.com/rocq-prover/rocq/pull/22294). Release qualification
must still compare complete compiler and kernel readings on the selected prover.

PR 22611 records sealed implementation dependencies while collecting context
output from admitted libraries under `-norec` or `-admit`; admitted terms remain
unchecked. At adoption, compare those native contexts against the proof gate's
existing extra admitted-root cover pass, retaining genuine hidden axioms and
admission accounting. Once the comparison and hosted proof acceptance pass, retire
that redundant context pass. Checked alias/functor sealed-field assumption queries
retain their independent purpose and remain required. Merged
[`-axiom-free` PR 22609](https://github.com/rocq-prover/rocq/pull/22609) and
companion [PR 22710](https://github.com/rocq-prover/rocq/pull/22710) enable the
assumption-collection path without `-o`; qualify the combined recursive, `-norec`,
`-admit`, sealed, primitive and rewrite-permission cases (alongside open
[`-allow-axiom` PR 22668](https://github.com/rocq-prover/rocq/pull/22668) if selected)
before replacing context-summary parsing.

PR 22614 adds the default warning `module-printing-fallback` when rich module or
module-type printing returns names without types. After adoption, Q35q's rich-print
queries should unset `Short Module Printing` and use
`Set Warnings "+module-printing-fallback"` to reject incomplete output directly.
Explicit short printing emits no warning. This removes silent fallback from those
queries; Q35q still needs its [complete native type producer](../../docs/assurance/sail-support-inventory.md#remaining-owner-act),
census, exact concrete-implementation assumption audit and hosted recursive check.
The current strict flags, inventory guards, proof handling and lock stay in force
until their respective replacements qualify.
