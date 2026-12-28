# Sail support compatibility qualification

The first bounded compatibility trial selected the Sail 0.20.3 paired
`rocq-sail-stdpp` 0.20.3 source at
`e7b914cddc032e3676eebd87a808229828013e9c`, keeping Rocq 9.3.0,
Stdlib 9.2.0, stdpp/bitvector 1.13.0, OCaml 5.4.1 and Dune 3.24.2.
The [hosted campaign](#standalone-hosted-source-campaign) now uses
the [replay lock](rocq.lock) with Rocq 9.3.1 and Dune 3.25.0. Its
[qualification run](https://github.com/symbiogenesis/FreeHold/actions/runs/52224590044)
tested this export with the reviewed compatibility patches and repeated
the checks in an independent import. The
[canonical-term record](../../docs/assurance/canonical-machine-term.md#routes-that-take-the-five-out)
owns the distinct five-axiom removal and model emission obligations.

## Bounded contract and acceptance

This contract must be committed before the trial starts. Use only a private
source/build prefix in the assigned native lane. Do not install into, pin in,
or otherwise mutate a shared project switch. Record its before/after exports.
Read the exact source's licence and bind the release archive, upstream tree,
package metadata and every patch by SHA-256. Use the release paired with the
locked Sail, not a moving upstream branch.

The first stage runs the package's real Dune build with the locked dependency
versions and existing settings. It may repair package metadata or build syntax
only. It must record whether each patch changes a Gallina source, definition,
statement or compile flag. Preserve every existing flag. The package's own
build result is distinct from the consumer's strict compiler, exact-assumption
and kernel acceptance. Stop at the first source-level semantic incompatibility
rather than expand into an unpriced framework port. Do not downgrade a library,
suppress a diagnostic, add an admission or change an allowed assumption.

A successful package trial must reproduce the support library imports with the
locked compiler and recursive checker, including the positive `Eqdep` control.
The unchanged release is expected to retain the five previously measured Stdlib
axioms; a successful build does not authorize those axioms. Q35g's separately
reviewed axiom-removal patch may be qualified only with its frozen elaborated
comparison, complete strict closure, exact assumptions and unchanged consumer
semantics. [Q35o's actual target emission](../../docs/assurance/sail-rocq-emission.md)
excludes unused `Real`; the term-side floating-point axioms and complete consumer
acceptance remain independently owned obligations.

Production carriage requires a deterministic recipe, immutable source/patch
identities, complete dependency resolution, hosted cold build and fresh
acceptance under the consumer's existing contracts, and a portable snapshot
exported and re-imported from that qualified hosted build. Keep `rocq.lock`
unchanged until that evidence exists. A released package that admits the locked
prover and satisfies the same consumer acceptance retires the local metadata
or source patch after repeating qualification.

The endpoint is either those checks with exact scope and evidence, or a recorded
refusal naming the first incompatibility and its separately scoped next action.
Neither endpoint claims the canonical term, machine logic or binary theorem
complete.

## Strict-source continuation contract

Q35n owns the next bounded trial over the same immutable paired release and
locked dependency versions. It may apply Q35g's recorded axiom-removal patch
and repair source syntax that the existing strict settings refuse. It may not
change compiler flags, suppress diagnostics, downgrade dependencies, add
admissions or widen the allowed assumptions. All sources, patches, tools,
logical mappings and results are hash-bound in its assigned native lane;
shared switch exports must remain byte-identical.

The strict source selection is the paired release's complete `src-stdpp`
module set. Stdlib, stdpp and bitvector retain their unchanged locked package
build settings; this trial commissions no dependency-source compatibility port.
Cold carriage must actually build the selected dependency packages, record
their complete resolution, source, flags and object identities, and include
every loaded dependency in the recursive kernel and exact-assumption checks.
Reports distinguish strict support-source compilation from dependency package
compilation and never claim that all installed sources passed the consumer's
strict flags.

Before a syntax repair, record the affected public declarations' elaborated
types, universes and executable definitions from the package's original build
settings, retaining its warnings. Those baseline outputs establish the reading
only, not strict acceptance. Compare the candidate reading byte for byte.
Q35g's previously approved import and proof changes use that patch's own
baseline, retaining its exact changed-declaration inventory and unchanged
executable-consumer readings. Any unexpected changed statement or executable
definition stops the trial and returns to its owner.

The focused endpoint is either a complete selected support closure compiled
without diagnostics under the consumer's existing settings, with exact
assumption and recursive kernel checks, or a retained refusal naming the first
incompatibility and a separately scoped next action. The term-import probe
without `Real` must exclude the five previously measured Stdlib axioms; the
`Eqdep` and `Real` positive controls must still report their independently
expected assumptions. A failed or partial closure supplies no carriage evidence.
The repair budget is twelve candidate strict checks or thirty active minutes,
whichever comes first, for this coherent repair; finish the current check at
the limit and retain its diagnostics before replanning.

Only a successful focused endpoint opens a deterministic hosted cold campaign
over those exact sources and patches, repeating the package build, frozen
readings, strict closure and controls. Production carriage retains the existing
passing hosted, snapshot export and independent re-import requirements above;
`rocq.lock` stays unchanged until they hold. Q35o owns the canonical emitter's
unused `Real` import, generated proof syntax and the matching record-update
spelling in support and backend. A grammar repair must retain its exact
notation expansion and frozen declaration readings. Q35b retains the
actual term compile, exact closure, compiled size and classification of its
already recorded floating-point axioms. Neither a support probe nor a pending
hosted result completes Q35b.

## Trial result

The 2026-10-12 paired-release trial established that `rocq-stdpp-bitvector` 1.13.0 and `rocq-sail-stdpp` 0.20.3 (`e7b914cddc032e3676eebd87a808229828013e9c`) build via Dune against Rocq 9.3.0 without downgrading dependencies or waiting for an upstream opam release, while refusing production carriage: strict compilation rejects deprecated `Notation` abbreviations in `Inhabited.v` (`notation-for-abbreviation`) and the unchanged release loads five undeclared Stdlib axioms. The release archive digests and license readings (`BSD-2-Clause` for `coq-sail`, SHA-256 `9e52d88fe1802beb469e538b8c026ff5e7f9413ef06cd3ce898ee3928ae24df0`; `BSD-3-Clause` for `stdpp`, SHA-256 `bc4fe79f9b7f78bc6e4e61e1f7c430b1e413b82de4aacb9355ade5e43bad2a69`) remain recorded in [THIRD-PARTY.md](../../THIRD-PARTY.md).

## Reproduction

Use an empty assigned native prefix, a unique OS temporary directory for
diagnostics, and the unchanged project proof switch. Fetch the exact release
sources with `opam source rocq-sail-stdpp.0.20.3 --dir=PREFIX/coq-sail-0.20.3`
and `opam source rocq-stdpp-bitvector.1.13.0 --dir=PREFIX/stdpp-1.13.0`, checking
the archive digests above. Read the actual licence files before any carriage.
With the proof switch environment applied only to the child process:

1. In `PREFIX/stdpp-1.13.0`, run `dune build -p rocq-stdpp-bitvector -j 2 @install`,
   then `dune install rocq-stdpp-bitvector --prefix=PREFIX/private
   --libdir=PREFIX/private/lib`.
2. Copy the unchanged installed `lib/coq/user-contrib/stdpp` into the same private
   prefix, preserving the private `stdpp/bitvector` files. Set child `ROCQPATH`
   and `COQPATH` to `PREFIX/private/lib/coq/user-contrib`. A prefix containing
   bitvector alone shadows the installed `stdpp` root and fails; that is a path
   layout error, not a source incompatibility.
3. In `PREFIX/coq-sail-0.20.3`, run the package build and tests from the table.
   Compile the retained probes with `rocq c -q -w
   +default,-abstract-large-number -set 'Default Goal Selector=!'
   -disallow-sprop`, mapping the private stdpp, Dune-built `SailStdpp` and probe
   directories exactly as the receipt records. Check each compiled root with
   `rocqchk -silent -o` and the same logical mappings.
4. Confirm both export equality and unchanged source inventories. Retain strict
   diagnostics and the exact axiom names; do not interpret zero package or
   kernel exit as production qualification.

After source qualification, the immutable candidate pin is
`git+https://github.com/rems-project/coq-sail.git#e7b914cddc032e3676eebd87a808229828013e9c`,
with the paired version 0.20.3. Apply it only in the private qualification
recipe, retaining the locked dependency resolution. The candidate pin has
not been installed or accepted by this trial.

## Focused strict-source result

[Strict support source bundle](../../docs/implementation/retained-evidence/q35n-20261013/manifest.json), SHA256 `ae642cb4d20b7d2d414f8f2f7617007b40ea7cd7aa75c5ae74b34c0357cd7db7`,
binds all retained source-derived readings, probes, transcripts and identities.
Large frozen readings use lossless gzip storage; the manifest preserves their
original content hashes and byte counts alongside the stored identities.

Q35n-i's 2026-10-13 private trial, at the receipt revision `52a10ade7`, compiles all 29 selected
`src-stdpp` modules without diagnostics under the consumer's strict settings.
Its [receipt](../../docs/implementation/retained-evidence/q35n-20261013/receipt.json)
records nine syntax candidates, exact frozen comparisons and the selected
kernel controls. The dependency libraries retain their own recorded package
flags; this result claims no strict-source port of Stdlib, stdpp or bitvector.
No shared switch or snapshot changed, and production carriage remains open.

The immutable [syntax patch](../../docs/implementation/retained-evidence/q35n-20261013/sail-support-strict.patch),
SHA-256 `cee3710ee8b21c439885190e30cf0618fe68fb3a4071dd9991c2f5db37122477`,
applies after Q35g's recorded patch to the paired release. It preserves the
release's source symlinks and adds explicit original first-goal selection,
current abbreviation syntax, both kinds of hint database declarations and
nested-type induction registrations. It removes Values' unused deprecated
`Zeuclid` export. Record-update syntax uses the distinct `sail_update (r with
field := e)` keyword at level 0; the original bracket spelling conflicts with
stdpp's notation prefixes at level 0, while level 1 is refused by the strict
closed-notation diagnostic. The expansions and executable definitions stay
unchanged. Q35o owns the matching canonical backend spelling.

The [frozen-query inventory](../../docs/implementation/retained-evidence/q35n-20261013/frozen-query-inventory.json)
names the queries and public declarations. Its
[comparison](../../docs/implementation/retained-evidence/q35n-20261013/frozen-comparison.json.archive.gz)
records byte-identical elaborated types, universes and transparent bodies for
823 declarations across 21 modules, including Inhabited's two aliases.
Those are the inventory's counts; neither source-name enumeration nor a
frozen reading supplies proof acceptance by itself.

The three assumption probes and notation client compile without diagnostics and their recursive checker runs
exit 0. The kernel-context parser used by the proof gate reads exactly:

- `TermProbe`, which loads the canonical support imports without `Real`: no axioms.
- `ControlEqdep`: `Stdlib.Logic.Eqdep.Eq_rect_eq.eq_rect_eq` alone.
- `ControlReal`: `Stdlib.Logic.FunctionalExtensionality.functional_extensionality_dep`,
  `Stdlib.Reals.ClassicalDedekindReals.sig_not_dec`,
  `Stdlib.Reals.ClassicalDedekindReals.sig_forall_dec` and
  `Stdlib.Logic.Classical_Prop.classic`.

The positive controls retain those assumptions deliberately; they are not an
addition to the project's allowed set. Source, object, tool and switch bytes
are bound in the retained identities and logs. The first baseline reproduction
also invoked the package's full `@runtest` locally by mistake. Its exit 0 is
retained as a diagnostic observation with no acceptance credit; subsequent
local work used builds and these selected controls only.

Q35n-ii owns the separately required hosted cold package,
controls, portable snapshot export and independent re-import campaign. It
neither installs the library into the shared proof switch nor completes Q35b's
actual term compile, exact closure or compiled size.

The notation client instantiates the new spelling and proves by reflexivity that
its result is the original record-field expansion; its kernel context names no
axiom. This catches an accepted but incorrectly spelled syntax template.

The [canonical candidate replay](../../docs/assurance/sail-rocq-emission.md#canonical-candidate-replay)
compiles the actual consumer strictly against a private candidate that includes
Q35p's tag outcomes. This source route still requires the cold
package/export/import campaign and acceptance of the actual consumer with
qualified support before production carriage or a proof-switch lock change.

## Standalone hosted source campaign

[The hosted workflow](../../.github/workflows/sail-support-qualification.yml)
executes the immutable [source recipe](sail-support-qualification.json) only at
its guarded full `main` revision. Two fresh runners build the selected dependency
closure and reviewed support source, run package tests, repeat frozen readings,
strict support compilation, exact declaration assumptions and recursive controls.
The first exports a full frozen snapshot with its exact BSD notices and patches;
the second imports that same-run snapshot into an empty root, repeats acceptance
and must re-export identical bytes. The join refuses missing commands, diagnostics,
changed evidence, a skipped job or a different revision/run/attempt. It retains
timeout diagnostics and supplies no passed verdict on an incomplete campaign.
Build, import and join use the locked Python tools environment with a fresh uv
cache on each runner. Each independently validates the full control population
and joins the hidden-assumption bindings to its positive census before replaying
all twelve corruption cases. The final job has a 355-minute bound for downloading
both artifact sets and independently replaying their support and control graphs.

Each [census](../rocq-census/census.py#census) validates its full schema before
requesting module readings. The same invocation checks those readings against
the graph. The [artifact verifier](../ci/sail_support_route.py#validate_native_qualification)
checks them against the original queries and process outputs. The reader
shares storage for identical native paths and kernel names within a single
parse. Each corruption gets a private copy of the row it edits and passes
through the full validator. A surviving corruption fails the campaign.

This source campaign qualifies a support candidate's portability only. The
project lock and production carriage still require Q35p's semantic agreement,
Q35o's emission compatibility and Q35b's actual canonical consumer acceptance.

Prior cold hosted attempts (`eb10cff9ef91e66560ec0a986782b8c24c19b556` and
`42798d568df3988609d8afb6afbc2051634c6753`) stopped before native assumption
queries or snapshot export because `SailStdpp.Inhabited` returned no declarations
and `SailStdpp.TypeCasts` printed shortened names (`TypeCasts.Z_eq_dec.U`) that
failed the common `SailStdpp.<Mod>.` prefix guard. Those refusals remain blocked
on Q35q's native support inventory prerequisite below; a passing hosted
campaign is still required before any source snapshot portability claim.

## Native support inventory prerequisite

Q35q owns a bounded qualification of native declaration names and module membership
for the recipe's exact 29 support modules. Each printed row needs native canonical
provenance, with explicit treatment of aliases, functor results and sealed fields.
An empty or alias-only module needs native evidence for that classification and
its complete owned declaration set. Blind prefix insertion, dropping a row or
accepting an unrecognized name cannot establish coverage.

The existing common inventory guard, strict flags, exact allowed axiom contexts,
locked packages, source semantics, prover and project lock remain unchanged.
Controls cover a valid owned declaration, a proven alias-only/zero-declaration
case, and foreign, ambiguous, missing, duplicate and unproved-empty refusals.
The qualified adapter must run on real hosted native inputs, audit every owned
declaration's exact assumptions and join the recursive kernel check before Q35n-ii
runs its independent cold export/import campaign. That support result still
does not accept Q35b's canonical consumer.

Stop after three candidate checks or twenty active minutes, retaining the first
unsupported native lookup and naming a further owner act instead of widening
the campaign. Q35q's estimate prices this bounded diagnosis and adapter
qualification; unattended native runtime and a further incompatibility are not
a completion forecast. The contract must land before adapter implementation.

[The bounded native diagnosis](../../docs/assurance/sail-support-inventory.md)
resolves the first shortened TypeCasts spelling through native `Locate` and
establishes Inhabited's empty kernel-declaration body and abbreviation provenance.
Its next signature-field assumption lookup refuses. The separately scoped
[module-signature and abstract-functor census contract](../../docs/implementation/contracts/sail-support-census.md)
governs qualification of those shapes before a reader is implemented. The
[focused signature completeness check](../../docs/assurance/sail-support-inventory.md#signature-printing-limit)
returns labels without their required types, so a complete native field-metadata
producer remains owed. The common inventory guard and allowed contexts remain
unchanged; Q35q's complete native and hosted recursive-kernel qualification is open.

The merged [Rocq module-printing warning](../../docs/assurance/sail-support-inventory.md#remaining-owner-act)
provides a direct incompleteness refusal after qualified prover adoption. Promote
`module-printing-fallback` to an error in rich-print queries at that point; the
locked prover and the complete native type-producer obligation remain unchanged.
