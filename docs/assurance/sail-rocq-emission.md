# Sail Rocq emission qualification

[Q35o-i](../implementation/completion-log.md#q35o-i-check-the-canonical-rocq-syntax-candidate-on-private-support)
accepts the local syntax candidate. The canonical target omits unused `Real`, and its generation
identity binds the native plugins Sail selects. A private syntax candidate
preserves the minimal and canonical types' elaborated declarations; the
handwritten support and candidate types compile strictly without diagnostics.
The [canonical candidate replay](#canonical-candidate-replay) also compiles the
untouched main with Q35p's [tag-outcome support](sail-memory-bindings.md) and
reads its recursive kernel context. The [canonical main frozen comparison](#canonical-main-frozen-comparison)
matches all native declarations between the installed and patched emitters.
Q35o-ii owns the hosted immutable-plugin qualification and repeated full emission.
Production support carriage remains with Q35q and Q35n-ii.

## Retained evidence

- [Current canonical emissions](../implementation/retained-evidence/q35o-holdfast-refresh-20261227/manifest.json), SHA256 `2576e8cf4f744c69965cfd981b837ec83e06db98e017ba00b72115697b04c771`.
  At `b1e080bdf`, the [IO route and UART](../hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree)
  changed both emitted modules with the same frozen profile.
- [Current canonical frozen comparisons](../implementation/retained-evidence/q35o-holdfast-main-20261227/manifest.json), SHA256 `9897f3e683c096eba5112a92eb6ef2aac3c0ee0586059a816b00f80d2ab2b54e`.
  The two emitters agree on all 4,165 type-module declarations and 3,593
  main-module declarations. Both comparisons used the same library bytes.
- [Current canonical candidate replay](../implementation/retained-evidence/q35-holdfast-canonical-20261227/manifest.json), SHA256 `bf1d0cdbd57b2e547a370fc0ed8032d7aea45cb57e4777b8c454db93842a919d`.
  Strict compilation of the handwritten support and both emitted modules
  produced no diagnostics. The recursive kernel context matched the
  December 24 context byte for byte.
- [December 24 canonical emissions](../implementation/retained-evidence/q35o-holdfast-refresh-20261224/manifest.json), SHA256 `d8b7639bb5ec75950610f6a2caeb50c680df6735816ba44e846442b35ec6a859`.
  At `bc8dc4c0`, the vector, WFI/WRS and BF16 disassembly changes update
  `rv64d.v` under both emitters. The profile and `rv64d_types.v` retain their December 14 bytes.
- [December 24 canonical main frozen comparison](../implementation/retained-evidence/q35o-holdfast-main-20261224/manifest.json), SHA256 `e322b82251e2108bace488bc9c22a50b7df98d073b873c499dc62c0e79b3a71e`.
  Stock and patched readings agree on every declaration with unchanged library inputs.
- [December 24 canonical candidate replay](../implementation/retained-evidence/q35-holdfast-canonical-20261224/manifest.json), SHA256 `d70738b934d441c8653f25d90c848d6b9a35734048eaf851de70e3e024f3c7af`.
  The strict Rocq compile produced no diagnostics. The recursive kernel check reproduced
  the December 14 context byte for byte, including the 31 classified floating-point axioms.
- [December 14 canonical emissions](../implementation/retained-evidence/q35o-holdfast-refresh-20261214/manifest.json), SHA256 `cc35298d93ff6cd9a545e70b6c79daf793ab6a533c9e5d93e6b6c855459923cb`.
  At `8c7c247f`, the [BF16 guard repair and test](../implementation/upstream-adoption.md#bf16-widening-legality)
  change `rv64d.v` under both emitters. The profile and `rv64d_types.v` retain their December 4 bytes.
- [December 14 canonical main frozen comparison](../implementation/retained-evidence/q35o-holdfast-main-20261214/manifest.json), SHA256 `339ef80fc5449516303bd71a91e2f34c5a6de056b2d21dad93eb0f8ff2189dc3`.
  Stock and patched readings agree on every declaration with unchanged library inputs.
- [December 14 canonical candidate replay](../implementation/retained-evidence/q35-holdfast-canonical-20261214/manifest.json), SHA256 `ed72ef334fc88317de2701647c701ac683efafd535a81f112144f1c0049b4598`.
  Strict compilation produced no diagnostics. The recursive kernel check reproduced
  the previous context byte for byte, including the classified floating-point axioms.
- [December 4 emission receipts](../implementation/retained-evidence/q35o-holdfast-refresh-20261204/manifest.json), SHA256 `0c9b30c1afdef682066b2c526cc60ac0f6d37f53fc64352c0053b7547e051cc4`.
  These inputs underpin the [retained HoldFast evaluation](canonical-machine-term.md#8-what-stays-owed-and-the-blocking-input).
- [December 4 canonical main frozen comparison](../implementation/retained-evidence/q35o-holdfast-main-20261204/manifest.json), SHA256 `3889781c0c4915ab855ffc328027a9161add68e949afff3350d711c2c206a4e3`.
  Common dependency identities, compiler and query commands, stock diagnostics and matching per-declaration digests (`status: identical`, `library_inputs_unchanged: true`).
- [December 4 canonical candidate replay](../implementation/retained-evidence/q35-holdfast-canonical-20261204/manifest.json), SHA256 `dab7d0d6ecc1a9045240f3c99ccbdf179cea1f6aa7273d9aeee1bc772d647158`.
  Stock and candidate emission identities, strict zero-diagnostic compilation, recursive `rocqchk -o` closure (`19.74 s`), and named 31-axiom reconciliation.
- [Historical canonical main frozen comparison](../implementation/retained-evidence/q35o-holdfast-main-20261125/manifest.json), SHA256 `90c4da2f5d91dde4969e3d70757bf11c3ac3de502effde663aaaef85d634bc25`.
  Common dependency identities, compiler and query commands, stock diagnostics
  and matching per-declaration digests.
- [Historical canonical candidate replay](../implementation/retained-evidence/q35-holdfast-canonical-20261124/manifest.json),
  SHA256 `7372aa91c69788edf57e531c9b333ad3ce820cf7432a6f543deca56ea5947188`.
  Stock and candidate emission identities, strict compilation, the native
  kernel context, named assumption reconciliation and focused controls.
- [Scoped canonical syntax](../implementation/retained-evidence/q35o-scope-20261023/manifest.json),
  SHA256 `30f9caabab5f9e92c949242b527a8702b4a6a19ec022ef821b7367465305b32c`:
  private patch, four notation controls, canonical generation identity and strict
  diagnostic at base `59f8a9e9`.
- [Retained Dune project for the emitter rebuild](../implementation/retained-evidence/q35o-emitter-build-input/manifest.json),
  SHA256 `3747b0d8f9dc6118b5d3e887cd684cbd4e15b0030c08e5829d7316b5035ff593`.

Git revision `1118513eb489aa68ac3338191c6891f257fc6438` records the November 25
paired re-emission and the December 3 emission receipts, frozen comparison and
canonical candidate replay.

## Canonical target and loader identity

The alternate module argument selects `SailStdpp.Base`,
`SailStdpp.ConcurrencyInterfaceTypes`, `SailStdpp.ConcurrencyInterface` and
`SailStdpp.ConcurrencyInterfaceBuiltins`. Both generated files omit
`SailStdpp.Real`. The receipt retains the unchanged frozen configuration,
project source inventory, 31 already classified emitted axioms and actual installed
plugin population. Complete generated canonical files remain native and untracked
under the [tracking decision](canonical-machine-term.md#7-tracking-decision).

Sail 0.20.3's `src/bin/sail.ml`, SHA256
`82cf0ee3369b235d58e3028ac1c4de916986b2377a6b192a7cee086962f12ec8`,
uses ordered `SAIL_PLUGIN_DIR` directories when present, otherwise Dune's plugin
sites. Presence of `SAIL_NO_PLUGINS` disables loading. Native enumeration loads
files whose `Filename.extension` equals `.cmxs`: installed OCaml 5.4.1 controls
exclude `.cmxs` and `..cmxs` but include `.hidden.cmxs`. Native and Python directory
selection orders agree for the observed installation.

Fresh identity refuses the independent `SAIL_DIR` and `DUNE_DIR_LOCATIONS`
selectors on the default-plugin route, requiring explicit absolute plugin
directories instead. The selected library directory must also be absolute.
Disabled, empty, relative, missing and duplicate backend selections refuse.
Before/after comparisons bind every selected plugin and directory order,
including plugins able to register another backend. They are input inventories,
not an atomic Dynlink trace; legacy receipts retain their original omissions.

Metadata subprocesses inherit the full environment and use unique absolute
temporary directories. Eleven focused `model_rocq` cases cover plugin mutations,
hidden filenames, order changes, overrides, refusals and cleanup; locked Windows
and Linux typechecking passes.

## Handwritten support and canonical types qualification

The model-owned `riscv_extras.v` explicitly imports `List` and `Lia` from
`Stdlib`, and compiles strictly without diagnostics alongside the emitted
`rv64d_types.v` and `rv64d.v` in the [canonical candidate replay](#canonical-candidate-replay).
The untouched `rv64d_types.v` outputs retain identical elaborated readings across
original and patched emitters (`-disallow-sprop` suppresses generated `_sind`
declarations). Private support reconstructs from the authenticated paired release
and Q35g/Q35n patches without fuzz.

## Immutable syntax trial and exact stop

The candidate derives from Sail 0.20.3's `src/sail_coq_backend/pretty_print_coq.ml`
at `3df54034910b31a1e00d948ee965b2e9603d68e0`. Its in-file BSD-2-Clause notice and
release `LICENSE` were read before incorporation. The patch adds explicit `Proof`
openings and rewrite-database declarations, emits Q35n's level-0
`sail_update (r with field := e)` syntax with unchanged expansions, and imports
`Defs` with the locked prover's `-(notations)` filter. Four outcome notations are
declared in `sail_concurrency_scope`; their expansions remain `Defs.bind`,
`Defs.bind0` and `Defs.pure_early_return_bind`, including `>>$`'s ignored argument.
No warning, primitive, Gallina statement, executable expansion, pin or acceptance
compiler changes.

The minimal concurrency probe adds an enum, record, variant and record update.
Both output modules compile strictly without diagnostics and repeat byte for byte.
At identical original settings, all 347 declarations (300 types, 47 main) and
283 transparent/inductive print targets retain identical elaborated readings.
Four strict controls establish the original expansions of `>>=`, `>>`, `>>$=`
and `>>$` by reflexivity with closed assumption queries. This qualifies the finite
canonical V1 probe; V2 and custom `concurrency_monad_params` remain unqualified.

Canonical types compile strictly. Against the earlier support, the untouched main
stops at `write_tag_bool` in `__WriteRAM_Meta`: it returns
`Prompt_monad.monad bool` where `M unit` is required. No output was post-edited.
This is the semantic boundary owned by Q35p.

## Remaining acceptance

Q35p's semantic qualification and Q35q's [native census](sail-support-inventory.md)
are independent prerequisites. The manual [emitter qualification workflow](../../.github/workflows/sail-emitter-qualification.yml)
cold-builds the checksum-bound syntax patch, compares stock and candidate canonical
emission receipts and requires the candidate to repeat byte for byte. Its
driver records the paths and hashes of Sail and Z3 from the runner's cold
installation before emission. It checks the release revision against the
scoped syntax qualification and checks the backend source at both sides of
the patch against that qualification's file identities before running Dune.
Run `python tools/ci/sail_emitter_qualification.py --preflight` to check the
live checkout against the frozen inputs before dispatching the workflow.
Each receipt must identify those executables, and the Sail command selected by
CMake must resolve to the same installed Sail. The driver also requires the
refreshed model inputs and the exact Sail library sources, arguments, output
bytes and emitted axioms bound to the
[frozen comparison](#canonical-main-frozen-comparison). The workflow also checks
the checkout's [handwritten Rocq support](../../model/handwritten_support/riscv_extras.v)
against the source digest recorded when the frozen declarations were read. A
change to that file requires fresh readings even if both emissions repeat. The
driver verifies the retained Rocq library inventory against its digest and
requires the comparison's final library stability check to have passed. The
result records the inventory and handwritten source digests alongside the
comparison, input record and generation receipt digests.
The separate types and main readings must agree on the generation receipts,
handwritten source, Rocq executable and library inventory. Each comparison
must report equal readings with no added, missing or changed declarations.
The `revision` input selects the exact commit on `main` carrying the current
guard and model inputs. The hosted verdict remains due. Q35b consumes the strict
compile, closure and size with qualified production support. Q35n owns cold
production carriage. The handwritten proof-maintenance handoff requires cold
Guest CI under the existing proof workflow. Hosted execution and verdicts remain
user-managed under the [validation handoff](../../AGENTS.md#tool-execution-and-validation).

At the next qualified compiler comparison, exercise the direct and nested
effectful top-level value definitions from [Sail PR 1790](https://github.com/rems-project/sail/pull/1790)
and the numeric unification and cast regression from [Sail PR 1795](https://github.com/rems-project/sail/pull/1795).
Compare emitted declarations, transparent bodies and exact assumptions on the
then-qualified support. The frozen replay below binds the existing Sail 0.20.3
emitter and its syntax patch.

## Canonical candidate replay

In the original replay at `498127d6`, `model rocq` emitted the frozen hart-0 term with the installed
plugin and with a private plugin rebuilt from the retained syntax patch. The
receipts bind the same model source population and configuration, and each
identifies the plugin population it used. The rebuilt binary has its own digest.
The candidate uses the locked Sail and Rocq switches, a private stdpp-bitvector
build and the checksum-bound coq-sail support patches.

Rocq 9.3.0 compiled all 29 selected support modules, the minimal emitted caller
and its tag controls, and the handwritten support and both canonical modules with
the strict settings. Both canonical sources were compiled as emitted. The
resulting `rv64d.vo` is 5,207,215 bytes. Its compile took 69.91 seconds and peaked
at 1,779,688 KiB. The recursive kernel check took 80.45 seconds and matched the
31 floating-point axioms by name against both emissions and the
[classified list](canonical-machine-term.md#the-31-the-emission-declares).
Its context also records `rv64d_types.Interface.outcome` among the inductives
elaborated under the checker's default indices policy. F-480's 31 floating-point
axioms are admitted by name for the emitted canonical term under `R-06-011` and
`R-05-164`, while hosted Q35o emitter qualification, hosted Q35q/Q35n support
carriage, and Q35b consumer closure on qualified support remain open.

## Canonical main frozen comparison

The two generation receipts from the [canonical candidate replay](#canonical-candidate-replay)
bind the untouched stock and patched emissions to the same model inputs.
Rocq 9.3.0 compiled both emissions at identical original settings, using the
same private tag-outcome support and the same handwritten support source.
The stock emissions produce the retained syntax diagnostics. Strict
compilation of the patched emission is recorded in the candidate replay.

Native inventory, `Check`, `About` and `Print` cover every declaration in
`rv64d.v`. The reader checks the classified floating-point axioms by name and
checks that each `Print` shows an axiom declaration. The normalized readings
are byte-identical and include types, declaration metadata and all printed
executable bodies. The bundle binds both full reading digests and the matching
field digests for every declaration.
The complete reads and compiled objects stay in native build storage.
