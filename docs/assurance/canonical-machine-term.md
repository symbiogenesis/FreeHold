# The canonical machine term

For each shipped configuration, machine logic and RTL refinement use the
same Rocq definitions emitted by Sail (R-05-019b). Generation starts from
the reviewed Sail model (R-05-019c).

[Q35b](../../PLAN.md#q-assessment-actions) covers generation identity,
undeclared axioms, size and tracking for [U-21](unassigned-proof-map.md#1-the-shared-prerequisites-each-with-one-owner).
Q35f covers the frozen profile and model changes. Q35g covers changes to
the support library. The [candidate replay](sail-rocq-emission.md#canonical-candidate-replay)
records strict compilation, kernel context and compiled size using private
support. The [opam guide](../../tools/opam/README.md) governs production use.

The retained evidence binds each measurement to its inputs:

| Evidence | Input identity and scope |
| --- | --- |
| [Q35b emission receipt](../implementation/retained-evidence/root/build/lane-q35b-impl-20260928/q35b/receipt.json), SHA-256 `cfc2431322f1dfe7d3bdd80616500c77c9413e5281de1ba2b56f43ca276f71bb` | Sail 0.20.2 at base `41fc2086850670eacae03c0f972c1233689ba9ba`; native emission figures |
| [Q35b reference-count receipt](../implementation/retained-evidence/root/build/lane-q35b-fix-20260928/receipt.json.archive.gz), SHA-256 `9966c970afb638233e4384c8903b327c5c8022015a0e715cf1b406c60f685c93` | Same model inputs; emission 6, reference counts and proof-command counts |
| [Q37](../implementation/completion-log.md#q37-upgrade-the-sail-switch-to-sail-0203) | Sail 0.20.3 at base `3184b0edc83d2b0f07b708d5e173b6fadc0eb2c1`; emission inputs equal Q35b's except the required-version floor |
| [Q35f generation receipt](../implementation/retained-evidence/root/build/lane-q35f-axioms-20261002/verifiedos-model/rocq/receipt.json), SHA-256 `f50c72d6861f2aa40ce89583e6c499cb7dfe16654b710f201ca56fdab0e0a907` | Canonical generation at `04c35541f6a2a1de3cbee10ff4b78eb9657b1c75`, from base `d71529eb5041f553f11712e72684b8936480a744` |
| [Q35g library receipt](../implementation/retained-evidence/root/build/lane-q35g-20261003/q35g/receipt.json), SHA-256 `2cbc04a706457a1085e677860e95d90ada83bbf7669ef6103de1e1f5636ff9b1` | Base `6ccda872371a3774ca6683218ee2b6a373d82dce`; library compiles, probes, models, diffs and file identities. Its Sail `master` means `c795c25b`, the default branch `sail2`. |

[Section 5](#5-undeclared-axioms-and-how-each-can-leave) binds the remaining check files and [section 8](#8-what-stays-owed-and-the-blocking-input) records source qualification. Measurement dates and native paths remain in the receipts.

## 1. How the term is emitted

`python tools/run.py model rocq` emits the term through the model's own CMake target `generated_rocq_rv64d` in [model/model/CMakeLists.txt](../../model/model/CMakeLists.txt), which runs Sail once from `model/model` and writes `rv64d.v` and `rv64d_types.v` under `rocq/` in the lane's source-only build tree, `/root/build/lane-<lane>/verifiedos-model-source`. [vos/rocqterm.py](../../tools/vos/rocqterm.py) and [the tool guide](../../tools/README.md) state the command's contract:

1. It deletes both outputs and the receipt before anything else. The target's `DEPENDS` name the Sail sources, the project file and the configuration but not the Sail binary, library or plugin, so outputs an earlier run left can satisfy the target without an emission.
2. It seeds identity-matched solver memos and configures the lane with the source-only profile shared with `run.py model emit`. It reads the target's Sail command with `ninja -t commands` and refuses a missing frozen profile or a command whose `--config` names another file.
3. It runs `cmake --build <tree> -j 1 --target generated_rocq_rv64d`, refuses a run whose configuration, listed sources or toolchain moved while Sail read them, and writes the generation-identity receipt beside the term. A refusal after the build deletes what the build wrote, so no output stands without its receipt.

The retained Q35f command, with the lane's tree written `<tree>` and the checkout `<checkout>`; [Q35o's current generation record](sail-rocq-emission.md) additionally binds the alternate module selection excluding unused `Real`:

```console
sail --strict-var --strict-bitvector --strict-exponentials --require-version 0.20.3 \
  --memo-z3-path <tree>/model/sail_smt_cache --drocq-undef-axioms --rocq \
  --rocq-lib riscv_extras --rocq-output-dir <tree>/rocq -o rv64d \
  --config <checkout>/model/config/verifiedos.json --all-modules riscv.sail_project
```

**The target's term is the canonical term.** The target names [verifiedos.json](../../model/config/verifiedos.json), the frozen profile's primary composition (F-478). The same command run directly from `<checkout>/model/model` in the Sail switch's environment, with `/root/z3-5.1.0/bin` first on the path, a fresh memo cache and a fresh output directory, emits the same bytes: [section 3](#3-the-digest-moves-with-the-model) compares the two at both of Q35f's source states.

`--drocq-undef-axioms` makes Sail emit an `Axiom` for each function the model declares and does not define for the target. The help of Sail 0.20.2 and 0.20.3 lists the option as `--rocq-undef-axioms`; this spelling is accepted and took effect, each emission before Q35f's removals carrying 85 `Axiom` declarations. The emissions at 0.20.2 ran each command with `--require-version 0.20.2`, the floor of that time. `--rocq` selects the backend Sail registers under the target names `rocq` and `coq`: the model's `$iftarget rocq` blocks are the term's, and the backend looks extern keys up under `coq` whichever name selected it (F-479). `--rocq-lib riscv_extras` adds `Require Import riscv_extras.` to the output, so [the model's Rocq support file](../../model/handwritten_support/riscv_extras.v) is an input to the compile and not to the emission. `--config` fixes the model's configuration into the term; [the configuration section](#4-the-configuration-the-target-emits-at) records which file the target names.

## 2. Generation identity

A consumer cites the canonical identity: the shared inputs below, with the configuration and outputs in the second table, as the receipt binds them.

**The canonical term is the primary composition's, at composed hart 0.** The emission fixes each configuration leaf, the hart identity included: `rv64d.v` defines `plat_hartid` as 0 at line 13438, so the term models hart 0, a C-class core, of the composition [verifiedos.json](../../model/config/verifiedos.json) states. The frozen profile's other compositions, [verifiedos-v.json](../../model/config/verifiedos-v.json) at hart 6 and [verifiedos-rot.json](../../model/config/verifiedos-rot.json) at hart 15, where the root-of-trust firmware runs, emit their own canonical terms by the same command with their own configurations under [R-05-019b](../requirements-register.md#5-languages--verification) (`F-477` closed). This record identifies the primary composition's hart-0 term.

| Shared input | Identity | Predicate |
| --- | --- | --- |
| Sail | `Sail 0.20.3 (sail @ opam-v2.5.0 0.20.3)`; `bin/sail` SHA-256 `547f755c390610304fc5ebd87e9cf53cbef9b79311f5c44b88f0768b88c36826`; Rocq backend plugin `share/libsail/plugins/sail_plugin_coq.cmxs` SHA-256 `244227b1a3bcf9329d9feeb34a4c0d90d6d950a140c1495660c7c4a340d418a4` | the switch `verifiedos-sail-0.20.3-ocaml-5.4.1`, imported from [sail.lock](../../tools/opam/sail.lock), which pins versions; the digests are of the guest's `aarch64` build, and another architecture's binaries differ. At 0.20.2 they were `c3040b2464bccf4167ca21f9d74211bd087537c296ce27a302d941b9bc9b44b8` and `148606b5345e542de96f86b71f4a419dd635e816c4b605332087f3c6788a7ef9` |
| Solver | Z3 5.1.0, SHA-256 `f12647df960955e4484afcba8cd0ffa02a9fd5d73dd2429a07578600ab299969` | the pinned prefix `/root/z3-5.1.0`, which the tools put ahead of the distribution's solver; the digest is of the guest's `aarch64` build |
| Model sources | 132 files, aggregate SHA-256 `819085f0a70ee2c83142b477ef3d731bc1b034db576f5bd6cd9d834c2b102df8` at Q35f's revision; `08b409e36a7e851e753e85bf3daa6d0ce199e56788d84bbed22324b0a13dcc93` at its base and `bf3c276056ae34e10f36b80fc1a1498d254dbe404edbaf477179bab9d2a094cf` at Q35b's | the list `sail riscv.sail_project --all-modules --list-files-separated ';'` prints from `model/model`, which the model's CMake reads at configure; the SHA-256 of each file's bytes; the aggregate is the SHA-256 of the lines `<sha256>  <path>` sorted by repository path, each ending in a newline; the receipt and the 2026-09-28 receipt list every file |
| Sail library | 60 `.sail` files under the switch's `share/sail/lib`, aggregate SHA-256 `46c3d0b854b43815ac797aa5d69f9039cb52d70150fb8cd6eab55f03a475a8e9`; of them, the 39 [the tracked model bundle](../../tools/generated/sail_riscv_model.json) records, each equal to its recorded MD5, and the implicit `corelib.sail` that Sail 0.20.3 compiles into itself, MD5 `7ea5ce49e432432fc7f48fca0bfb848d`, equal to `lib/core/corelib.sail` in the release archive | every file ending `.sail` under `sail --dir`'s `lib`, keyed relative to it and aggregated as the sources are, which binds more than the term includes; the bundle's library keys resolved under the Sail switch's `share/sail/`, and its compiler-carried key `corelib.sail` |
| Project file and target | `riscv.sail_project` SHA-256 `2b3b4a35761bb387d3ac42347d85766642ab15c7ec5b3b860fceda3ebd29c1b7`; `model/model/CMakeLists.txt` SHA-256 `70406736d2e436fb7f18d11a92af59ba953ca7ed6cb2fcb0acf8141e8bc77003` | bytes at Q35f's revision |

| Per term | The canonical term |
| --- | --- |
| Composition | the primary composition, composed hart 0, C class |
| Configuration | [verifiedos.json](../../model/config/verifiedos.json), SHA-256 `84e8febedf548233317f9ac3172c2bdffc3bb9d385bda3ec25cfb4a958bbeab9` at Q35f's base and revision; `f157070982b84795252b5acdf27221177bf38e3d16b61c2a34011114b91bf424` at Q35b's base, the term the same at both (emission 9) |
| Command | the target's command in [section 1](#1-how-the-term-is-emitted), through `run.py model rocq` |
| `rv64d.v` | SHA-256 `65db6f879df7f535e4b5801da22e3f94b6621f793a2508f1b4ba6a2dd1947a21`, 3,807,006 bytes, 72,067 lines |
| `rv64d_types.v` | SHA-256 `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46`, 506,944 bytes, 12,951 lines |
| Runs | emissions 12 and 13 in [section 3](#3-the-digest-moves-with-the-model), the target's and the direct command's |

A digest is the SHA-256 of the file's bytes and a line a newline character. Before Q35f's removals the canonical `rv64d.v` was emission 7's, SHA-256 `dca3331d901ae748d12c98c96fa1ac07463958749457b0452deabc22f987090a`, 3,786,153 bytes and 71,947 lines, with the same `rv64d_types.v`.

The explicit source list is used rather than the tracked bundle's owner hashes because the bundle's MD5 map records 121 of the 132 files the emission reads. The other eleven, `extensions/B/zbc_insts.sail`, `extensions/K/zbkx_insts.sail`, `extensions/Zicboz/zicboz_insts.sail`, `extensions/bfloat16/zvfbfmin_insts.sail`, `extensions/bfloat16/zvfbfwma_insts.sail`, `extensions/platform/cbo_scrub.sail`, `extensions/platform/fence_t.sail`, `extensions/vector_crypto/zvbb_insts.sail`, `extensions/vector_crypto/zvbc_insts.sail`, `extensions/vector_crypto/zvkg_insts.sail` and `postlude/csr_end.sail` under `model/model/`, appear in the bundle only as source locations. The 121 recorded files and the 39 library files all equal their recorded MD5 at the base revision.

Host freshness uses the [supplemental complete source identity](../../tools/generated/sail_riscv_sources.json), generated alongside the bundle from the Sail project's own listing. It binds each selected source by SHA-256, the project file and the exact bundle bytes. K-88 and Sail context retrieval check these bindings; `run.py model bundle --check` regenerates both artifacts. This closes F-482 without changing the canonical term's emission or qualification evidence.

## 3. The digest moves with the model

| Emission | Source state | `rv64d.v` SHA-256 | `rv64d_types.v` SHA-256 | Axioms | Wall time | Peak resident |
| --- | --- | --- | --- | --- | --- | --- |
| 1, the target | base revision | `050e3616559c8287c4f166545f723fe413f2357e3f5849beece01a714bb6b793` | `0314c47ed739add290a11f48b9a18849fc783514e9a5ee79347c1db72a832c80` | 85 | 4 min 0 s | 1,121,940 kB |
| 2, the target again | base revision | `050e3616559c8287c4f166545f723fe413f2357e3f5849beece01a714bb6b793` | `0314c47ed739add290a11f48b9a18849fc783514e9a5ee79347c1db72a832c80` | 85 | 3 min 4 s | 1,117,348 kB |
| 3, seeded edit | `model/model/extensions/M/mext_insts.sail` line 59, a division by zero yielding -2 where the model yields -1 | `0754e59d0f7a1e72c6e26a3b301094dfc71bc3fd3e6a5bb54c1762d58f5a7097` | `0314c47ed739add290a11f48b9a18849fc783514e9a5ee79347c1db72a832c80` | 85 | 3 min 1 s | 1,138,516 kB |
| 4, extern keys | `model/model/prelude/prelude.sail` lines 43 to 47, the four `rocq:` extern keys spelled `coq:` | `03f870cf295bd018b55af59b114da48eee8ca6a5392fb35c59a3578e25d3e1c0` | `0314c47ed739add290a11f48b9a18849fc783514e9a5ee79347c1db72a832c80` | 81 | 2 min 59 s | 1,137,316 kB |
| 5, frozen profile | base revision; the canonical command in the lane `q35b-impl-20260928`'s checkout | `60a280fb40d54f2343668a6f5f89bc174409bc19c229ac5d692acf5166b17384` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 85 | 6 min 5 s | 1,121,608 kB |
| 6, frozen profile again | base revision; the canonical command in the lane `q35b-fix-20260928`'s checkout, with its own fresh memo cache | `60a280fb40d54f2343668a6f5f89bc174409bc19c229ac5d692acf5166b17384` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 85 | 9 min 30 s | 1,128,840 kB |
| 7, frozen profile at Sail 0.20.3 | the Q37 base; the canonical command in the lane `q37-sail0203-20260929`'s checkout, with its own fresh memo cache | `dca3331d901ae748d12c98c96fa1ac07463958749457b0452deabc22f987090a` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 85 | 4 min 24 s | 1,229,848 kB |
| 8, the target at Sail 0.20.3 | the Q37 base; the target in the same lane's tree | `77bf3b61d3f09b641c1b85df9947fcbee307db036a29183eba78e57be0cb36a9` | `0314c47ed739add290a11f48b9a18849fc783514e9a5ee79347c1db72a832c80` | 85 | 3 min 2 s | 1,232,460 kB |
| 9, frozen profile at the Q35f base | base `d71529eb`; the canonical command over that revision's `model/`, extracted into the lane with `git archive` | `dca3331d901ae748d12c98c96fa1ac07463958749457b0452deabc22f987090a` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 85 | 3 min 1 s | 1,249,344 kB |
| 10, model-side removals | the model bytes of revision `23749346`, every removal but the comparisons' routing; the canonical command over the lane's working tree | `f70b41fd403978b63a5ab3b79f2fa155cd98ded0b995fa678dc91ef9071d63ce` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 39 | 3 min 28 s | 1,214,548 kB |
| 11, the target there | the same sources; `run.py model rocq` | `f70b41fd403978b63a5ab3b79f2fa155cd98ded0b995fa678dc91ef9071d63ce` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 39 | 3 min 6 s | 1,248,880 kB |
| 12, comparisons routed | revision `04c35541`; `run.py model rocq`, the retained receipt's run | `65db6f879df7f535e4b5801da22e3f94b6621f793a2508f1b4ba6a2dd1947a21` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 31 | 5 min 37 s | not recorded |
| 13, the direct command there | the model bytes of revision `04c35541`; the canonical command over the lane's working tree | `65db6f879df7f535e4b5801da22e3f94b6621f793a2508f1b4ba6a2dd1947a21` | `d63859dfac552509553857de4e3c59b645e9d8cee630c5184a33fba97b39eb46` | 31 | 6 min 26 s | 1,158,000 kB |

*Axioms* counts the lines of `rv64d.v` that open with `Axiom`. Wall time and peak resident are GNU `time`'s elapsed time and maximum resident set size of the build command for emissions 1 to 4 and 8 and of the Sail process for emissions 5 to 7, 9, 10 and 13; for emission 11 they are the build stage's wall time and maximum resident set size as `run.py model rocq` reports them, and for emission 12 the build stage's elapsed seconds the receipt records. Each is one run on a 12-core, 21 GB guest that other lanes, or the same lane's other runs, shared. Emissions 1 to 5 are dated 2026-09-28, emissions 6 to 8 2026-09-29 and emissions 9 to 13 2026-10-03 (UTC). The 2026-09-28 receipt describes emission 5's command in prose; the 2026-09-29 receipt retains it as GNU `time` recorded it, with that record's digest. [Q37's note](../implementation/completion-log.md#q37-upgrade-the-sail-switch-to-sail-0203) records emissions 7 and 8. Emissions 10 and 13 ran over the lane's working tree before the commits named carried its model bytes.

- **Emission is deterministic.** Emission 2 repeats emission 1 byte for byte in one lane. Emission 6 repeats emission 5 byte for byte from another checkout path, each starting from an empty memo cache of its own, so the checkout's location does not enter the canonical term. Emission 9 repeats emission 7 from a third checkout's base, where the model's sources and the profile's bytes had moved without moving the term. Neither file contains an absolute path, but `rv64d.v` embeds model-relative source locations in its assertion messages, on 754 lines containing `.sail:` followed by a digit, so a line moved in a source moves the digest without a semantic change.
- **The Sail edition moves the digest and no definition.** Emissions 7 and 8 differ from emissions 5 and 1 in `rv64d.v` alone. With Sail's generated names normalized, the `exN_` and `fvN_` binders renumbered and 47 distinct in each, three differences remain in each term: the definition `__id` sits at line 16 rather than 66, Sail 0.20.3 declaring it in its implicit `corelib`; and the constraint comments of `brev8` and `rev8` spell Euclidean remainder `e_modulo` where 0.20.2 spelt `ZEuclid.modulo`, which accounts for the 12 bytes. Each pair declares the same 85 axioms, with equal reference counts and command counts, and `rv64d_types.v` is byte-identical.
- **A seeded model edit moves the digest.** The edit in emission 3 changes exactly one line of `rv64d.v`, line 62588, from `Z.opp (1)` to `Z.opp (2)`, and leaves `rv64d_types.v` unmoved. It was measured at the target's earlier configuration only; the frozen profile's term is emitted from the same sources by the same command, and no seeded edit was emitted at it. Each temporary edit was restored with `git checkout`; afterwards `git status --short -- model` printed nothing, `git ls-files --eol` read `i/lf w/lf attr/-text` for the file as before, and its SHA-256 equalled the base revision's. Neither edit is committed.
- **The target's term is the canonical term.** Emission 11 equals emission 10, and emission 12 emission 13, in both files byte for byte: the bound target and the direct command emit one term.
- **Q35f's removals move `rv64d.v` alone.** Every frozen-profile emission, 5 to 7 and 9 to 13, carries the same `rv64d_types.v`.

## 4. The configuration the target emits at

The target reads `${PROJECT_SOURCE_DIR}/config/verifiedos.json`, the frozen profile's primary composition, and names it as a dependency, and `run.py model rocq` refuses a configured target whose `--config` names another file. Until Q35f bound it, the target named the configuration CMake generates from [config.json.in](../../model/config/config.json.in) in [the configuration directory](../../model/config/CMakeLists.txt), `<tree>/config/rv64d_v256_e64.json`, SHA-256 `76a9dcf3e4c58ad3d1861ebaded90bed341c5b84edb9860b69169addd6af48aa` from `config.json.in` SHA-256 `a2cd42ce3655e844c628ad1ebdb6c07160ce1b6cefc6c8ab9209edae5b005cb8` at Q35b's base, which is what the emulator's default configuration is still generated from.

Flattened by [the tools' configuration reader](../../tools/vos/config.py), the two files have 254 leaves each, and 19 differ: `base.mtvec.vectored.supported`; the `supported` switch of `A`, `Zaamo`, `Zama16b`, `Zbc`, `Zic64b`, `Ziccamoa`, `Ziccif`, `Zicclsm`, `Zvfbfmin`, `Zvfbfwma`, `Zvfh`, `Zvfhmin` and `Zvknha`; the three `memory.misaligned.exceptions` leaves; `memory.physaddr_bits`; and `memory.regions`. The term carries each difference. Emission 1 defines `physaddr_bits` as 56 where emission 5 defines 36, answers `currentlyEnabled` the other way for those 13 extensions, and sets the three misaligned-access exception settings to `None` where emission 5 sets `Some (AlignmentException)`. So the earlier target's term, emissions 1, 2 and 8, described a machine other than the frozen profile (F-478), and the two configurations declared the same 85 axioms by name.

## 5. Undeclared axioms and how each can leave

This section classifies the undeclared axioms and parameters and records the removals. The [canonical candidate replay](sail-rocq-emission.md#canonical-candidate-replay) matches its recursive kernel context against the classified floating-point names below. The gate reads the kernel context from the production compile under [the tool guide](../../tools/README.md#current-evidence-and-generated-documentation). Under [R-06-011](../requirements-register.md#6-trusted-computing-base) and R-05-164, the 31 named SoftFloat 3e and `Zvfbfmin` bfloat16 axioms below are admitted solely for the emitted canonical Sail term and proofs loading it (`F-480` closed), while authored Gallina artifacts not loading the emitted term retain an empty declared global assumption set under R-05-163; any other axiom the term or its support library loads remains refused.

Three classes, following the plan's cell:

- **Model:** removable by a change inside `model/`, either a Rocq binding to an existing Rocq definition or to one added to the model's Rocq support file, or a Sail definition, deletion or Rocq-target guard that the backend emits from. This reads the cell's *definition in the model's Rocq support library* as including the model sources the backend emits that library's callers from, and is stated so that the review can refuse the reading.
- **Support library:** removable only by a change in `rocq-sail-stdpp`, or in the Sail library the locked emitter reads, both upstream artifacts at the locked pair.
- **Irremovable:** no definition at the pinned toolchain fixes the meaning, so the axiom stays unless the review gate admits it under R-05-164 or commissions a semantics that defines it.

Q35f's model-side removals have landed, so no axiom of the class Model remains in the term. Q35g's change to the support library removes the five the library loads from a term that loads the changed library without `SailStdpp.Real`, and [the routes below](#routes-that-take-the-five-out) state what each step still owes. A reduction that meets the model's internal error has reached a body the term gives a path no shipped composition executes: a half-width floating-point operation or an emulator-memory primitive, below.

### The 31 the emission declares

Paths are under `model/model/` unless stated. *References* counts whole-word occurrences in `rv64d.v`, a word bounded by characters other than letters, digits, `_` and `'`, other than on the name's own `Axiom` line, at emission 12; `rv64d_types.v` references none of them.

| Axioms | Declared at | References | Class | How it leaves |
| --- | --- | --- | --- | --- |
| `riscv_f32Add`, `riscv_f32Sub`, `riscv_f32Mul`, `riscv_f32Div`, `riscv_f64Add`, `riscv_f64Sub`, `riscv_f64Mul`, `riscv_f64Div`, `riscv_f32MulAdd`, `riscv_f64MulAdd`, `riscv_f32Sqrt`, `riscv_f64Sqrt` | `core/softfloat_interface.sail`, each bound for C++ to Berkeley SoftFloat 3e and for Lem, and for no other target | 1 to 4 each | Irremovable (admitted by `R-06-011`) | No definition exists at the pinned toolchain: the model and `rocq-sail-stdpp` define none, and Sail's float library, alike at 0.20.2 and 0.20.3, defines one arithmetic entry point, `float_add`, which reads its rounding mode from the library's register `fp_rounding_global` where these operations take the mode as an argument. Admitted by name under `R-05-164` in [R-06-011](../requirements-register.md#6-trusted-computing-base) solely for the emitted canonical Sail term (`F-480` closed). |
| `riscv_f32ToI32`, `riscv_f32ToUi32`, `riscv_i32ToF32`, `riscv_ui32ToF32`, `riscv_f32ToI64`, `riscv_f32ToUi64`, `riscv_i64ToF32`, `riscv_ui64ToF32`, `riscv_f64ToI32`, `riscv_f64ToUi32`, `riscv_i32ToF64`, `riscv_ui32ToF64`, `riscv_f64ToI64`, `riscv_f64ToUi64`, `riscv_i64ToF64`, `riscv_ui64ToF64`, `riscv_f32ToF64`, `riscv_f64ToF32`, `riscv_f32ToBF16` | `core/softfloat_interface.sail`, bound as above | 1 to 3 each | Irremovable (admitted by `R-06-011`) | As for the arithmetic row: Sail's float library at either edition defines no conversion; `riscv_f32ToBF16` is reached only through `Zvfbfmin`, which R-15-067i adopts for the M class and no shipped composition enables. Admitted by name under `R-05-164` in [R-06-011](../requirements-register.md#6-trusted-computing-base) solely for the emitted canonical Sail term (`F-480` closed). |

The term references all 31. Outside their declaring file, every occurrence of the floating-point interface's names in `model/model/` is in the vector floating-point files `extensions/V/vext_fp_insts.sail` and `extensions/V/vext_fp_utils_insts.sail` or the vector bfloat16 file `extensions/bfloat16/zvfbfmin_insts.sail`. The frozen profile sets the vector extension's support level to `Full`, which admits the single- and double-width instructions. For a proof about integer code, such as Q35d's two functions, the axioms matter because the gate refuses a loaded axiom whether or not a proof uses it.

### The 54 that left

The emissions before Q35f declared 85 axioms, 54 of them of the class Model; emission 12 declares the 31 above and no name it did not declare before. Paths are under `model/model/`; *Before* names where Q35b's emissions declared each.

| Axioms | Before | How it left | Its check |
| --- | --- | --- | --- |
| `quot_positive_round_zero`, `quot_round_zero`, `rem_positive_round_zero`, `rem_round_zero` | `prelude/prelude.sail`, each with a `rocq:` extern key | The keys are spelled `coq:`, which the Rocq backend of Sail 0.20.2 and 0.20.3 reads under either target name, and the term calls `Z.quot` and `Z.rem` (F-479). | [The quotient and remainder contract](#the-quotient-and-remainder-contract) |
| `read_mem_`, `read_mem_ifetch_`, `read_mem_exclusive_`, `write_mem_`, `write_mem_exclusive_` | the Sail library's `concurrency_interface/emulator_memory.sail`, reached through `$include <concurrency_interface.sail>` in `core/phys_mem_interface.sail`, which declares them without a body for any target but Isla, C, C++, OCaml and SystemVerilog | For the Rocq target alone `core/phys_mem_interface.sail` defines the library file's guard `_EMULATOR_MEMORY`, so the file is skipped, and restates its seven declarations before the include: the five primitives with the model's internal error as their body and the tag primitives `read_tag#` and `write_tag#` as the library binds them. A guard alone does not typecheck, because Sail typechecks the library's emulator implementation of the `sail_mem_read` and `sail_mem_write` outcomes, the primitives' only caller, for every target; the Rocq backend instantiates the outcomes instead, which is how the term reaches memory. The term carries five definitions where it carried five axioms. | emissions 10 to 13 |
| `__TraceMemoryWrite`, `__TraceMemoryRead`, `plat_term_read`, `riscv_f16ToI64`, `riscv_f16ToUi64`, `riscv_i64ToF16`, `riscv_ui64ToF16`, `riscv_f16ToF64`, `riscv_f64ToF16`, `riscv_f16roundToInt`, `riscv_f32roundToInt`, `riscv_f64roundToInt`, `riscv_f16Le_quiet`, `riscv_f32Le_quiet`, `riscv_f64Le_quiet` | `core/phys_mem_interface.sail`, with no extern binding and no body; `sys/platform.sail` and `core/softfloat_interface.sail`, each bound for C++ and Lem | Deleted. No model source called any of them; each name occurred in `model/` only on its own declaration line. The emulator's SoftFloat wrappers for the eleven floating-point names stay in `c_emulator/`, unreferenced as before. | emissions 10 to 13; [the model bundle](../../tools/generated/sail_riscv_model.json) no longer lists them |
| `vtr_mnemonic_backwards`, `vtr_mnemonic_backwards_matches` | `extensions/V/vext_vset_insts.sail`, a mapping whose forwards direction alone was defined | Defined for every target: only the empty text matches, and it parses as `0b000`, the vtr of `vtype_assembly`'s mnemonic form. It carries no execution semantics. | emissions 10 to 13 |
| `blkdev_host_trace_enabled`, `blkdev_host_input`, `blkdev_host_persist`, `plat_term_write` | `sys/block_device.sail` and `sys/platform.sail`, each bound for C++ and the terminal write also for Lem | Rocq-target bodies: tracing off, an input entry and a terminal byte with no effect, and the persistence answer the monad's own choice, which the backend emits for Sail's `undefined` as `undefined_bool`. | [The host hooks' modeling decision](#the-host-hooks-modeling-decision) |
| `riscv_f16Add`, `riscv_f16Sub`, `riscv_f16Mul`, `riscv_f16Div`, `riscv_f16MulAdd`, `riscv_f16Sqrt`, `riscv_f16ToI32`, `riscv_f16ToUi32`, `riscv_i32ToF16`, `riscv_ui32ToF16`, `riscv_f16ToF32`, `riscv_f32ToF16`, `riscv_f16Lt`, `riscv_f16Lt_quiet`, `riscv_f16Le`, `riscv_f16Eq` | `core/softfloat_interface.sail`, each bound for C++ and Lem | Every call sits in a half-width arm, element width 16 or a width-8 source of a widening conversion, that the vector decode and validity guards reach only when `Zvfh` or `Zvfhmin` is enabled. Sail's target conditionals act only between top-level definitions, so the arms inside the shared vector helpers and `execute` clauses cannot be guarded themselves, and deleting them would remove both extensions from every target. For the Rocq target alone each of the sixteen operations takes the model's internal error as its body, so a half-width operation stops the term's machine where the emulator would call SoftFloat; the term carries sixteen definitions where it carried sixteen axioms, and every other target keeps its binding. | [No shipped composition enables Zvfh or Zvfhmin](#no-shipped-composition-enables-zvfh-or-zvfhmin) |
| `riscv_f32Lt`, `riscv_f32Lt_quiet`, `riscv_f32Le`, `riscv_f32Eq`, `riscv_f64Lt`, `riscv_f64Lt_quiet`, `riscv_f64Le`, `riscv_f64Eq` | `core/softfloat_interface.sail`, each bound for C++ and Lem | For the Rocq target each is the corresponding `float_f32` or `float_f64` comparison in `core/softfloat_interface.sail`: Sail's float library's `float_is_lt`, `float_is_lt_quiet`, `float_is_le` or `float_is_eq`, which return the result first and their flags invalid-first from bit 0, through `float_fflags`, which reverses the five flag bits into the interface's order, invalid at bit 4. The adapter is defined for every target; the emulator keeps SoftFloat 3e. | [The comparisons' agreement with SoftFloat 3e](#the-comparisons-agreement-with-softfloat-3e) |

The counts close: 4, 5, 15, 2, 4, 16 and 8 are 54, and with the 31 irremovable they are the 85 Q35b listed. By name, emission 12's 31 are the 31 Q35b classed irremovable, and emission 9, at Q35f's base, declares exactly Q35b's 85.

### The quotient and remainder contract

The prelude binds `quot_round_zero` and `rem_round_zero`, and their nonnegative-dividend forms, to `Z.quot` and `Z.rem`; the C and C++ bindings are `tdiv_int` and `tmod_int`. For a divisor `m` other than zero, which every binding's type requires, `q` and `r` meet the contract when `n = q * m + r`, `|r| < |m|`, `r` is zero or has the sign of `n`, `|q|` is the floor of `|n| / |m|`, and `q` is zero or has the sign of `n * m`. [`/root/build/lane-q35f-axioms-20261002/q35f/quotrem/QuotRem.v`](../implementation/retained-evidence/root/build/lane-q35f-axioms-20261002/q35f/quotrem/QuotRem.v), SHA-256 `653a546fe6e8db03ce02974eae5167f9e8847fa42eb14f37fc0c021976c2e7a6`, decides it by `vm_compute` with the proof switch's Rocq 9.3.0, and [`/root/build/lane-q35f-axioms-20261002/q35f/quotrem/quotrem.log`](../implementation/retained-evidence/root/build/lane-q35f-axioms-20261002/q35f/quotrem/quotrem.log), SHA-256 `e590250fe624b10154fdf7a2d1708231e7b11e594a5d3f13024d88ede459e942`, records the compile:

- All 2,024 pairs of 46 signed dividends and 44 nonzero signed divisors meet the contract: zero, ±1, ±2, ±3, ±5, ±7 and the boundaries at 8, 16, 32, 64 and 65 bits, among them ±(2^31 − 1), ±2^31, ±(2^63 − 1) and ±2^63.
- The most negative 64-bit dividend over −1 gives quotient 2^63 and remainder 0, the unbounded integer the model truncates to the register width; over 1 it gives −2^63 and 0, and the 32-bit dividend −2^31 over −1 gives 2^31 and 0.
- Each sign quadrant rounds toward zero: 7 and 2 give 3 and 1, −7 and 2 give −3 and −1, 7 and −2 give −3 and 1, and −7 and −2 give 3 and −1.
- The nonnegative forms equal Euclidean division over the nonnegative dividends and positive divisors, as Sail's `div` and `mod` in their result types state.
- A zero divisor, outside the contract, gives quotient 0 and the dividend as remainder.
- The negative control: `Z.div` and `Z.modulo` fail the contract, so the check decides the rounding direction.

Each example closes with `Qed`, and the main one prints as closed under the global context.

### The host hooks' modeling decision

F-485 asked how the term models the host. The decision: the term models the machine, not its host. It has no evidence sink and no terminal stream, and it leaves the host's persistence answer open as the monad's own choice, one choice per call. The block device's and the HTIF device's Sail is shared by both executors, so the comparison is between the hooks' answers and effects, statement by statement, with [the emulator's implementations](../../model/c_emulator/riscv_model_impl.cpp), [the platform default](../../model/c_emulator/riscv_platform_if.cpp) and [the image adapter](../../model/c_emulator/blkdev_image.h):

| Statement | The term | The emulator | Comparison |
| --- | --- | --- | --- |
| Whether model inputs are traced | `false` | `true` only with a bound image and a receipt (`--blkdev-receipt`); `false` otherwise, and in the platform default | Equal except in receipt runs, where the emulator formats each input entry for the receipt file. Tracing reaches no machine state. |
| An input entry | no effect | appends one JSON line to the receipt; a failed write makes the adapter's failure sticky | Equal on machine state. The failure path's only machine effect is the persistence answer below. |
| The persistence answer | each call the monad's choice, `undefined_bool` | `true` without a bound image; with one, `true` while every write-through, data sync and receipt write has succeeded and `false` from the first failure on | Every answer sequence the emulator gives, bound or unbound, is one the term admits. The term also admits a `true` after a `false`, which the adapter's sticky failure excludes, and a `false` with no host failure behind it. A property proved for every choice holds of the emulator; one that needs a command to complete `DONE` holds in the term only under the choices that answer `true`. |
| What persistence does | nothing beyond the answer: the register `blkdev_medium` is the medium, and the model applies its change before asking | writes bytes [offset, offset + length) of the register to the image file and completes a data sync before answering, and a `FLUSH` completion syncs | Host storage only. The machine's medium is the register in both, updated by the shared Sail before the call. |
| Where persistence is asked and what its answer does | the shared Sail: a completed `WRITE`, a `WRITE` error's tear, a reset tear, a media fault, and each fault-free `READ` and `FLUSH` completion; a `false` answer completes the command `ERROR` with result `IO` | the same calls, the same use of the answer | Equal. A `false` answer is architecturally the device's `IO` completion, which the explicit `io_error` progress input also produces; a `WRITE` answered `false` after its full-mask tear leaves the medium as an `io_error` with a full mask would. |
| A terminal byte | no effect | written to the host terminal descriptor, an error to standard error; no effect in the platform default | Equal on machine state. The term has no console stream: a property about console output is stated over the HTIF `tohost` stores, device 1 and command 1, which the term carries with the register protocol around them. |
| A terminal read | none: `plat_term_read` is deleted, and the HTIF device leaves its input command unhandled | none: the shared HTIF code never reads | Equal. |

Q35c's breakdown reads what the logic observes through these hooks.

### The comparisons' agreement with SoftFloat 3e

The routing landed on a checked agreement. [The oracle spec](../../tools/oracle-specs/fpcompare.json) states the population: for each of the eight comparisons, every ordered pair of 30 values per width, the zeros, the smallest and largest subnormals, the smallest normal, 0.5, ±1 and the neighbour above each, 1.5, ±2, the largest normals, the infinities and quiet and signalling NaNs of both signs and several payloads, which is 900 pairs, and 25,000 pairs drawn from the rig's shift register; 207,200 vectors in all. `python tools/run.py oracle vectors --spec fpcompare` compiles the model's adapter with the prelude and prints each vector's flags and result. [`/root/build/lane-q35f-axioms-20261002/q35f/fpcompare/softfloat_side.c`](../implementation/retained-evidence/root/build/lane-q35f-axioms-20261002/q35f/fpcompare/softfloat_side.c), SHA-256 `1983629f1ae1ad27cdffb2bad92ef851899b4322a0aaa32acc0b059bea6ec0a2`, reads those vectors and recomputes each answer with SoftFloat 3e as the emulator's wrappers call it, the flags cleared, the comparison called and the flags read back, linked against the `libsoftfloat.a` the model's own `softfloat` target built in the lane's tree, SHA-256 `d1f90916f623f70e76d12470577ef590ed0d7af689b00839d5245cc931ad5248`. The two files are byte-identical, SHA-256 `e7394d9a59ce5ac361a417c0e40a599d5f8329deb794f0ec4ca8c8a8c83745ef`, so all 207,200 agree, the invalid flag set on 3,513 of them.

Every instruction that calls the eight, the vector compares, minimum, maximum and their reductions, computes its element from the operands and the pair the comparison returns, so their element results agree over the same operands.

The mutants, each run by `python tools/run.py seed sail` against the baseline vectors, which equal SoftFloat's, with stillborn, killed and survived reported apart:

- **The adapter**, the nine regions `float_fflags` and the eight comparisons of `core/softfloat_interface.sail`: 15 mutants, 1 killed, 3 survived, 11 stillborn. [`/root/build/lane-q35f-axioms-20261002/seed/sail-fpcompare.journal`](../implementation/retained-evidence/root/build/lane-q35f-axioms-20261002/seed/sail-fpcompare.journal), SHA-256 `f0390950531b6c9578dcaf39035bb8216ff71178a5902b907755e420aabe7183`, records each. The kill moves the invalid flag's bit and changes 3,513 vectors. The three survivors move one of the library's other four flag bits, which no comparison raises, so no input to these eight distinguishes them. The stillborn mutants change a slice bound and do not typecheck.
- **The float library's comparison path**, with its sources staged into the lane: a copy of the model's prelude with `float/interface.sail`'s include replaced by the library's `common`, `nan`, `zero`, `rounding`, `arith_internal`, `eq`, `lt`, `lt_quiet` and `le` files, whose vectors equal the spec's line for line, mutated over the 17 regions the comparisons call: 53 mutants, 28 killed, 6 survived, 19 stillborn. [`/root/build/lane-q35f-axioms-20261002/seed/sail-fpcomparelib.journal`](../implementation/retained-evidence/root/build/lane-q35f-axioms-20261002/seed/sail-fpcomparelib.journal), SHA-256 `3155bc8f5f1d1f14a0066748d397ab462126d77ba01e1a65b6bbdb1bf6768f14`, records each, by line of the staged copy. Four survivors sit where no comparison reaches: the 16- and 128-bit arms of `float_decompose`, `is_highest_one` and `float_is_qnan`. Two are equivalent rewrites: `<` made `<=` in `float_is_lt_internal`'s unsigned order, which the same-sign case reads only where the operands differ, and `|` made `&` in `float_is_eq`'s NaN test, since a NaN and a non-NaN are never bitwise equal and never both zero.

### No shipped composition enables Zvfh or Zvfhmin

Read with [the tools' configuration reader](../../tools/vos/config.py), [verifiedos.json](../../model/config/verifiedos.json), [verifiedos-v.json](../../model/config/verifiedos-v.json) and [verifiedos-rot.json](../../model/config/verifiedos-rot.json) each set `extensions.Zvfh.supported` and `extensions.Zvfhmin.supported` to `false`, and no other tracked configuration names either but [config.json.in](../../model/config/config.json.in), the template the emulator's default configuration is generated from, which sets both `true`. `currentlyEnabled` answers `Zvfhmin` true only when it or `Zvfh` is supported, so the half-width arms are unreachable in the canonical term. The register adopts neither extension.

### The five the support library loads

| Axiom | Loaded by | Class | How it leaves |
| --- | --- | --- | --- |
| `Stdlib.Logic.FunctionalExtensionality.functional_extensionality_dep`, `Stdlib.Reals.ClassicalDedekindReals.sig_not_dec`, `Stdlib.Reals.ClassicalDedekindReals.sig_forall_dec` | Stdlib's `Rbase`, and its `ROrderedType`, which the support library's `Values`, `State_monad`, `Instances` and `Real` require; the concurrency-interface modules the term imports require `Real` | Support library | Neither emitted file performs a real-number operation, by a source reading of both and of the model's Sail sources. Q35g's library change confines these requires to `Real`, and the term's own `Require Import SailStdpp.Real`, which Sail emits, leaves by the model target's `--rocq-alt-modules` or by Q35g's backend change (F-481). |
| `Stdlib.Logic.Classical_Prop.classic` | Stdlib's `Reals`, which the support library's `Real` requires | Support library | As above (F-481). |
| `Stdlib.Logic.Eqdep.Eq_rect_eq.eq_rect_eq` | Stdlib's `Eqdep`, which the support library's `Values` requires for one proof | Support library | Q35g's library change proves that step with `Eqdep_dec` over the decidable index type (F-481). |

These removals change upstream artifacts, `rocq-sail-stdpp` and Sail's Rocq backend. [Q35g's change](#the-support-library-change) and [its probe](#its-probe) remove all five; neither change is in an upstream release or tracked here.

**Q35b measured the Stdlib figures and read the rest of this part from source.** A probe file requiring exactly the Stdlib and stdpp modules that the term, `riscv_extras.v`, the support-library modules the term loads and stdpp's `bitvector.definitions` require, read from their sources, was compiled by the proof switch's `rocq` and checked by its `rocqchk -silent -o`, the gate's checker flags, at Rocq 9.2.0, the switch's prover then, in a scratch directory under the lane, with no switch changed. The context summary names exactly these five axioms and no type-in-type, unsafe fixpoint or assumed-positivity entry. Loading everything but Stdlib's Reals modules and `Eqdep` names none; `Rbase` and `ROrderedType` each name the first three, `Reals` adds `classic`, and `Eqdep` names `eq_rect_eq`.

`rocq-sail-stdpp` 0.20.2's source, fetched with `opam source` into the lane and installed nowhere, declares no global assumption in the modules the term loads: `SailStdpp.Base` with its requires, `Real`, `GenericValue` and the three concurrency-interface modules the term imports. Its `Parameter` and `Axiom` commands sit inside two module types: `MachineWordInterface`, which the library's own `MachineWord` module, required by `Values`, implements under transparent ascription, and the concurrency interface's `Arch`, which `rv64d_types.v` instantiates as a transparently ascribed module. Every `Context` sits inside a section, and no module is opaquely sealed. The modules the term does not load include `Values_lemmas`, which alone requires Stdlib's `Program`. The three source files of `rocq-stdpp-bitvector` 1.13.0 declare no assumption, and neither does [the model's Rocq support file](../../model/handwritten_support/riscv_extras.v), which requires only `SailStdpp.Base`, `List` and `Lia`. The emitted files contain no `Admitted`, `admit`, `Parameter` or `Variable`, and `rv64d_types.v` no `Axiom`.

The 0.20.3 release, the one paired with the locked Sail, was fetched the same way on 2026-09-29. Its source files require the same Stdlib and stdpp modules as 0.20.2's, except `ConcurrencyInterfaceV2`, which adds stdpp's `bitvector.tactics` and which neither term loads: both import the first concurrency interface's `ConcurrencyInterface`, `ConcurrencyInterfaceBuiltins` and `ConcurrencyInterfaceTypes`. Its `Parameter` and `Axiom` commands are 0.20.2's, in the same two module types, and neither release admits a proof. So the probe's module set and the reading above hold for it.

The gate's reading of an installed library can name more than a recursive check does: a worker that admits an installed library names each field of its opaquely sealed modules as an axiom, and Stdlib has such modules. Which names the gate covers, and whether the lists above are the whole closure, is decided at the compile.

### The support-library change

Q35g changed `rocq-sail-stdpp` at its 0.20.3 release, which is also `rems-project/coq-sail`'s `main`, and Sail's Rocq backend at `sail2`, `rems-project/sail`'s default branch. The release archive it changed matches the opam checksum and equals the tag's tree. The library change:

- **`Values` without Reals or `Eqdep`.** `Values` requires `QArith_base` and Stdlib's constructive Cauchy reals in place of `Rbase`, and `EqdepFacts` without `Eqdep`. Its one use of `Eqdep.EqdepTheory.eq_dep_eq` becomes `Eqdep_dec.eq_dep_eq_dec` over the index type, whose decidable equality, `idx_eq_dec`, it derives from the machine-word interface.
- **The real-valued choice.** A real choice returns a constructive Cauchy real, `CReal`, which loads no axiom, in place of `R`. `Values` declares a class, `RealOfChoice`, that interprets a chosen real, and `Real` instantiates it for `R` with Stdlib's `Rabst`. `Rabst`'s image is the whole of `R`, so a real choice has the same results as before: [`/root/build/lane-q35g-20261003/onto/Onto.v`](../implementation/retained-evidence/root/build/lane-q35g-20261003/onto/Onto.v), SHA-256 `1b27c863889ec3d4ef864b2ec58acf580b90816f9da1c719bc6f957b485b5472`, proves `Rabst (Rrepr r) = r` for every real `r` from Stdlib's `Rquot1` and `Rquot2`, and compiles at the locked prover with exit 0, its `Print Assumptions` naming `sig_forall_dec` and `functional_extensionality_dep` in [`/root/build/lane-q35g-20261003/repair/onto/Onto.compile.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/repair/onto/Onto.compile.log), SHA-256 `1fc62c2f5ce4675d8b239402f6f8b5b1e6d0cc5b503ba63e6b9eea53aa081cb2`. The prompt monad's and both concurrency interfaces' `choose_real` and `undefined_real` take their result type through that class, so none of them needs a real number until a model loads `Real`.
- **`Real` holds the rest.** `R`'s inhabitant moves from `Values` to `Real`, and its classical decidable equality from both variants' `Instances`. `Real` builds the latter with each variant's `Decidable_eq_from_dec`, which the stdpp variant gains. `State_monad` and both variants' `Instances` drop their Reals requires, and the type and builtin modules of the first and second concurrency interfaces no longer require `Real`.

No package builds the library's BBV variant, which needs `coq-bbv`, and no module of it was compiled with the change. Twenty of the release's 30 `src-stdpp` modules are symbolic links into the variant's `src/` directory, `Values`, `Real`, `State_monad`, `Prompt_monad` and `Undefined` among them, as [`/root/build/lane-q35g-20261003/repair/repair.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/repair/repair.log) lists. So the variant takes every change to those modules, `Real`'s use of the variant's own `Decidable_eq_from_dec` included, besides the deletion in its own `Instances.v`. Generated code that uses reals changes nothing, as the probe models below show. Hand-written code that used `R`'s inhabitant or decidable equality without importing `SailStdpp.Real` must import it. A trace consumer or `ChoiceSource` oracle that answers a real choice supplies a `CReal`, `Rrepr r` for a real `r`.

The current canonical target excludes unused `SailStdpp.Real` through Sail 0.20.3's `--rocq-alt-modules` option, with [actual target emission evidence](sail-rocq-emission.md). Sail's default import list includes `Real` for every model. Q35g's separate backend probe instead decides whether a model uses reals and imports `Real` only then. It reads the types of the model's type definitions, registers, top-level lets, function bodies, outcome instantiations and declarations other than external ones.

The two diffs are held as retained evidence under their upstreams' BSD-2-Clause terms, with coq-sail's release licence [`/root/build/lane-q35g-20261003/tagtree/LICENSE`](../implementation/retained-evidence/root/build/lane-q35g-20261003/tagtree/LICENSE) beside them and Sail's in [SAIL-LICENSE.md](../../tools/sail-lsp/SAIL-LICENSE.md), as [the licensing map](../../COPYRIGHT.md#the-map) and [THIRD-PARTY.md](../../THIRD-PARTY.md) state; they go to no upstream and into no switch. The receipt binds them by SHA-256:

- the library's, [`/root/build/lane-q35g-20261003/q35g/coq-sail-reals-eqdep.patch`](../implementation/retained-evidence/root/build/lane-q35g-20261003/q35g/coq-sail-reals-eqdep.patch), 278 lines against `main` at `e7b914cddc032e3676eebd87a808229828013e9c`, `a74749c56f38127371cb748de26ffcc1d1f0bf65bbcbb8ab1d0e9c278ba202a5`;
- the backend's, [`/root/build/lane-q35g-20261003/q35g/sail-rocq-real-import.patch`](../implementation/retained-evidence/root/build/lane-q35g-20261003/q35g/sail-rocq-real-import.patch), 70 lines against `sail2` at `c795c25b4c0bbb8ea6b7aacc71c2b400f8d49cdd`, which also applies to the 0.20.3 tag, `f53587160f4227f7fdf78140b88a1751dcfee38ec53f647314c270873e855dc1`.

### Its probe

Q35g repeated Q35b's probe over compiled library modules at the locked prover. Each probe file requires the Stdlib, stdpp and support-library modules the term loads, with the model's Rocq support file's own requires. The proof switch's `rocq`, SHA-256 `9a2a4eacf47b44c6ec582bc2b9f9cde9de11af77164e0637103fca9865efd5ac`, compiles it, and its `rocqchk -silent -o`, SHA-256 `46aae2e2a655bec07928a94df91b028bf1eeb899b2df8d8e277d942e57ff5412`, checks it against the library compiled in the lane. Both are Rocq 9.3.0, used by path, with nothing installed.

| Probe | Library | Axioms the summary names | Check wall time | Peak resident |
| --- | --- | --- | --- | --- |
| The term's modules without `SailStdpp.Real` | changed | none | 32.8 s | 1,358,424 kB |
| The same with Stdlib's `Eqdep`, the positive control | changed | `eq_rect_eq` alone | 54.5 s | 1,396,240 kB |
| The same with `SailStdpp.Real` | changed | `functional_extensionality_dep`, `sig_not_dec`, `sig_forall_dec` and `classic` | 63.6 s | 1,668,756 kB |
| Stdlib's `ConstructiveCauchyReals` alone | n/a | none | 42.3 s | 1,004,272 kB |
| The term's modules with `SailStdpp.Real` | 0.20.3 release | the five | 71.7 s | 1,546,084 kB |
| The term's modules without `SailStdpp.Real` | 0.20.3 release | the five | 30.2 s | 1,414,880 kB |

Every compile and check exits 0. Times and peaks are GNU `time`'s for the check, one run each on the shared guest. No summary names a type-in-type, unsafe fixpoint or assumed-positivity entry. Each section of inductives relying on indices not mattering names `eq_true`, `Stdlib.btauto.Algebra.null`, `EqdepFacts.eq_dep` and `eq`, and every summary but the `ConstructiveCauchyReals` one also names stdpp's `TCEq`: qualified names, which the gate accepts under the checker profile. The last row shows that the term's import alone cannot remove the axioms: the release's concurrency-interface modules require `Real`, and its `Values` requires `Rbase` and `Eqdep`.

The probe files and the checker's transcripts, row by row:

- [`/root/build/lane-q35g-20261003/probe/src/TermProbe.v`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/src/TermProbe.v), checked in [`/root/build/lane-q35g-20261003/probe/patched/TermProbe.check.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/patched/TermProbe.check.log) and, against the release, [`/root/build/lane-q35g-20261003/probe/pristine/TermProbe.check.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/pristine/TermProbe.check.log);
- [`/root/build/lane-q35g-20261003/probe/src/ControlEqdep.v`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/src/ControlEqdep.v), checked in [`/root/build/lane-q35g-20261003/probe/patched/ControlEqdep.check.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/patched/ControlEqdep.check.log);
- [`/root/build/lane-q35g-20261003/probe/src/TermProbeWithReal.v`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/src/TermProbeWithReal.v), checked in [`/root/build/lane-q35g-20261003/probe/patched/TermProbeWithReal.check.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/patched/TermProbeWithReal.check.log) and, against the release, [`/root/build/lane-q35g-20261003/probe/pristine/TermProbeWithReal.check.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/pristine/TermProbeWithReal.check.log);
- [`/root/build/lane-q35g-20261003/probe/src/ControlCReal.v`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/src/ControlCReal.v), checked in [`/root/build/lane-q35g-20261003/probe/patched/ControlCReal.check.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/probe/patched/ControlCReal.check.log).

**Q35g compilation.** The trial built the three `rocq-stdpp-bitvector` modules from `rocq-stdpp` 1.13.0 before compiling both versions of `src-stdpp`. All 30 modules in each tree compiled with Rocq 9.3.0 under the library's `-R` mapping. Warning categories and counts matched.

**Sail's output needs no change.** Q35g built the backend change's plugin from the 0.20.3 tag against the Sail switch's installed `libsail`. It emitted five small authored models with three plugins: the switch's own, the same source rebuilt unchanged, and the changed one. The models:

- [`/root/build/lane-q35g-20261003/models/noreal.sail`](../implementation/retained-evidence/root/build/lane-q35g-20261003/models/noreal.sail) has no reals;
- [`/root/build/lane-q35g-20261003/models/realtyped.sail`](../implementation/retained-evidence/root/build/lane-q35g-20261003/models/realtyped.sail) has them in declarations, with an undefined real and a real literal;
- [`/root/build/lane-q35g-20261003/models/realinternal.sail`](../implementation/retained-evidence/root/build/lane-q35g-20261003/models/realinternal.sail) has them only inside an expression;
- [`/root/build/lane-q35g-20261003/models/cinoreal.sail`](../implementation/retained-evidence/root/build/lane-q35g-20261003/models/cinoreal.sail) uses the concurrency interface without reals;
- [`/root/build/lane-q35g-20261003/models/cireal.sail`](../implementation/retained-evidence/root/build/lane-q35g-20261003/models/cireal.sail) uses it with an undefined real.

The results, which [`/root/build/lane-q35g-20261003/final-emit.txt`](../implementation/retained-evidence/root/build/lane-q35g-20261003/final-emit.txt), SHA-256 `9d0f43bbefdeada1ad6b8e967ffdd50c901de7b2fcc4fa017fd316e37ca2d0c7`, transcribes with each byte comparison, compile and check; the receipt retains each emission's imports and each check's axioms:

- The rebuilt plugin's output equals the switch's plugin's byte for byte.
- The changed plugin drops `Require Import SailStdpp.Real.` from both files of the two models without reals and changes nothing else. The three models with reals emit byte for byte as before.
- `--rocq-alt-modules` with the switch's own Sail emits the concurrency-interface model without reals byte for byte as the changed plugin does.
- Every emission compiles against the changed library, and the switch's emissions against the release too.
- With the changed library, `rocqchk -silent -o` names only the five emulator-memory axioms for the concurrency-interface model without reals; Sail's library declares them, and the canonical model guards them out since Q35f. It names none for the plain model without reals. For each of the two models with reals that it checked it names exactly the four real-number Stdlib axioms, and for the concurrency-interface one the same five emulator-memory axioms beside them. With the release, the first model's summary names the five Stdlib axioms as well.

**A real-typed register does not compile.** A sixth probe model, [`/root/build/lane-q35g-20261003/repair/models/realregister.sail`](../implementation/retained-evidence/root/build/lane-q35g-20261003/repair/models/realregister.sail), SHA-256 `60866c63fed64f9f8d8799e35272f574414c921b72a4acf094247f937552728e`, declares one register of type `real` and updates it. The switch's Sail emits it with exit 0, and its `out_types.v` fails to compile against the release and the changed library alike: the backend's register encoding requires `Countable` of each register type, and `R` has no instance (F-779). The two compile transcripts, byte-identical, are [`/root/build/lane-q35g-20261003/repair/compile/installed-pristine/realregister/out_types.compile.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/repair/compile/installed-pristine/realregister/out_types.compile.log) and [`/root/build/lane-q35g-20261003/repair/compile/installed-patched/realregister/out_types.compile.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/repair/compile/installed-patched/realregister/out_types.compile.log), SHA-256 `1aa16770003acc887a27563715947e2ffccf3540ec703d55ad854837702c258d`. [`/root/build/lane-q35g-20261003/repair/repair.log`](../implementation/retained-evidence/root/build/lane-q35g-20261003/repair/repair.log), SHA-256 `0c33f5d7651706b1e6bc8d54b87579a92fe930ae745cf30f617db61484ff6067`, records the exit codes and the digests of the `rocq` and `sail` binaries, the switches' own. Sail's `sail2` changed how the theorem-prover backends name tuple-typed registers after 0.20.3, in [rems-project/sail#1759](https://github.com/rems-project/sail/pull/1759), which fixes #1757; whether a real-typed register compiles there is unread.

### Routes that take the five out

- **Upstream.** Neither upstream has the change, and [section 8's readings](#8-what-stays-owed-and-the-blocking-input) find no issue or pull request proposing it. Sail's default branch, `sail2`, 43 commits after the 0.20.3 tag, still lists `Real` in every default import, and coq-sail's `main` is its 0.20.3 tag.
- **The term's import.** The current target uses `--rocq-alt-modules` at the locked Sail, and [Q35o's actual emission](sail-rocq-emission.md) contains no unused `Real` import. The generation identity binds the changed command. F-777's term-import obligation is closed; support carriage and complete consumer acceptance remain open.
- **The library.** No route leaves the library's bytes unchanged. Every model loads `Values` through `SailStdpp.Base`, and the term needs the concurrency-interface modules, which require `Real`.
- **Carriage.** The opam guide can carry the changed library, which removes the need for any upstream change. It would install the 0.20.3 release archive with Q35g's library diff into the proof switch, with `rocq-stdpp-bitvector` 1.13.0, and export the lock again from a hosted run. The published `rocq-core` bound would not apply, since the source's own opam file states none. The guide now permits bounded, qualified compatibility sources beyond QuickChick, and the [paired-release package trial](../../tools/opam/sail-compatibility.md) supplies the actual Dune build missing from Q35g's evidence. Production carriage still needs the complete strict source, frozen-reading, exact-assumption and fresh hosted acceptance of the library change; the diff it would apply is already tracked under the licensing map's row. Each Sail bump re-applies the diff until an upstream release adopts it (F-778).
- **Admission.** The review gate can instead admit the five by name under R-05-164 (F-481).

## 6. Emitted size

| File | Bytes | Lines | Commands opening a line |
| --- | --- | --- | --- |
| `rv64d.v` | 3,807,006 | 72,067 | 3,429 `Definition`, 23 `Fixpoint`, 31 `Axiom`, 239 `Hint` |
| `rv64d_types.v` | 506,944 | 12,951 | 952 `Definition`, 133 `Inductive`, 20 `Record`, 544 `Instance`, 586 `Lemma`, 148 `Notation`, 97 `Hint`, 3 `Module` |

The `rv64d.v` figures are emission 12's; a command is counted where it is a line's first token after an optional attribute. `rv64d_types.v` is the file every frozen-profile emission carries, emission 5's, and its figures are the ones Q35b counted for emission 1's file and found equal for emission 5's. Before Q35f's removals the canonical `rv64d.v`, emission 7's, was 3,786,153 bytes and 71,947 lines, with 3,385 `Definition`, 23 `Fixpoint`, 85 `Axiom` and 239 `Hint`; the 44 added definitions are the five emulator-memory primitives, the sixteen half-width operations, the two parsing directions, the four host hooks, the eight routed comparisons and the nine adapter functions, while the four quotient and remainder declarations became extern calls and the fifteen uncalled ones went. Emission costs one Sail process of 3 to 10 minutes and about 1.1 to 1.25 GB peak resident, the times varying with the run's conditions. The compiled size, compile time and compile memory are owed with the compile.

## 7. Tracking decision

Regenerate the term with `run.py model rocq`. For the primary hart-0
composition, cite the [generation identity](#2-generation-identity) or a
matching receipt with its inputs. Other compositions emit their own terms
under R-05-019b.

- **Reproducibility.** Sail 0.20.2 produced identical bytes across two checkouts and on repeated target runs in one lane. At 0.20.3 the target and direct command agreed for both Q35f source states. The [emission comparison](#3-the-digest-moves-with-the-model) lists the changes. The binary digests apply to the measured `aarch64` guest. On a new host or architecture, record local binary digests and compare output digests before relying on them.
- **Freshness.** Moving even one model line can change the output. Q35c and Q35d can regenerate the files and cite receipts for the exact inputs they use. The [file sizes](#6-emitted-size) alone do not determine whether to track them.
- **Qualification.** The production proof switch still needs qualified support and a check of the [allowed assumptions](#5-undeclared-axioms-and-how-each-can-leave). A tracked copy alone cannot satisfy either requirement.
- **Licensing.** The generated files carry a generator comment but no license notice. They derive from the modified BSD-2-Clause model and the BSD-2-Clause Sail library. Tracking them outside `model/` would require the retained notice and a [licensing map](../../COPYRIGHT.md) entry.

Revisit tracking after compilation with the qualified library at the locked
prover. Tracking also requires a generated-artifact check in the guest lane.

## 8. What stays owed, and the blocking input

The [candidate replay](sail-rocq-emission.md#canonical-candidate-replay)
compiled the whole term with private tag-outcome support. Q35n still needs
to qualify a compatible release or bounded source package for the proof
switch. Q35b then needs to repeat the compile and check its assumptions with
that library. The [paired-release trial](../../tools/opam/sail-compatibility.md)
distinguishes its original toolchain from the current hosted configuration.

Q35g's source review on 2026-10-03 found these constraints on the trial's
Rocq 9.3.0 installation.

- `rocq-prover/opam` at `33acf34b6ae9a57a63d75b9381df258b2cc80e0f` required `rocq-core` below 9.3~ for both 0.20.2 and 0.20.3. The development package required `rocq-core` `dev`. The `ocaml/opam-repository` snapshot at `31d6bdf1e7c3683d43b5dbd00bfe3159f9ae0fad` had no `rocq-sail-stdpp` package.
- The `rems-project/coq-sail` 0.20.3 release at `e7b914cddc032e3676eebd87a808229828013e9c` required `rocq-core` 9.0 or later with no upper bound in its own opam file. [All modules compiled unchanged](#its-probe). The package added no Dune flags and excluded the BBV variant discussed in [issue 13](https://github.com/rems-project/coq-sail/issues/13).
- The Sail review used `sail2` at `c795c25b4c0bbb8ea6b7aacc71c2b400f8d49cdd`, after the 0.20.3 tag `3df54034`. [Change 1534](https://github.com/rems-project/sail/pull/1534) addressed register typing. Q35g still needed to replace the separate use of `Eqdep` in `Values`.

The [opam guide](../../tools/opam/README.md) defines how to qualify the
paired sources despite the published package bound.

- **Compile evidence.** Compile the complete term, including Q35f's Rocq definitions, with the qualified library. Compare the exact assumption names with the [axiom inventory](#5-undeclared-axioms-and-how-each-can-leave). Record compiled size, time and peak memory. Q35g's second check uses its qualified library without the term's `SailStdpp.Real` import.
- **Proof openings.** The stock emitter omits explicit `Proof` openings and triggers Rocq 9.3.0's `missing-proof-command` diagnostic. Q35o's canonical candidate emits explicit openings in both files. The frozen comparison preserves their elaborated readings, and the strict replay compiles them without diagnostics on private support. This resolves F-484 for the candidate. Q35b still owes production-support compilation. [Frozen comparison](sail-rocq-emission.md#canonical-main-frozen-comparison) · [Strict replay](sail-rocq-emission.md#canonical-candidate-replay)
- **The term's top-level loop is bounded.** A `$iftarget rocq` block in [the step file](../../model/model/postlude/step.sail) gives the model's top-level `loop` the termination measure 100 so that it can be emitted, so the term's `loop` runs at most that bound where the emulator's does not. The term defines no `step`; a consumer states its properties over `try_step`, the per-step entry point, or over the bounded loop by name.

**Retained HoldFast input.** At `d52b107`, the private canonical candidate
reproduces both reviewed candidate output digests and the toolchain and
model-input identities from the
[December 4 candidate replay](../implementation/retained-evidence/q35-holdfast-canonical-20261204/manifest.json).
The generation receipt matches that replay's Q35 preflight for the model sources,
project, target and configuration. The exact re-emission compiles against
the reviewed private support at that revision's pinned prover without diagnostics.
A recursive kernel check reproduces the retained context byte for byte,
including its classified floating-point axioms. The receipt binds the
compiled objects and local resource measurements. [Q35d Stage 0](machine-logic-breakdown.md#q35d-stage-0)
uses those objects for a bounded reduction through the kernel function's
return. The [BF16 guard repair](../implementation/upstream-adoption.md#bf16-widening-legality)
and the later [vector, WFI/WRS and disassembly changes](sail-rocq-emission.md#retained-evidence)
each change the project inputs and emitted term. A new Stage 0 evaluation requires
recompilation and a fresh binding to the new term. Production support
qualification remains open.
[Private matched canonical input at `d52b107`](../implementation/retained-evidence/holdfast-canonical-input-d52b107-20261206/manifest.json), SHA256 `26be7f155da68f460aa5b2bfbc08a8324a8ee73de9ee12a92f189e8ad69ce63f`.

## 9. The whole-term compile refusal

Compiling the untouched emitted canonical term (`rv64d.v`) against the earlier
paired `coq-sail` 0.20.3 support failed at `__WriteRAM_Meta`: in
[the metadata owner](../../model/model/core/mem_metadata.sail), `__write_tag` is
an impure `(bits(64), bool) -> unit` primitive expecting `M unit`, whereas
`SailStdpp.Prompt_monad.write_tag_bool` returned `Prompt_monad.monad bool ?E0`.
That semantic mismatch is owned and addressed by Q35p's
[tag-outcome qualification](sail-memory-bindings.md) and compiled in
[Q35o's canonical candidate replay](sail-rocq-emission.md).

Q35p's [bounded seven-binding qualification](sail-memory-bindings.md)
reproduces this mismatch against the canonical concurrency outcome monad.
That interface has no standalone granule-keyed tag operation, and its value-free
write branch returns without a tag write. The prompt and state primitives supply
no qualified conversion into that outcome monad. The next owner act must qualify
a semantics-preserving tag operation or adapter before the whole-term compile
can proceed. The existing scope in
[the checklist](../../PLAN.md#q-assessment-actions)
covers all five Q35f emulator-memory definitions in
[phys_mem_interface.sail](../../model/model/core/phys_mem_interface.sail), both
tag primitives and their emitted monads. The qualification must preserve the existing Sail
and emulator behavior: granule-indexed tags, clearing every overwritten granule,
metadata writes only after successful data writes, and all existing refusals.
A target adapter or binding needs an explicit agreement with those semantics;
changing a definition merely to satisfy Rocq is not a proof repair. Any repair
must then satisfy Q35o's syntax and identity checks and Q35b's actual strict
compile, exact assumption closure and complete compiled-size predicates.
Support-only cold package and snapshot evidence cannot establish that consumer
agreement or authorize a proof-switch lock change while this refusal remains.

The generation and diagnostics are retained; the emitted term stays untracked
under section 7's decision. Q35b and Q35o remain open.
