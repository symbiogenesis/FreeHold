# The kernel checker's resolver-roots anomaly

Q35h investigates F-486, the `rocqchk` anomaly first recorded by [Q35e](c-refinement-foundation-qualification.md#vsts-non-iris-line) on VST 2.17's Floyd closure. The proof gate treats the abort as a missing summary. This record supplies a standalone reproduction containing no VST source, identifies affected checkers, and evaluates possible workarounds. It changes no register entry; F-463's review-gate decision on VST assumptions and Q35i's admitted-root analysis consume these findings.

**Reproduction and pre-fix results.** Applying a functor whose body opaquely seals a module containing a submodule triggers the anomaly. The trigger needs eight non-blank lines and no VST-specific code. Changing the seal to a transparent ascription makes that file check. All fourteen released checker binaries in the guest, spanning 9.1.1 through the locked 9.3.0, abort on the trigger. Master at `981bb63f` also aborts despite its four delta-resolver fixes; the locked release's four module-system backports do not fix it either. VST 2.17 permits Rocq 9.0 through 9.3, but no 9.0 checker was measured.

Neither `-admit` nor `-norec` checks around the defect: each leaves a module unchecked. The smallest measured admission, naming every other library as a root, produces 282 assumption names instead of Q35e's 380. These include 60 sealed fields from the unchecked soundness module, which the gate refuses. A source workaround making twelve VST seals transparent remains unmeasured: it needs the rebuild excluded from Q35h and a carried patch requiring M1.1a's approval.

**Post-fix result.** Rocq 9.2.1 and 9.3.1 ship [#22556](https://github.com/rocq-prover/rocq/pull/22556), which corrects substitution of implementation delta-resolvers and adds `test-suite/bugs/bug_22555.v`. The [9.3.1 candidate](../implementation/evidence/opam-20261224/rocq-regressions.md#freehold-resolver-tests) recursively checks both reproductions, the alias-field variant and every control without reporting axioms. Its [recursive Floyd check](#recursive-floyd-check-on-rocq-931) also returns a complete context summary for the affected VST library. The production 9.3.0 checker remains affected. [Release and backport status](../implementation/upstream-prs.md#upstream-r-1)

## Identity and method

The pre-fix readings below were taken on 2026-10-03 by the Q35h worker lane from base revision `6ccda872371a3774ca6683218ee2b6a373d82dce` in the WSL guest, under the lane root `/root/build/lane-q35h-20261003`. Nothing was installed into, pinned in or removed from any switch, VST was not rebuilt, and no VST, CompCert or Rocq source was copied into the checkout; the upstream reading used a blobless clone of `rocq-prover/rocq` under the lane root and read-only GETs of GitHub's REST API. The same day, Q35h's review lane, `/root/build/lane-q35h-review-20261003`, ran the reproduction under the guest's other seven checkers, and the integrator built rocq master outside every switch, read the reproduction under it, and filed the report.

- **Receipt.** [`/root/build/lane-q35h-20261003/receipts/q35h-record.json`](../implementation/retained-evidence/root/build/lane-q35h-20261003/receipts/q35h-record.json), SHA-256 `eef79158189f73d514a58d13e66f5217c6ecca93ed61428b6e2bd9dd56e03a33`, binds by SHA-256 the six reproduction sources and the seven checker binaries that read them, and records each of the forty-two runs, one per binary and file, with its command, exit status, message, wall time and peak memory, the three runs over VST 2.17 with the `.vo` hashes they read, and the bounded admission's census. Figures below are quoted from it.
- **Checkers.** Fourteen `rocqchk` binaries, every one the guest's opam root holds, all from 9.1 on. The receipt binds seven, each identified by its SHA-256 there with its six runs, and named below by its switch: `rocq-9.1.1` (9.1.1, `d2014655…`); `verifiedos-rocq-9.2.0-ocaml-5.4.1` (9.2.0, `dfac643c…`, the proof switch at Q35e's base), `verifiedos-q35e-vst2-20260928` (9.2.0, `2f48c345…`) and `verifiedos-q35e-vst3-20260928` (9.2.0, `513f387f…`), the two that produced F-486, and `verifiedos-q19-recovery-20260914` (9.2.0, `8374c344…`); `verifiedos-rocq-9.3.0-ocaml-5.4.1` (9.3.0, `46aae2e2…`, the locked proof switch) and `trial-rocq-9.3.0-ocaml-5.4.1` (9.3.0, `7c83db26…`). The census of the other seven and the locked switch ran the committed `run.sh`; [`/root/logs/q35h-review-20261003-rereview-census.log`](../implementation/retained-evidence/root/logs/q35h-review-20261003-rereview-census.log) records each file's verdict and each binary's SHA-256: two of 9.2, in `verifiedos-q35e-refinedc-20260928` and `verifiedos-rupicola-9.2.0-ocaml-5.4.1`, and five of 9.1.1, in `certirocq-0.9.1`, `quickchick-9.1.1`, `verifiedos-certirocq-0.9.1-ocaml-5.1.1`, `verifiedos-certirocq-0.9.1-ocaml-5.4.1` and `rupicola-9.1.1`. No 9.0 or 8.x checker exists in the guest.
- **Master.** The integrator cloned rocq master at `981bb63f` (2026-10-02) into `/root/build/integrator-20261003/rocq-master` and built it with the locked switch's OCaml 5.4.1 through `make dunestrap` and `dune build rocq-runtime.install rocq-core.install`, installing into no switch; its `rocq` reports `9.4+alpha`, and its `rocq` and `rocqchk` hash to `7903f012…` and `45692092…`. [`/root/build/integrator-20261003/rocq-master-probe2.sh`](../implementation/retained-evidence/root/build/integrator-20261003/rocq-master-probe2.sh.archive.gz) ran the six files under them with the commands below, from the sources as committed at `ee29b3d0`, which differ from the landed ones only in `SealedNoSubmodule.v`'s header comment; [`/root/logs/integrator-20261003-rocq-master2.log`](../implementation/retained-evidence/root/logs/integrator-20261003-rocq-master2.log) records the build, the full hashes and each verdict.
- **Commands.** Each reproduction is compiled by its switch's `rocq c -q -Q . Repro <File>.v` and read by that switch's `rocqchk -silent -o -Q . Repro Repro.<File>`, the invocation the proof gate's fresh run uses; GNU time records each check. [`run.sh`](../../tools/checker-reproductions/resolver-roots/run.sh) is that procedure. The VST readings use `rocqchk -silent -o VST.floyd.SeparationLogicAsLogicSoundness` over the installed library in vst2 and over the bundled build's directories in vst3, mapped as Q35e's `vst2b-check.sh` maps them.
- **Sources.** The reproduction and its controls are [tools/checker-reproductions/resolver-roots/](../../tools/checker-reproductions/resolver-roots/README.md), authored from scratch with VST's module names and none of its content. They sit outside `proofs/`, so the proof gate compiles none of them and the citation, ledger and header rules read none; K-117's instrument table names no directory there; each carries the licence mark K-52 requires.

## The anomaly as recorded

F-486 reproduces as Q35e recorded it. The 9.2.0 checker of each switch whose compiler built the objects aborts with exit 129 on `VST.floyd.SeparationLogicAsLogicSoundness`:

```
Fatal Error: Anomaly
  "Incompatible resolver roots: VST.floyd.SeparationLogicAsLogicSoundness.DeepEmbeddedSoundness.DeepEmbedded.CConseq.CSHL_Def is not a subpath of VST.floyd.SeparationLogicAsLogic.DeepEmbedded.CConseq.CSHL_Def"
```

In vst2, over the opam-installed library, the abort comes after 2 min 54.71 s with a 2,401,928 KiB peak; in vst3, over the release archive's build on its bundled CompCert subset, after 5 min 0.63 s with a 2,347,536 KiB peak. The locked 9.3.0 checker refuses vst2's objects on format in 0.08 s, exit 1: `has bad version number 90299 (expected 90300)`. No 9.3.0-compiled VST exists, and the cell forbids a rebuild, so the locked checker's reading of VST itself is a source reading below; the reproduction is what it reads directly.

## Reduction

Thirty-three attempts, each compiled and checked at 9.2.0 and 9.3.0 with the same verdict at both, walked from VST's shape to the trigger. The shape: `SeparationLogicAsLogic.v`'s functor `DeepEmbedded` seals `CConseq` against `CLIGHT_SEPARATION_HOARE_LOGIC_COMPLETE_CONSEQUENCE with Module CSHL_Def := DeepEmbeddedDef`, with `Module CSHL_Def := DeepEmbeddedDef` inside the seal, and `SeparationLogicAsLogicSoundness.v`'s functor `DeepEmbeddedSoundness` applies `DeepEmbedded` to its own parameters and aliases a field of the result; `MainTheorem`, itself sealed, applies both. The first attempt in that shape aborted with a different message, `Type error: IllFormedConstant`, and the attempt that first produced the recorded message differed by typing the sealed module's one constant through the sibling module rather than through the module's own alias field; the second symptom is read below. From that attempt, each construct was removed or changed on its own:

| Construct removed or changed | The anomaly |
| --- | --- |
| The outer functor's alias of the application's field | stays |
| The inner alias, replaced by a structure defining `t := Def.t` | stays |
| The `with Module CSHL_Def := …` clause of the seal | stays |
| The outer functor's application | stays |
| The second file, both functors in one | stays |
| The sealed module's constant | stays |
| The sibling module, the alias naming the parameter instead | stays |
| The alias naming a module outside the functor | stays |
| The outer functor, the inner one applied once at top level | stays |
| The module field hidden by sealing against an empty signature | stays |
| The seal, made a transparent ascription `<:` | goes |
| The sealed module's submodule, a constant kept | goes |
| The ascription, the inner module left unascribed | goes |
| The seal moved to the functor's own result, no inner module | goes |
| The sealed module moved out of the functor, a functor aliasing it | goes |

What remains is [`Minimal.v`](../../tools/checker-reproductions/resolver-roots/Minimal.v), eight non-blank lines: one empty module type `S`, a functor `F (X : S)` whose body holds `Module M : S.` with `Module N. End N.` inside, one empty module `Z`, and one application `Module R := F Z.` The checker aborts with `Incompatible resolver roots: Repro.Minimal.R.M.N is not a subpath of Repro.Minimal.F.M.N`; [`MinimalTransparent.v`](../../tools/checker-reproductions/resolver-roots/MinimalTransparent.v), the same file with `<:`, checks with an empty axiom list. [`VstShape.v`](../../tools/checker-reproductions/resolver-roots/VstShape.v) keeps VST's names, its `with Module` clause and its alias inside the seal, and aborts naming `Repro.VstShape.DeepEmbeddedSoundness.DeepEmbedded.CConseq.CSHL_Def` and `Repro.VstShape.DeepEmbedded.CConseq.CSHL_Def`, the two paths F-486's message names under VST's prefixes; [`VstShapeTransparent.v`](../../tools/checker-reproductions/resolver-roots/VstShapeTransparent.v) and [`SealedNoSubmodule.v`](../../tools/checker-reproductions/resolver-roots/SealedNoSubmodule.v) are its two checking controls. The cell's Check clause names a variant without the triggering alias: in `VstShape.v` the alias `Module CSHL_Def := Def` is the sealed module's one submodule, so `SealedNoSubmodule.v`, which removes it, is that variant, and it checks under all fourteen binaries and master's. The reduction also shows that the aliasing itself is not what matters: the variant that puts a structure defining `t := Def.t` in the alias's place still aborts (the table's second row), so the trigger is a submodule under the seal, aliased or not, with the seal inside a functor body and the functor applied.

**Where it is raised.** `Mod_subst.add_delta_resolver` in `kernel/mod_subst.ml` refuses to merge two δ-resolvers unless the second's root is a subpath of the first's; the message prints the two roots. The two roots here are the sealed submodule's path under the application and under the functor's own path, so one resolver was not substituted from the functor's path to the application's before the merge. The checker reaches the merge from `checker/mod_checking.ml`'s `check_mexpr`, which re-elaborates a module whose implementation is an algebraic expression by `Modops.strengthen_and_subst_module_body` on the functor's path and `Modops.subst_signature` on its body; `kernel/modops.ml`'s `strengthen_and_subst_struct` is the one caller in that path that merges a submodule's own resolver into the enclosing one. Which substitution is missed is not decided here; the reproduction decides it for whoever repairs it.

## Released checkers

Every checker in the pre-fix census aborts on `Minimal.v` and on `VstShape.v` and checks the three controls: the receipt's 9.1.1 binary, its four 9.2.0 binaries, the two that produced F-486 among them, and both 9.3.0 binaries, the locked proof switch's included, and the census's five 9.1.1 and two 9.2 binaries. No check of the six files by the receipt's seven binaries takes longer than 0.58 s or more than 33,688 KiB of resident memory. The message's root check was added by [rocq-prover/rocq#20124](https://github.com/rocq-prover/rocq/pull/20124), "Stronger invariants in delta resolvers", merged 2025-01-27 at commit `03b9aa13`, and the first release carrying it is 9.1.0 (2025-09-15; its `9.1+rc1` is dated 2025-07-07). `V9.0.0`'s `add_delta_resolver` has no root check, so that release cannot print this message; whether its checker reads a file of this shape correctly, aborts elsewhere or merges the mismatched resolvers silently is unmeasured, no 9.0 checker being in the guest, and a merge the next release refuses is not evidence for the summary it would produce.

VST 2.17's local opam metadata requires `coq >= 9.0 & < 9.4~`. Its `coq-compcert` 3.18 dependency requires `coq < 9.3~`, so 9.3.1 requires the bundled CompCert route. In the pre-fix tests, 9.2.0 aborted on VST itself in two switches over two builds. The 9.1.1 and 9.3.0 checkers aborted on the reproduction. The expected 9.3.0 failure on VST is an inference from that reproduction. The 9.0.x series remains unmeasured.

<a id="upstream-state-at-the-2026-10-03-measurement"></a>

## Affected upstream revisions

The measured release `V9.3.0` at `c8e202eb` and master at `981bb63f` both retain the defect. The release carries the resolver backports #22416, #22418 and #22427, the #21816 repair in #22243, and checker fixes #22353, #22361, #22363, #22408 and #22429. None covers either reproduced symptom.

Master also carries [#22451](https://github.com/rocq-prover/rocq/pull/22451), "Correctly implement δ-resolver lift for modules", at `61d0a8cce`. It replaces a trivial equivalence for a path bound inside a functor body with a lifted resolver hint, reworking the mechanism the reproduction reaches. Nevertheless its built checker aborts on `Minimal.v` and `VstShape.v`, raises `IllFormedConstant` on `AliasTypedField.v`, and checks the three controls with empty axiom lists. The later fix and remaining qualification duty are recorded in the upstream status above.

**Report.** [rocq-prover/rocq#22555](https://github.com/rocq-prover/rocq/issues/22555), filed 2026-10-03 at 18:12:58 UTC, carries the eight-line trigger, three one-construct controls, VST-shaped variant, both symptoms and affected versions 9.1.1, 9.2.0, 9.3.0 and master at `981bb63f`, on OCaml 5.4.1 under Linux aarch64. The trigger uses an empty module type, a functor, an opaque ascription, a nested module, an empty module and an application; it depends on no VST source.

## Workaround reading

The question was whether the gate could read a Floyd client's summary without the anomaly and without weakening its reading. The checker offers two ways past a module it cannot check, and `checker/checkLibrary.ml`'s `recheck_library` at `V9.3.0` states what each costs: the set left unchecked is the closure of the `-norec` roots less the closure of the checked roots, plus the closure of the `-admit` libraries, less every library named on the command line. So `-admit M` leaves `M` and its whole dependency closure unchecked, which is the reading Q35e took and the reason its admitted summaries named 363 sealed fields where the recursive ones named 204; and a library named on the command line is checked even inside an admitted closure, which is the one lever.

On the reproduction, in two files with a client requiring the second, the lever behaves as stated at 9.2.0 and 9.3.0: the recursive check aborts; `-admit Repro.Sound Repro.Client` checks the client alone and names the client's axiom beside `Repro.Sound.Main.S.DeepEmbedded.CConseq.conseq`, a sealed field of the unchecked module; `-admit Repro.Sound Repro.Client Repro.Base` checks `Base` as well and names the same two; `-norec Repro.Client` reads as the admission does. The admitted module's sealed fields are named as axioms whatever else is checked, because the checker has no evidence for them.

On VST itself the lever's smallest form admits `VST.floyd.SeparationLogicAsLogicSoundness` alone and names every other library the client's closure interns as a root. Q35e's client in vst2 interns 654 libraries; naming the 653 others, 203 of `VST`, 28 of `compcert`, 318 of `Stdlib`, 42 of `Corelib`, 24 of `Flocq`, 36 of `Ltac2` and the client's two, the 9.2.0 checker `2f48c345…` exits 0 after 5 min 11.41 s with a 2,084,304 KiB peak and writes a summary naming 282 constants, where this lane's re-run of Q35e's admission, the module with its whole closure, named 380 in 44.14 s: the same 17 declared axioms and parameters, the 204 fields of `VST.msl.shares.Share` and `VST.veric.compcert_rmaps.R` that F-487 names from the fully checked `SequentialClight` closure, `VST.floyd.canon.Conseq.semax_pre_post`, and 60 fields of the admitted module's own sealed submodules, `MainTheorem.CSHL_MinimumLogic` (38), `CSHL_PracticalLogic` (17), `CSHL_Def` (3) and `CSHL_Sound` (2). The 98 names that leave are exactly the fields of the libraries beneath the admitted module that Q35e's reading loaded unchecked and this one checks. The reading that matters for the gate is the 60: the admitted module is the one defining `MainTheorem`, Verifiable C's soundness statement, so the smallest admission leaves exactly VST's soundness module unchecked with its sealed fields named as axioms, and the gate refuses a summary naming any axiom outside R-05-164's declared set, which is empty. No flag skips the re-elaboration of an algebraic module expression, so no invocation reads this closure fully checked with the affected checkers. The lever is the input Q35i's reading of admitted roots needs, and it changes nothing in the gate's code here.

**The source-side route.** The reduction also names two one-construct changes to the library itself under which the checker accepts the file: a transparent ascription `<:` in place of the seal, or no submodule under the seal. Read in VST 2.17's two Floyd sources in the vst2 switch, by line number and copying nothing, the first change's scope is twelve opaque seals holding a submodule inside the two functor bodies the message names. In `SeparationLogicAsLogic.v`, the functor `DeepEmbedded` (lines 364 to 3266) seals `CConseq` (382), `Extr` (992), `CallB` (1284), `Sset` (1298) and `Sassign` (1330), each against a signature with a `with Module CSHL_Def :=` clause and each holding `Module CSHL_Def := …` as a field; its `DeepEmbeddedMinimumSeparationLogic` (1232) and `DeepEmbeddedPracticalLogic` (2652) already ascribe with `<:`. In `SeparationLogicAsLogicSoundness.v`, the functor `DeepEmbeddedSoundness` (37 to 241) seals `CallF` (57), `SetF` (67), `PtrCmpF` (77), `LoadF` (87), `CastLoadF` (97), `StoreF` (107) and `StoreUnionHackF` (117) the same way; its `Extr` (127) is an ascribed alias of a functor parameter with no body of its own, a thirteenth opaque ascription whose effect the reduction did not measure; and `MainTheorem` (249 to 265) is sealed at top level, outside any functor, and applies both functors inside its seal, where the table's row for a seal moved out of the functor reads a top-level seal as no trigger on its own and the message names the application inside `DeepEmbeddedSoundness`, not `MainTheorem`'s. Whether twelve `:` to `<:` edits, or thirteen with `Extr`, give a VST the checker reads is unmeasured: it needs the rebuild the cell forbids, the message names only the first seal the checker meets, so each further one is read only after the one before it is changed, and a transparent ascription exposes the sealed body to every client, so what their proofs can unfold changes and whether VST's own proofs still compile is part of the same unmeasured rebuild. Carrying a patched VST is not this record's decision either: M1.1a's containment keeps VST and its bundled CompCert subset out of the checkout, and [THIRD-PARTY.md](../../THIRD-PARTY.md) records what of VST the project uses and distributes, so a project-carried patch is the opam guide's and M1.1a's question before it is the gate's. The route is recorded as an option for Q35i and F-463, beside the checker-side lever above and an upstream fix.

## The second symptom

[`AliasTypedField.v`](../../tools/checker-reproductions/resolver-roots/AliasTypedField.v) is `VstShape.v` with one constant in the sealed module, `conseq (x : CSHL_Def.t)`, typed through the module's own alias field. `rocq c` accepts it. The pre-fix `rocqchk` binaries abort with exit 129, with the resolver-roots message at 9.1.1 and `Fatal Error: Type error: IllFormedConstant` at 9.2.0, 9.3.0 and master at `981bb63f`. The same constant typed through `Def.t` restores the resolver-roots message on all of those checkers. The checker's `IllFormedConstant` is its refusal of a constant whose canonical name disagrees with the one its resolver computes, the error #21816 reports from the compiler side; the two symptoms are read as one defect met from two directions, the second needing a constant for the checker to type before it merges the resolvers. The file alone checks when the application is removed, as the reduction's control shows for the first symptom.

## Recursive Floyd check on Rocq 9.3.1

The 2026-12-27 private aarch64 Linux check used a separate copy of the
[candidate proof switch](../implementation/evidence/opam-20261224/proof-gate.lock)
and the [bundled CompCert route](c-refinement-foundation-qualification.md#vsts-non-iris-line).
The VST 2.17 archive, platform Flocq 4.2.2 and zlist 2.13 matched the
reviewed hashes. The [openSUSE mirror](https://api.opensuse.org/public/source/openSUSE:Factory/flocq/flocq-4.2.2.tar.gz)
supplied the Flocq archive at the [opam SHA-512](https://rocq-prover.org/p/coq-flocq/4.2.2).
The copied OCaml tools needed relocated library and interpreter paths.
The Rocq compiler and checker matched the [release test binaries](../implementation/evidence/opam-20261224/rocq-regressions.md#inputs).
The switch kept every installed candidate version and added only the
prerequisites recorded in its export. No VST or CompCert source was installed
in the production proof switch.

`VST.floyd.base` directly loads `VST.floyd.SeparationLogicAsLogicSoundness`
and exports its sealed `MainTheorem` fields. Both this client and the
`VST.floyd.proofauto` library used by Q35e compiled with their dependencies
from the unmodified release. The recursive checker exited zero for each
root. The [context parser](../../tools/vos/proofaudit.py#kernel_context)
accepted both summaries with empty unsafe sections. The build emitted
warnings, including deprecations. The version override below bypasses the
Makefile's compiler version list, as in the earlier bundled build.

The [Rocq 9.3.1 Floyd checks](../implementation/retained-evidence/vst-floyd-20261227/manifest.json), SHA256 `add0d0ec91dff49fa22c8c194177babfde211a5c6df5bde4eac179f7a400717e`,
retain the switch export, source and object identities and both raw summaries.
The checker reports all the base client's axiom names in `proofauto` and
adds `VST.floyd.canon.Conseq.semax_pre_post`. These library checks leave
F-463's assumption classification open. They do not repeat
[Q35e's generated Clight client](c-refinement-foundation-qualification.md#vsts-non-iris-line)
or qualify its producer.

To repeat the checks, activate the private switch with the exported
prerequisites and start in a fresh VST 2.17 release tree. Use the load
paths generated by VST. Build `veric/version.vo` explicitly because the
first dependency scan precedes generation of its source.

```bash
set -euo pipefail
opts=(COMPCERT=bundled ZLIST=platform BITSIZE=64 IGNORECOQVERSION=true)
make "${opts[@]}" _CoqProject
read -r -a flags < _CoqProject
make -j6 "${opts[@]}" floyd/base.vo
rocqchk -silent -o "${flags[@]}" VST.floyd.base
make "${opts[@]}" veric/version.vo
make -j6 "${opts[@]}" floyd/proofauto.vo
rocqchk -silent -o "${flags[@]}" VST.floyd.proofauto
```

## Disposition

- **F-486** has a successful [recursive Floyd check](#recursive-floyd-check-on-rocq-931) on the 9.3.1 candidate. Production adoption still requires [Q45 qualification](../../tools/opam/README.md#rocq-dependency-refresh).
- **F-463** retains the pre-fix measurements. The smallest summary obtained by admitting VST's soundness module names 282 constants. The receipt covers the 17 declared assumptions, F-487's 204 fields, `semax_pre_post` and the soundness module's 60 sealed fields.
- **Q35i** reads the `-admit` and `-norec` semantics above and the lever: a library named on the command line is checked inside an admitted closure, and the admitted module's own sealed fields are named as axioms regardless. It and F-463 also hold the source-side route as an option: twelve seals in VST's two Floyd functors made transparent, unmeasured here and conditional on M1.1a's and the opam guide's reading of a carried patch.
- **F-780** closes for the standalone second symptom. The [9.3.1 post-fix check](../implementation/evidence/opam-20261224/rocq-regressions.md#freehold-resolver-tests) of `AliasTypedField.v` returned zero with an axiom-free summary. F-486 owns the separate VST check.
- **F-781** records the `-admit` and `-norec` semantics and the bounded admission's 282 names, the measurement Q35i and F-463 read.

## Reproducing

The lane root keeps everything that took these readings: under `scripts/`, `upstream.sh` to `upstream4.sh` and `checkml.sh`, `checkml2.sh` and `misc1.sh` for the clone and the source and history readings, `read-vst-shape.sh` and `read-vst-shape2.sh` for the read-only module skeletons, `run-repro.sh` and `run-repro-any.sh` for the attempts, `vst-repro.sh` for the recorded anomaly, `workaround.sh`, `vst-bounded.sh` and `vst-bounded2.sh` for the admission readings, `r1-backports.sh` and `r6-master-lift.sh` for the 9.3 line's backports and master's `lift_mp`, `r5-vst-seals.sh` and `r5b-vst-forms.sh` for the read-only count of VST's seals, `r2b-rerun-all.sh` for the seven-switch run, `receipt.py` for the receipt, beside `receipt-first.py` and its three-switch receipt `q35h-record-superseded-a1e72634.json` under `receipts/`, and `upstream-report-draft.md`; under `repro-sources/`, every attempt's source; under `repro/<attempt>/<switch>/`, `final/<switch>/` for each of the receipt's seven switches, `vst-repro/` and `vst-bounded/`, their outputs; under `upstream/rocq`, the blobless clone. The review lane keeps the census's outputs under `rereview/census/<switch>/`, and `/root/build/integrator-20261003/` keeps the master clone, its build log `build2.log` and the probe's outputs under `repro/`. The committed reproduction is re-run by [`run.sh`](../../tools/checker-reproductions/resolver-roots/run.sh) in any switch holding a `rocqchk`; a run at another release or binary is a new measurement.
