# Resident backend distribution screening

This screening compares the distribution routes for [M1.10](../../../PLAN.md), which qualifies the resident backend after the M8a gate. The comparison uses HoldFast revision [`d1c0dda`](https://github.com/symbiogenesis/HoldFast/tree/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412). HoldFast's [Q25ba](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25ba) and [Q25bb](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25bb) evaluations use the contained CHERI-CompCert/Sail route.

## 1. Routes screened

Three distribution routes are screened for delivering the certifying C/HoldFast compiler inside the resident first-release toolchain ([R-13-027](../../spec.md#r-13-027), [R-18-004e](../../spec.md#r-18-004e)):

- **Route A · HoldFast direct native backend (`Q25dd`–`Q25dj`) and verified self-hosting (`Q25dk`):** Replace the resident native pipeline's CompCert/Clight dependency with HoldFast-owned intermediate representations, target emission and verified bootstrap.
- **Route B · Contained CHERI-CompCert / SECOMP backend with a separate commercial/product redistribution agreement:** Admit the purecap backend authored over stock `riscV/` ([M1.2](../../../PLAN.md), paired with `M1.4′`'s in-tree assembler and composer) into the device roster after securing commercial redistribution rights from the CompCert and SECOMP rightsholders ([CompCert and SECOMP](../../../THIRD-PARTY.md#compcert-and-secomp)).
- **Route C · Closure restricted to CompCert's dual-licensed files:** Ship only files enumerated on `upstream/SECOMP/LICENSE`'s dual-licensed lists (`LGPL-2.1-or-later`, `LGPL-3.0-or-later`, `BSD-3-Clause`), excluding CompCert's verified backend passes, `riscV/`, `cheririscV/`, and `clightgen`.

| Dimension | Route A (HoldFast direct native + self-hosting) | Route B (Contained CHERI-CompCert / SECOMP + commercial grant) | Route C (Dual-licensed CompCert subset only) |
| --- | --- | --- | --- |
| Primary compiler deliverable | HoldFast-owned direct native IRs, target passes (`Q25dd`–`Q25dj`), and self-hosted compiler (`Q25dk`) | Contained `M1.2` purecap backend (`riscV/` + `M1.2b`–`M1.2g-ii`) + `M1.4′` assembler/composer | Dual-licensed frontend/support (`lib/`, `common/`, enumerated `cfrontend/`, `Cminor`, `runtime/`) without CompCert backend passes |
| Meets `R-13-027` / `R-18-004e` alone | Only after `Q25dd`–`Q25dk` land | Only with commercial/product grant and `M1.2`/`Q39`/`M1.10` closure | No; lacks a resident purecap backend unless paired with a separate verified backend |
| Primary license posture | `Apache-2.0` on HoldFast `tools/**` and `examples/**` (`REUSE.toml`); external development `Rocq` (`LGPL-2.1-only`) and `Menhir`; exact runtime, helper and seed dependencies audited at `Q25dj`/`Q25dk` | INRIA Non-Commercial License Agreement replaced/augmented by AbsInt commercial agreement and SECOMP rightsholder grant | `LGPL-2.1-or-later`, `LGPL-3.0-or-later` (`flocq/`, `MenhirLib/`), `BSD-3-Clause` (`runtime/`) |
| Priced backend/bootstrap effort | HoldFast's [pinned native backend and self-hosting estimates](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25dd) | `F-520`, `Q39`, `M1.3` and `M1.10` in the [project plan](../../../PLAN.md) | An independent verified backend over `Cminor` and dual-licensed files needs a separate estimate |
| `R-06-014` De Bruijn root | Relocated, not closed (`Q25dk` + `DDC` + RoT) | Relocated, not closed (`Q39` + `DDC` + RoT) | Relocated, not closed (`DDC` + RoT) |
| Readiness | The native IR contract, compiler implementation, proofs and verified self-hosting remain open under `Q25dd`–`Q25dk` | Contained `M1.2a`–`M1.2g-ii` landed. `Q25ba` and `Q25bb` have bounded development replays. Commercial redistribution and resident target porting remain open | The dual-licensed file list is known. A verified backend still needs an implementation |

## 2. Deliverable and proof scope

Under [R-18-004e](../../spec.md#r-18-004e) and [R-13-027](../../spec.md#r-13-027), the first-release composed configuration ships the certifying compilers, prover, composer, and package-construction passes as admitted Tier-2 compartments. Every generation the device runs must be producible offline from its authenticated store's source closure: R-18-004e requires building and launching a changed Wasm bundle in one generation (`R-14-013e`), then composing, signing, admitting, and booting two native generations (one modifying a native package, one rebuilding the base image to `R-13-026`'s reproducible bytes). Under [R-13-027a](../../spec.md#r-13-027a), toolchain compartments hold declared [R-08-046](../../spec.md#r-08-046) bounded pools, no execute, sealing, or wiring authority over outputs, and run either in an admission-proved composition mode (`R-11-018`) with step-budgeted activations or in the desktop elastic domain (`R-07-037e`) with yield bounds (`R-07-037h`), while on-device `CHERI-TAL` and `CIC` checkers remain fixed-tier (`R-07-037f`). Across all three routes, [R-06-014](../../spec.md#r-06-014) leaves the De Bruijn bootstrap root relocated rather than closed: the resident checkers cannot certify themselves and co-bootstrap with the compiler, so trust rests on reproducible builds, diverse double-compiling (`DDC`), and RoT boot-chain measurement.

- **Route A** delivers HoldFast-authored IRs, optimization passes, instruction selection, register/stack allocation, assembly, linkage, image formation (`Q25dd`–`Q25dj`), and verified self-hosting (`Q25dk`) over the [native verified compiler and self-hosting contract](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#native-verified-compiler-and-self-hosting). Proofs must bind directly to the generation's canonical Sail/machine semantics (`R-05-019b`), transport contextual security, relational leakage and hard resource bounds, and satisfy `R-05-023a` and `R-05-026` final-byte admission. Self-compilation under `Q25dk` requires the proved compiler definition, a reviewed seed and checked correspondence to successive exact compiler images.
- **Route B** delivers the purecap backend authored in the contained `verifiedos-cheri-compcert` tree (`M1.2a`–`M1.2g-ii` over `upstream/SECOMP` at `cbef9c33`'s stock `riscV/`, paired with `M1.4′`'s in-tree assembler and composer).
  Parent `M1.2` still carries two open findings recorded in [the project plan](../../../PLAN.md): `F-520` (`upstream/SECOMP` lacks a checked robust-preservation theorem because `RSC.v` fails to build on `ccs-main`, `recomposition`/`link_compatible` axioms imply `False`, and `BacktranslationProof2.v` is excluded / `step_fix_fix` is admitted in `ccs-backtranslation`; see [SECOMP proof reuse](../../assurance/proof-reuse/languages.md#secomp-robust-preservation-components-with-an-unfinished-join)),
  and `F-521` (`Q39` still owes locked-switch qualification and binding accepted toolchain identities to target consumers).
- **Route C** delivers only the enumerated dual-licensed subset of `upstream/SECOMP` ([CompCert and SECOMP](../../../THIRD-PARTY.md#compcert-and-secomp)): `lib/`, `common/`, specified `cfrontend/` files, `backend/Cminor.v`, `backend/PrintCminor.ml`, `cparser/`, `export/`, specified architecture files, `extraction/extraction.v`, build files, `flocq/`, `MenhirLib/`, and `runtime/`. Because all verified backend passes, `riscV/`, `cheririscV/`, and `clightgen` (`CLIGHTGEN-LICENSE`, recorded under [VST](../../../THIRD-PARTY.md#vst)) fall outside that dual-licensed subset, Route C yields no resident purecap compiler without commissioning an independent verified backend behind the dual-licensed front end.

## 3. Attended engineering work and recurring maintenance

HoldFast prices the open work in its [native backend and self-hosting checklist](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25dd). `Q25dd`–`Q25dj` price the native compiler and `Q25dk` prices verified self-hosting. The shared semantic foundations, first-release qualification and software migration carry their own estimates.

M1.10 prices resident admission. It covers license review, dependency-closure
audits, resumable bounded-pool passes under R-08-046 and R-13-027a, per-pass peak
memory, and the host-to-device bootstrap comparison. It requires an accepted
backend and assembler/composer. Route B retains its `F-520` and `Q39` obligations
and `M1.3`'s bound-directed lowering and target support. Route C needs a separate
implementation and proof estimate for its replacement backend. [Project plan](../../../PLAN.md)

Recurring maintenance differs across the three routes:

- **Route A:** Eliminates upstream CompCert/SECOMP rebase and commercial license-compliance tracking, shifting all IR, optimization, target codegen, and bootstrap proof maintenance onto HoldFast across future ISA/profile revisions while retaining Rocq/checker maintenance (unless separately replaced) and any orthogonal non-HoldFast producers (`Vélus`, `cheri-rust`).
- **Route B:** Retains maintenance of the contained CompCert/SECOMP purecap fork, `Q39` locked-switch reproducibility (`F-521`), `F-520` robust-preservation alignment (`U-25`), `M1.3` lowering additions, and ongoing commercial license scope management with AbsInt and SECOMP rightsholders.
- **Route C:** Retains LGPL dual-licensed front-end/library tracking (`cfrontend/`, `common/`, `lib/`, `flocq/`, `MenhirLib/`) while adding permanent maintenance of an independently authored purecap backend and its target proofs.

## 4. Runtime, helper, seed, and license closure

Under [R-18-004e](../../spec.md#r-18-004e), shipping the resident toolchain in a product image is distribution, so the complete runtime, helper, seed, and proof-checker closure must be license-audited before porting begins:

- **Route A closure:** HoldFast's [license manifest](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/REUSE.toml) assigns `Apache-2.0` to the tools and examples. [Copyright](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/COPYRIGHT.md) records the other path assignments. The [Menhir lock](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/opam/menhir.lock) and [Rocq lock](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/opam/rocq.lock) declare separate development environments. The [first-slice route](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/language/first-release.md#first-slice-qualification) uses the contained CHERI-CompCert and validated Sail producers. `Q25dj` must audit commercial redistribution and rebuild rights for the exact native runtime and helper closure, and `Q25dk` must account for the reviewed seed and each compiler image. The qualifying resident rebuild uses the HoldFast-authored parser with Menhir unavailable. A whole-toolchain substitution also needs a disposition for Vélus and CertiRocq's CompCert dependencies.
- **Route B closure:** [CompCert and SECOMP](../../../THIRD-PARTY.md#compcert-and-secomp) records that `upstream/SECOMP/LICENSE` places the verified compiler under the **INRIA Non-Commercial License Agreement** (revocable, nonexclusive, nontransferable, royalty-free for educational, research, or evaluation use; Section 4 preserves terms on redistribution; commercial use requires a separate **AbsInt Software Usage Agreement**). Because the verified backend passes, `riscV/`, and `cheririscV/` are outside the dual-licensed subset and SECOMP's own contributions carry separate rightsholders, shipping Route B in a product image requires commercial agreements covering both CompCert and SECOMP contributions.
- **Route C closure:** Restricts CompCert material to `upstream/SECOMP/LICENSE`'s enumerated dual-licensed files: `LGPL-2.1-or-later` (`lib/`, `common/`, specified `cfrontend/` files, `backend/Cminor.v`, `backend/PrintCminor.ml`, `cparser/`, `export/`, specified architecture files, `extraction/extraction.v`, and build files), `LGPL-3.0-or-later` (`flocq/`, `MenhirLib/`), and `BSD-3-Clause` (`runtime/`). It excludes the verified backend passes, `riscV/`, `cheririscV/`, and `clightgen`, so it cannot provide a resident compiler backend on its own.
- **Shared resident dependencies across routes:** The locked `Rocq`/`rocqchk` checker carries `LGPL-2.1-only` obligations if shipped (and `GMP` `LGPL-3.0-or-later OR GPL-2.0-or-later` obligations if linked, per [used by the build](../../../THIRD-PARTY.md#used-by-the-build-not-conveyed)). `M1.4′`'s in-tree assembler and composer are repository-authored, while deferred `M1.4` disassembly/object tooling (`upstream/llvm-project` at `a62508d7`) is `Apache-2.0 WITH LLVM-exception`. Control-plane compilation through `Vélus` retains a separate Inria Non-Commercial License Agreement ([Vélus](../../../THIRD-PARTY.md#vélus)) that CompCert agreements do not cover. The future certifying Rust producer starts from `upstream/cheri-rust` at `671b8a3a` (`Apache-2.0 OR MIT` subject to `COPYRIGHT` and dependency notices). The [Rust source review](../../assurance/proof-reuse/languages.md#cheriot-rust-selected-functional-capability-aware-compiler-baseline) identifies the separate CHERIoT LLVM dependency for [M1.10](../../../PLAN.md).

## 5. Evidence required for on-device offline self-build

Selecting any route still leaves `M1.10`'s resident admission and offline self-build obligations ([R-13-027](../../spec.md#r-13-027), [R-13-027a](../../spec.md#r-13-027a), [R-08-046](../../spec.md#r-08-046), [R-06-014](../../spec.md#r-06-014)) open until verified on the target composition:

1. **Whole-closure port audit:** Each resident toolchain component is ordinary Tier-2 contained code facing [the porting discipline](../../implementation/userspace-porting.md#the-dependency-closure-is-the-unit-of-work). The audit must clear every `unsafe` site, ambient authority call, and host filesystem, subprocess, or unbounded allocator assumption before porting, starting with the smallest loop-closing checker before the compilers.
2. **Resumable bounded-pool activations (`R-08-046`, `R-13-027a`):** Host builds grow their heap without declared limits; on-device components require declared static pools with explicit capacities, monotone lifecycles, `CapacityExhausted(pool)` refusal actions leaving the running generation intact, step-budgeted (or elastic yield-bounded) resumable passes, and recorded per-pass peaks. In [toolchain residency](../../performance/toolchain-residency.md#8-the-verdict), host `ccomp` (`rv64-linux`) peaks affinely at ~17 MB fixed plus ~182 B per preprocessed byte (`16.5–18.4 MB` on small runtime units and `233.5 MB` on a `1.18 MB` unit), whereas `rocq c` peaks at `283.8–725.7 MB` across 25 of 27 design modules (`1.81x` the `0.4 GB` pessimistic first-class payload floor on `MemoryPlan` alone) and whole-set `rocqchk` peaks at `8.84 GB`. Consequently, the prover/checker working set—not the C compiler alone—binds resident residency across all three routes until resumable bounded-pool passes and [the bounded resident-pass leads](../../performance/toolchain-residency.md#research-leads-for-bounded-resident-passes) close on-target.
3. **Host-vs-device bootstrap comparison (`R-13-027`):** The resident toolchain must compile its own declared closure offline from the device's authenticated store, submit the emitted objects to on-device `CHERI-TAL` and `CIC` admission, and compare receipts with the identical host build—in the locked prover switch `Q39` establishes for Route B, or from the proved definition and reviewed seed under `Q25dk` for Route A. An equal artifact witnesses local reproduction; any mismatch is a defect with its cause named.
4. **De Bruijn root relocation (`R-06-014`):** Neither Route A, Route B, nor Route C eliminates the De Bruijn bootstrap root. All three require inventorying every binary-touching tool in the build ancestry (assemblers, linkers, archivers, strippers, image constructors), executing `DDC` over independently established build paths, and binding the resulting checker bytes to RoT measurement.

## 6. Readiness at the pilot pin

The [packet classifier proof](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/rocq/packet_source_correspondence.v)
relates the elaborated validator to an independently written classifier. Its
theorems establish error precedence and copied count, preservation of the
whole destination on framing refusal, and the successful view's copied extent
and read-only permission. The destination's work area is zeroed on protocol
rejection. On success it contains the header and payload followed by zero
padding. The in-bounds suffix past the work area is preserved on every exit.
These results use the abstract span model. Q25at binds the authored framing
guard to the classifier and proves disjoint backing for accepted represented
spans. Its source-core replay also checks the checksum, the magic and flags
byte comparisons, and the length guard. The source projection binds the framed
length-byte read, its widening, and the payload
limit and extent checks before checksum evaluation. The Rocq binding relates
the guard to the classifier and establishes the accepted payload bounds.
It checks the authored eight-byte destination scrub and the exact header and
payload writes on success. The accepted destination agrees with the reference
bytes, including the zero padding and unchanged suffix.
The generated Rocq binding records the full SHA-256 digests of the authored
source, parsed syntax, elaborated Gallina and lowered C. FreeHold compares
each digest with the first-slice qualification. Full correspondence from
authored source through parsing and erasure remains open.
[Q25at source-core report](../retained-evidence/holdfast-q25ba-5827a8a-20261231/packet-source-core.json)

The [Clight replay](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#packet-clight-additions)
binds the checksum read and length comparisons to the development compiler.
It matches the labeled instructions to typed operations and recovers the
original assembly by removing the labels. FreeHold checks the recorded
identities and reconstructs the operands from the retained Clight dump.
The [representation replay](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#packet-clight-representation)
checks the expression types and span tag against a private observer build.
FreeHold checks those annotations against the recovered operands. The
memory theorems cover modeled stores and checksum reads in one initialized
block. The [checksum loop replay](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#packet-clight-loop)
covers the internal call through the checksum return. The
[validator decision](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#packet-clight-decision)
relates the mismatch to the erased rejection outcome and identifies the
scrubbed memory at rejection entry. The [header replay](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#packet-clight-header)
derives the four byte values and widened length from initialized spans
after the scrub. The joint proof follows the length tests and both
orders of the disjointness check, clears the destination prefix on
successful framing and executes the header and length guards. Each
error path writes the result and returns. The successful path copies the
header and payload, releases the temporary span descriptors and publishes
the read-only view before returning.
The proof still assumes the external operation laws and the initial
memory and permissions. The installed call site and builtins need to
establish those premises.
The direct backend still needs its own instruction-selection argument.

HoldFast's packet replay checks live-stack write-before-read, capability spills
and reloads, and scalar accesses against the retired instructions. It checks
alignment of the descriptor and result objects in the development calls. The
compiler-backed handoff links the protected entry component to the checked
packet lowering and binds the three development ELFs and Sail traces to the
validator revision, compiler, simulator and profile. Its verifier reconstructs
the component, reassembles the case images and reads the retained traces. The
receipt identifies the owners of the missing proof inputs and outstanding
claims. Exact-artifact acceptance requires checked source correspondence,
deployed proofs of the packet result, descriptor validity before the first
metadata read and returned-view authority, and admission of the exact image.
[FreeHold packet pilot replay](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#freehold-packet-pilot-replay) · [Foreign entry](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/language/first-release.md#foreign-entry) · [Deployed claims](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/assurance/compiler-route-contract.md#evidence-for-each-deployed-claim)

The copy-service comparison still needs the qualified installed baseline and its
frozen target envelopes, including per-case cycles and installed per-class storage
peaks. [Packet validator](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25ba) · [Copy-service trial](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25bb)

`Q25dd` starts with an accepted source interpretation, the target contract and
reviewed replacement duties. The direct backend still needs the admitted
canonical semantics, concrete resource laws and final-byte preservation before
it can replace the contained route. `Q25dk` additionally needs a qualified
native compiler definition and an offline rebuild of its declared closure.
[Native compiler contract](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#native-verified-compiler-and-self-hosting) · [FreeHold producer dependencies](../../../PLAN.md#sequencing)

## 7. Resident route decision

Proceed with Route A for resident distribution. HoldFast's `Q25dd`–`Q25dj` own
native emission, final-byte preservation and the distributable runtime closure.
`Q25dk` owns the verified bootstrap. The Stage 0 IR trial provides local
proof and refusal evidence. `Q25dd` starts when the source interpretation,
target contract and replacement duties are accepted. M1.10 qualifies the
resident closure after M8a. The contained CHERI-CompCert/Sail route supports
the first-slice and copy-service evaluations during that work.
[Native backend plan](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25dd) · [FreeHold sequencing](../../../PLAN.md#sequencing)

### FreeHold inputs for native IR review

For each first-slice call in the packet qualification, compare the erased
validator and the portable compiler-backed Sail trace against the same
ordered byte operations. Check offsets, values and repetitions within the
arena. Framing refusal must leave it untouched. After framing, the validator
must scrub eight destination bytes before reading the header, read the selected
payload for the checksum and copy the header and payload only on success.
Reject a missing scrub, reordered or duplicate access, incorrect byte or stale
trace even when the final bytes and address sets agree. Bind the per-call
observations to the native execution receipt and check them again with
`holdfast-pin readiness --portable-bundle`. Limit the comparison to the
development harness and keep deployed memory refinement open.

The FreeHold review of the two erased client exports requires
`run.py holdfast-pin native-ir` to check every span derivation, spill and
write, including those in branches outside the bounded execution cases.
A slice inherits its parent's write authority. A read-only view or shared
borrow removes it. The reader must reject a write or mutable reborrow through
either, an out-of-scope slot, a mismatched spill, missing loan-restoration
declarations and a pending loan on a failure exit. The
[focused controls](../../../tools/tests/test_holdfast_native_ir.py) exercise
these refusals. The retained record must account for the checked sites against
the client inventories. This review covers the emitted structure. Proving
the declarations true for concrete memory remains with Q25dd.

Both clients supply schema 1 and schema 2 exports.
The schema 2 file digests cover the indented
JSON that HoldFast supplies in its review bundle. The
[schema 2 exporter](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#stage-0-client-exports)
preserves the packet instructions. The copy-service export supplies
typed literals at the uses of module constants, constructor names, payload
slots and executable arms. The receipt binds both clients and the frozen
caller to the Q25ba source closure, scalar profile, model configuration
and purecap ABI. The [pilot index](../../../tools/vos/holdfast_pilot.py#verify)
binds both schema 2 exports, the copy-service proof report and the projected
Rocq input by digest. The native replay reads those exact four files from
the prepared pilot.

FreeHold runs `check-native-ir` with `--packet`, `--payload` and `--service`.
The packet and service checks each export the exact frame proof unit with
`--frames-output`. FreeHold checks its digest against the producer report.
The [reader](../../../tools/vos/holdfast_native_ir.py) matches the source,
erased program and projected Rocq digests, theorem names, empty assumption
lists and development scope. The reports retain those identities.
Checking the raw projections requires the native work directory.

The [schema 2 projection](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#stage-0-projection)
decodes the canonical erased bytes in Rocq and compares the interpreted
functions with the emitted terms. The [erasure reader](../../../tools/vos/holdfast_native_ir.py#_guarded_frame_input)
matches the embedded annotated program to the prepared export. It derives
the ordered invariant and termination annotations from the source spans
and checks them against both the export and the erasure theorem.
FreeHold compares the embedded erased program to the interpreter input
and each certified frame maximum to the independent call graph.
The host supplies the canonical encoding. Source typing, general erasure
correctness and correspondence to installed code remain open.

The [optimizer comparison](../../../tools/vos/holdfast_native_opt.py#verify)
binds each annotated export and its erased projection to the optimizer's
proof subjects. It checks the order of checksum reads and the reduction
in simultaneous frames for `ViewValid`. The
[call-site check](../../../tools/vos/holdfast_native_opt.py#observe)
matches every `SlotIndex` argument to the source, including the produced
and consumed ring cursors. With a mask of 63 the index fits the ring.
With a mask of 127, input 64 reaches the fallback and the guard and
call must remain. The proof requires sufficient evaluation depth for
both programs. The [reuse check](../../../tools/vos/holdfast_native_service.py#mask_reuse)
uses the projected calls to identify the changed provider and every
caller that inlined it. It checks the decision for each service function.
In the [package fixture](../../../tools/vos/holdfast_native_opt.py#_package_reuse)
the public signature stays fixed while a provider behind a forwarding
wrapper changes. With `TwoPass`, relinking the old caller preserves its
copied result for input 65. Rebuilding changes it. With `OpaqueCall` the
linked call reaches the new provider and agrees with the rebuilt caller.

The [allocation reader](../../../tools/vos/holdfast_native_resources.py#verify)
checks the placement of scalar and capability slots. It derives each
frame's local spill space from the certified slot bounds and follows
the heaviest active call chain before and after inlining. For each
register assignment it charges both overflow and live caller saves.
The [caller-save comparison](../../../tools/vos/holdfast_native_resources.py#_caller_saves)
assembles the save, restore and clearing instructions from the local
dialect table. It checks the register and spill offset in every word
and the prefix needed by each function under each assignment.
The [register reader](../../../tools/vos/holdfast_native_registers.py#verify)
collects register operands in each projected function and its helpers.
It checks both the original span and the span after exchanging the copy
loop temporaries with lower registers.
The [packet work calculation](../../../tools/vos/holdfast_native_resources.py#_packet_visits)
counts framed statements, loop tests and joins at both capacities.
The [work counter](../../../tools/vos/holdfast_native_work.py#verify_routes)
visits the parsed terms of both clients before and after optimization.
It sums sequential work, charges each bounded loop and expands static calls.
It maximizes statement visits and transfer words independently because
different branches can dominate. Both register assignments must agree
with the encoded saves, restores and clears. The counter accounts for
inlining, removing no-ops and resolving tests on masked values.
Offline checks bind the counts to the reviewed certificate
and reconstruct the staged prefix loop. Physical stack
consumption and target latency still require target measurements.

The [authority proof](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#stage-0-authority-and-byte-histories)
assumes an inventory of entering roots and initialized bytes. The
[helper checks](../../../tools/vos/holdfast_native_history.py#exercise)
compare each read with the latest write and check the destination and
surrounding bytes after both returns and traps. A short `WritePacket8`
can write a prefix before trapping. The erased `CopyStagedPrefix` helper
checks both slices first. Its short-buffer result applies to that helper.
The [late refusals](../../../tools/vos/holdfast_native_history.py#guard_controls)
deny an access in each helper by changing the caller's loan or the
physical base. The reader requires the exact access prefix, its complete
effect on the private arena and no field writes.
The service projection folds slices into parent accesses and relies on
the declared extents.

The [packet proof](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#stage-0-packet-validator)
executes the validator and helpers on tagged spans whose cursors start
at their bases. It relates the result and destination bytes to the
authored core given the canonical erased steps and matching packet bytes.
It checks packet preservation, the frame outside the work area and the
returned read-only view. The
[payload proof](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#stage-0-staged-payloads)
pairs the `Submit` copy with the `Take` helper call at the same offset
and count. When the ranges fit and staging is disjoint from both client
ranges, every byte in the destination prefix matches the original
source. A short stage on submission or short destination on retrieval
traps before any write in that transfer.

The [service proof](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#stage-0-service-control-flow)
follows the request scan, generation changes, guards and queue updates
through successful and refused calls. Its round trip uses slot zero and
allows the source to change after submission. It assumes represented spans
with cursors at their bases, the required rights and separation, a free
tail for insertion and an accepted head without readers for removal.
The [projection reader](../../../tools/vos/holdfast_native_service.py#verify_projection)
checks the embedded slot definitions and the dispatch target and result
register of each function. The [frame reader](../../../tools/vos/holdfast_native_service.py#verify_frames)
checks reachability and call multiplicities against the executed program.
The [service history proof](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/README.md#stage-0-client-exports)
covers successive operations on represented rings. FreeHold compares
the extracted evaluator's case and ordered access digests against its
independent executions for the frozen caller and the refusal controls.

The [slot replay](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/extensions/unified-source-contract.md#stage-0-copy-service-slots)
projects the slot transitions, ring arithmetic, scalar limits, little-endian
word helpers and the reclamation guard in `Take` into the Stage 0
evaluator. FreeHold checks the source, erased module and projection digests,
the theorem inventory and the empty assumption list. The
[independent interpreter checks](../../../tools/vos/holdfast_native_slots.py#exercise)
require the two ordered stores in the first and last metadata records.
Truncating either record by one byte must fail before either store, even
though both written bytes would fit. The `Take` fragment must read the
reader count and state in order, refuse reclamation for every nonzero
count and refuse an unreadable view before touching memory.

Between the payload transfer and cursor update, `Submit` publishes the request
ID, operation and length, then the accepted state and zero readers. `Take`
clears the words and sets the free state with zero readers. The reader checks
that transition temporaries cannot overwrite the metadata offset. It compares
ordered writes and word readbacks at both ends of the array, including the
preservation of padding and neighboring records. Short or unauthorized word
access must fail before any byte access. The initial view remains a
premise. The trial leaves general schema 2
refinement and installed memory behavior open.

The authored guarded quantifiers at `7281618` changed the packet IR digest
from `3969cf3`. The copy-service digest and both client inventories matched.
[Replay at `7281618`](../retained-evidence/holdfast-native-ir-7281618-20261205/manifest.json), SHA256 `61db18d1f4b55df817506c7ca8cb96b5b0eddaec81ed7891ad4336f19ff8a632`.

`run.py holdfast-pin native-ir` verifies the schema 1 qualification and
independently reads both generations of IR. The schema 1 report covers
the abstract evaluator's zero-axiom theorems and producer refusals.
For schema 2 the reader recomputes the operation census before and after
proof erasure and checks both erased modules byte for byte. It reconstructs
the unsigned constant declarations from the source bytes, checks the type,
value and span of each use, and checks constructor tests and arm patterns
against the same source. It verifies the conversion binding's index, name
and width and the wildcard and zero return on error. After projecting these
changes back to the earlier representation, it compares each function with
the schema 1 export.
The reader resolves both packet calls and all 48 copy-service calls to their
declared functions at the expected arity. It checks the 3 packet and 21
copy-service borrowed arguments against formal modes and named caller slots.
It binds all 18 packet and 61 copy-service parameter slots to the frame and
checks the slot name, index and representation for assignments and spills.
The retained per-function call counts and argument modes agree with the
callee signatures and the operation census. The raw reader resolves an acyclic
call graph and checks the finite-range loop structure of both packet loops and
the copy-service loop, including their iterator slots and declared bound shapes.
The raw IR stays in native build storage.
[Independent reader](../../../tools/vos/holdfast_native_ir.py) ·
[External HoldFast containment](../../../THIRD-PARTY.md#used-by-the-build-not-conveyed) ·
[Q25dd Stage 0 replay at `5827a8a`](../retained-evidence/holdfast-native-ir-5827a8a-20261231/manifest.json), SHA256 `6de46adb56ccc1669fd44e138bacf0cba14ca835ae715c4b39d912f39a16429e`.
[Prior Q25dd Stage 0 replay at `76297bf`](../retained-evidence/holdfast-native-ir-76297bf-20261230/manifest.json), SHA256 `6599f4458585383926d269e5dc3ee0aacb2bb6ca6a3ca28eaec47967d78aa0f3`.
[Prior Q25dd Stage 0 replay at `fd5e173`](../retained-evidence/holdfast-native-ir-fd5e173-20261229/manifest.json), SHA256 `3874883e32e4331e72b677109d974778315d0d67b4aa832065ba19f914217f7a`.
[Prior Q25dd Stage 0 replay at `64253b0`](../retained-evidence/holdfast-native-ir-64253b0-20261229/manifest.json), SHA256 `f97ac55e2ed2785f20d1f9989f605d54a676283a0bc6820501d96a5a1de646c1`.

Offline readiness checks the observations against the active Q25ba handoff
and reviewed target identities. Stale revisions, changed target inputs,
inventory omissions and premature acceptance claims refuse even with
recomputed manifest hashes. The selected execution report binds the
packet comparisons, copy cases, frame bounds and constructor coverage to
the checked observations. Rechecking the terms requires the paired exports
and original sources in the native work directory.
Use `run.py holdfast-pin native-ir --ir-dir <guest-directory>` with the existing
exports or `--holdfast <checkout>` to generate them. Both modes run the
[bounded interpreter](../../../tools/vos/holdfast_native_execution.py)
on the erased IR after matching the raw digests and structural observations.

The raw reader traces the authority of every derived span in
both clients. In `Submit`, for example, the staging slice inherits write
authority and the source slice remains read-only. The reader checks the
copy destination on all paths, including untaken branches.
Offline readiness compares the recorded coverage with the operation census
and counts derived spans from the capability slots left after binding the
parameters. It requires the original exports to repeat the authority checks.

The interpreted packet validator matched every first-slice call
in the [retained Sail qualification](../retained-evidence/holdfast-q25ba-5827a8a-20261231/manifest.json), SHA256 `667468fd127df28d3cdf9ee48714342a8bfc20c4fca0f93ad642268622c3ad21`.
[Prior Sail qualification at `76297bf`](../retained-evidence/holdfast-q25ba-76297bf-20261230/manifest.json), SHA256 `a4e023238d54dade8f7a540f6185dd7529f9a1d341b922b53029e461abeabfe3`.
[Prior Sail qualification at `fd5e173`](../retained-evidence/holdfast-q25ba-fd5e173-20261229/manifest.json), SHA256 `709606dd6ca11a4832b96036420bbc722b4e0d0c9ace9c7dfcd9bf38ac5c577e`.
[Prior Sail qualification at `64253b0`](../retained-evidence/holdfast-q25ba-64253b0-20261229/manifest.json), SHA256 `c647249c342c9eece1dc4ed2621b6cf5172e5a5c889e8a9c7fc43b1b0e5ba729`.
[Prior Sail qualification at `b8b4875`](../retained-evidence/holdfast-q25ba-b8b4875-20261229/manifest.json), SHA256 `d5eecf018cd069824b3eb00e72577bd5bf1cfbb2bf23e08abc660058b2621403`.
[Prior Sail qualification at `36bfa91`](../retained-evidence/holdfast-q25ba-36bfa91-20261227/manifest.json), SHA256 `18f4f864d815bb4fcc35e49d5b0f6abc9747c37d280bbb5b9b2bd0978b6af25b`.
The comparison covers the result, copied length, returned descriptor, packet and
destination bytes, and the ordered arena reads and writes. It
detects the redirected empty and full views and the writable partial view.

The [portable trace reader](../../../tools/vos/holdfast_packet_memory.py)
checks the Sail instructions against the first-slice ELF and the call and
return boundaries against the recorded observations. Every arena access
matches the interpreter in direction, offset and byte value. The reader
checks descriptor loads and fresh writes of each result field against
the entry scenarios. On success the validator sets the writable bit
and clears it before return. The caller must keep the result private
during that interval. The scrub precedes the header reads. The reader
locates the checksum helper in the ELF and checks when the validator
calls it, both tagged arguments, the two lengths and the byte returned
through the saved link. It recomputes that byte even for a packet that
fails the checksum test.
On success the payload is read once for the
checksum and again for the copy. The interpreter expands the disjoint
prefix copy into forward read and write pairs. Offline readiness derives
the expected sequence from the call inputs and checks the retained record.
Repeating the instruction comparison requires the portable bundle.
The result covers the development harness. Deployed memory refinement
remains open.

The [successive packet trial](../../../tools/vos/holdfast_stream.py#exercise)
uses one arena for a sequence of calls to the erased validator. The
caller closes each payload view before reusing the destination, even
when the payload is empty. The frame generator predicts each byte access
and the next input cursor. Appending an incomplete header must preserve
the earlier results and accesses. A refused frame leaves the cursor at
its first byte. The offline comparison rebuilds these histories from
the frame inputs. This trial assumes the caller enforces the loan.

The interpreter checks ring occupancy for every byte cursor pair, every
slot-state byte, generation changes, unknown operation codes, little-endian
reads and staged prefix copies through the last full slot. It checks the
early generation and empty-queue refusals before metadata access.
For `Submit` and `Take`, missing, read-only and write-only metadata rights
each cause refusal without a backing access or ring store. With both
rights, metadata one byte short also refuses without these effects.
The [service trial](../../../tools/vos/holdfast_native_copy.py#service_checks)
checks live request membership at each queue distance and across all slot
states. It crosses cursor wrap with a full payload, overwrites the caller's
source before retrieval and checks the destination and every arena access.
A reader or a short destination blocks retrieval.
The [interleaved caller](../../../tools/vos/holdfast_native_copy.py#_interleaved)
retains independent FIFO snapshots. It refills a partially drained ring
with the retired IDs in reverse order and new payloads. It rejects reuse of
live IDs, stale generations and retrieval of the old bytes.
The [authority cases](../../../tools/vos/holdfast_native_copy.py#_authority)
check the access prefix and unchanged state on permission, overlap and
length refusals. A short destination still allows the state and length
reads needed to decide the refusal.
Additional packet cases exercise adjacent and overlapping spans in both
orders, truncation, guard precedence, scrubbing and suffix preservation.

The static call graph bounds simultaneous frames and slots at 2 and 13 for
`PrepareAndValidatePacket`, 4 and 51 for `Submit`, and 3 and 32 for `Take`.
These are IR bounds. Physical stack bytes depend on the emitted calling
convention, spills and frame layout.
[Q25dd bounded execution at `5827a8a`](../retained-evidence/holdfast-native-execution-5827a8a-20261231/manifest.json), SHA256 `5480d897817abb119816116d8dd3e3c65942ff7b64adf35cfe91994668ac8bfc`.
[Prior Q25dd bounded execution at `76297bf`](../retained-evidence/holdfast-native-execution-76297bf-20261230/manifest.json), SHA256 `922ffb344622906fcb4e277c9ffce403e54be8d24639f2422709852f4c92bece`.
[Prior Q25dd bounded execution at `fd5e173`](../retained-evidence/holdfast-native-execution-fd5e173-20261229/manifest.json), SHA256 `e9bbe0ee0b7412416047d2d0e7d480aea8eb7ba584a5f8fa470aa1729d1b68bf`.
[Prior Q25dd bounded execution at `64253b0`](../retained-evidence/holdfast-native-execution-64253b0-20261229/manifest.json), SHA256 `a911ca6553e07ad2fc6a9872c78fc1b8c51bda3d319efae2a8bc55ee213660ad`.

The [native IR regression tests](../../../tools/tests/test_holdfast_native_ir.py#_execution_receipts)
use earlier packet, IR and execution records to check the coverage required
by each receipt version. The [pin](../../../tools/holdfast-pin.json) binds
the historical packet manifests.

[Prior Stage 0 replay at `36bfa91`](../retained-evidence/holdfast-native-ir-36bfa91-20261227/manifest.json), SHA256 `b481c2724d5c4ad625f29c952683b839f6a1008154b1cf1f005cc4f713fd5a7f`.
[Prior bounded execution at `36bfa91`](../retained-evidence/holdfast-native-execution-36bfa91-20261227/manifest.json), SHA256 `60667823abcb06ae2e0c25d51846258e51ffd7ea20043b4dc98f7d076d1caea0`.
[Prior Stage 0 replay at `a7980fc`](../retained-evidence/holdfast-native-ir-a7980fc-20261214/manifest.json), SHA256 `e32af318b59f20300b5a7a6b1226448bdb937f823964c44b4abfc98b9b4494f6`.
[Prior Stage 0 replay at `0e19e94`](../retained-evidence/holdfast-native-ir-0e19e94-20261214/manifest.json), SHA256 `db0c5d46b69927621320ec0a703bdc498b3ae54f78f13abe0a36bb24557b8307`.
[Prior Stage 0 replay at `33a470e`](../retained-evidence/holdfast-native-ir-33a470e-20261213/manifest.json), SHA256 `4ebb257fa596cd47e547851ef5bcba5701b45cbe10decd62a5b2548ede442bb9`.
[Prior Stage 0 replay at `6bd3175`](../retained-evidence/holdfast-native-ir-6bd3175-20261213/manifest.json), SHA256 `32550c01388420b32cae91b4d64e5a4475928ef69c81c044278f5077010f7c05`.
[Prior replay at `ad7cbdb`](../retained-evidence/holdfast-native-ir-ad7cbdb-20261212/manifest.json), SHA256 `4926124d292e096e237929dc6da9ece7f65c2aad4f1856aa16b0911ae2c01733`.
[Prior bounded execution at `a7980fc`](../retained-evidence/holdfast-native-execution-a7980fc-20261214/manifest.json), SHA256 `7a48923f68288764fd7d73f05230a5605fb1ea66b35324d183685400099a81ae`.
[Prior bounded execution at `0e19e94`](../retained-evidence/holdfast-native-execution-0e19e94-20261214/manifest.json), SHA256 `2500f031b74ddd29d3b452f996c793f600e653591b319823f56ade15ae9bd95f`.
[Prior bounded execution at `33a470e`](../retained-evidence/holdfast-native-execution-33a470e-20261213/manifest.json), SHA256 `8900ce0abe9132211688cddac25fea8b6c8300aa4d7bdfb62425a1f336fd3129`.
[Prior bounded execution at `6bd3175`](../retained-evidence/holdfast-native-execution-6bd3175-20261213/manifest.json), SHA256 `935b581e873815bdf6fab08248e4fe64678f4821910c2d7196a31be340a8cfae`.
[Prior bounded execution at `ad7cbdb`](../retained-evidence/holdfast-native-execution-ad7cbdb-20261212/manifest.json), SHA256 `3e0af8ccc1f3b31b2fedf8827e329cc8236ac8cb22b0f0fbe503d6a5f573ebd7`.

The [copy-service comparison](../../../tools/vos/holdfast_native_copy.py#copy_trial)
executes `Submit` and `Take` through their returns. It follows the
[frozen caller](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/tests/fixtures/q25bb-copy-client.c)
through source mutation after submission, generation changes, full queues,
FIFO drain across cursor wrap and the payload limit of each operation.
Additional cases refuse a duplicate request across wrap and a take with a
live reader, then check that both pending requests can still be taken.
The comparison checks verdicts, output parameters, ring fields, final arena
bytes and each ordered arena read and write. That includes the live request
scan, repeated state and length checks and accesses before refusal. Offline
readiness reconstructs the expected trace digests from the same inputs.
Separate cases exercise every slot-state pair with and without readers,
byte extraction and integer narrowing. These checks cover the serialized
core. General termination and source and machine correspondence remain open.

Rocq checks the projected frame slots, calls and dispatch table for both
clients against the erased programs. The isolated staged payload round
trip still assumes the Python projection. Q25dd needs general schema 2
termination and refinement and a checked mapping from logical addresses
to the target.
The evaluator addresses memory through a `nat -> N` map and calls by a static
function index. Its target interpretation must relate the abstract capability
fields, slots and loans to live object bounds, rights, initialized bytes and
granule-indexed tags. A protected call also needs the composition-bound import
sentry, the `cjalr cra, c5, 0` link, tag-preserving argument and stack transfers,
declared capability grants, and the protected backward return.
[Stage 0 evaluator](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/tools/rocq/native_stage0_ir.v) ·
[Canonical tag and memory bindings](../../assurance/sail-memory-bindings.md#bound-and-remaining-acceptance) ·
[Purecap calls and returns](../contracts/purecap-abi.md#4-calls-and-returns)

The native IR's scalar target is the frozen instruction profile and the
composition's purecap ABI. The Q25dh input review joins Q35p's live memory
and tag bindings and Q35b's canonical term on the same qualified support.
Instruction selection and linkage then need proofs over that term. Q25di joins
contextual, leakage and cost preservation to admission and source correspondence
for the exact bytes. [Q25dh target work](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/PLAN.md#q25dh) ·
[Instruction profile](../../hardware/isa-profile.md) ·
[Final-byte correspondence](../../spec.md#r-05-026)

For the resident closure, Q25dj and Q25dk establish the distributable producer
and reviewed self-build chain. M1.10 joins that chain to the on-device TAL and
CIC verdicts and the measured bootstrap root. A proposal to move production
consumers to that chain must identify the decoder synthesis through Clight,
TCB compilation, shared certifying Rust backend and checker bootstrap duties
it takes over. Each moved duty needs a register decision and checked evidence
at its existing endpoint. [Resident qualification](#5-evidence-required-for-on-device-offline-self-build) ·
[Decoder synthesis](../../spec.md#r-05-043) · [TCB compiler](../../spec.md#r-05-001) ·
[Checker bootstrap](../../spec.md#r-06-014) ·
[Required compiler duties](../../spec.md#r-18-014) ·
[Replacement review](https://github.com/symbiogenesis/HoldFast/blob/d1c0ddacc2057ce7b7300ac8ae6684fb57e77412/docs/assurance/compiler-route-contract.md#conditional-amendment-and-reviewer-requirements)
