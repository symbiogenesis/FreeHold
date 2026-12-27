# Compiler, extraction, checker and ownership proof precedents

This inventory records upstream proof artifacts and their local qualification boundaries. The entries identify the inspected editions and distinguish a theorem in its original semantics, a reusable proof component and a promising project whose required theorem is absent. No entry discharges a FreeHold requirement merely by association.

The integration baseline is the [project plan](../../../PLAN.md): M1.1/M1.1a/M1.1b and M1.2a are completed compiler investigations, M1.6 is the completed lowering investigation, M6.1a supplies the supervision-tree reference, and M6.2a supplies the admission-path statement artifact. The corresponding target refinements and hardening proofs remain separate work. [AdmissionPath.v](../../../proofs/AdmissionPath.v) expressly distinguishes its closed statement artifacts from an implemented, verified checker; [VerifiedExit.v](../../../tools/bedrock2-lowering/VerifiedExit.v) expressly distinguishes its RV32I measurement from the descriptor derivation over 64-bit words. Those distinctions apply to completed work throughout this inventory.

Source inspection, upstream publications and license inspection support the assessments below. The [isolated Rocq trials](rocq-trials.md) identify the exact modules rebuilt and the scope of their assumption checks. Before importing any result into the standalone gate at the [current prover lock](../../../tools/opam/rocq.lock), instantiate its actual premises, establish its relation to the frozen Sail semantics, and run the project's assumption audit under R-05-164. A theorem with a parameterized premise is not automatically an axiom-free proof of that premise. The [third-party ledger](../../../THIRD-PARTY.md) owns the repository's existing containment and incorporation decisions.

## Compiler correctness and resource planning

### CompCert: semantic preservation and allocation validation

**Authority and artifact.** Xavier Leroy and the CompCert contributors; [the official project](https://compcert.org/) and [source release v3.18](https://github.com/AbsInt/CompCert/tree/14d616046360a0b2611ebdfc2f98368af402e1f7). The Rocq declarations `transf_c_program_correct` and `separate_transf_c_program_correct` are in [driver/Compiler.v](https://github.com/AbsInt/CompCert/blob/v3.18/driver/Compiler.v). Register allocation has its own `transf_program_correct` in [backend/Allocproof.v](https://github.com/AbsInt/CompCert/blob/v3.18/backend/Allocproof.v), over the transformation specified in `backend/Allocation.v`.

**Use and limits.** This is a mature reference for CJ-COMPCERT, R-05-023, R-18-014, M1.2 and the hardening program. Allocation validation is useful prior art for R-08-014 and [MemoryPlan.v](../../../proofs/MemoryPlan.v): an untrusted producer proposes a resource assignment and a proved validator checks the semantic obligations. Its register and spill-slot simulation does not establish whole-program weighted offline placement, peak-liveness optimality, capability representability, initialization, erasure or reuse-barrier safety. It also does not give CHERI robust preservation or binary constant time. The project already installs CompCert 3.18 in its separate oracle switch, not its standalone proof gate.

**License and disposition.** The actual [v3.18 LICENSE](https://github.com/AbsInt/CompCert/blob/v3.18/LICENSE) places these backend and driver proofs under the INRIA Non-Commercial License Agreement; they are outside the listed LGPL dual-licensed subset. The grant limits use to education, research and evaluation and carries publication credit and same-terms redistribution conditions. Preserve M1.1a's contained route. No source copied.

**Related academic lead.** Sandrine Blazy, Benoît Robillard and Andrew W. Appel, *Formal Verification of Coalescing Graph-Coloring Register Allocation*, ESOP 2010, [author's publication record](https://www.cs.princeton.edu/~appel/papers/). This is a mechanized total-correctness precedent for iterated register coalescing, not a weighted-storage optimality theorem. Its historical standalone source edition and license are not established by the current CompCert license reading, so it is not an import candidate yet.

### SECOMP: robust preservation components with an unfinished join

**Authority and artifact.** Jérémy Thibault, Roberto Blanco, Dongjae Lee, Sven Argo, Arthur Azevedo de Amorim, Aïna Linn Georges, Cătălin Hrițcu and Andrew Tolmach, *SECOMP: Formally Secure Compilation of Compartmentalized C Programs*, CCS 2024; [paper](https://arxiv.org/abs/2401.16277), [archived artifact](https://zenodo.org/records/14537282). The existing project pin is `cbef9c33`; [security/RSC.v](https://github.com/secure-compilation/SECOMP/blob/cbef9c33/security/RSC.v) contains `RSC`, and [security/Blame.v](https://github.com/secure-compilation/SECOMP/blob/cbef9c33/security/Blame.v) contains the blame development. The [upstream README](https://github.com/secure-compilation/SECOMP) identifies `does_prefix_star`, `blame_program`, recomposition and back-translation evidence, with branch-specific build instructions.

**Use and limits.** The closest language-family reference for CJ-SECOMP, R-05-024, R-18-014 and the compiler hardening work. `RSC.v` at the pin assumes back-translation, recomposition, forward/backward correctness and blame through explicit axioms and leaves auxiliary lemmas admitted. Read 2026-09-30: no `ccs-main` commit since February 2024 builds `RSC.v` ([SECOMP#20](https://github.com/secure-compilation/SECOMP/pull/20)), and with its build repaired its axioms lack premises the steps' own theorems carry, so `False` follows from them and its `Qed` establishes no theorem ([SECOMP#21](https://github.com/secure-compilation/SECOMP/issues/21)). The back-translation proof on `ccs-backtranslation`, a CompCert 3.12 base, rests on the admitted lemma `step_fix_fix`, which is false, so `False` follows from that proof's assumptions as well ([SECOMP#26](https://github.com/secure-compilation/SECOMP/issues/26)). F-520 records both, and [U-25](../unassigned-proof-map.md#7-the-next-slices)'s clause-by-clause comparison with `RSC.v` refuses each axiom #21 shows inconsistent and takes nothing resting on `step_fix_fix` as a start-from. The upstream README also reports incomplete integration and remaining compiler-pass admits. A paper-level secure-compilation result and component proofs therefore do not amount to the closed integrated theorem this project needs. Dynamic compromise, its bounded-trace formulation, compartment semantics and the frozen purecap calling convention must be reconciled explicitly.

**License and disposition.** [LICENSE at the pin](https://github.com/secure-compilation/SECOMP/blob/cbef9c33/LICENSE) has the CompCert non-commercial grant and enumerated LGPL subset. The capability backend is outside that subset. This is reference evidence under the existing containment decision, not directly vendorable proof code. The current README names Rocq 9.1 but also retains older Coq commands; use the archived artifact's own toolchain for reproducing its claims.

### Trace-relating secure compilation and composition

**Reading dated 2026-09-15. Authority and artifact.** Carmine Abate, Roberto Blanco, Stefan Ciobaca, Adrien Durier, Deepak Garg, Catalin Hritcu, Marco Patrignani, Eric Tanter and Jeremy Thibault, [*Trace-Relating Compiler Correctness and Secure Compilation*](https://arxiv.org/abs/1907.05320), ESOP 2020, and the [extended TOPLAS account](https://doi.org/10.1145/3460860). Their framework relates distinct source and target trace spaces and derives preservation criteria, including secure compilation against linked adversarial code. The [Coq development](https://github.com/secure-compilation/different_traces) contains the trace, hyperproperty and robust-preservation criteria; `Composition.v` studies conjunction of trace relations and property mappings. It is not a FreeHold tower theorem.

**Use and limits.** These results rule out treating different observation vocabularies as an absence of compositional theory. They guide R-05-161 and R-17-064's explicit transport obligations, with U-25 supplying the local robust-compilation criterion after U-01 fixes the policy. For each seam, instantiate observations, context quantifiers, release policy and progress sensitivity, state the property class preserved, then prove the adjacent relation fits. A relation that erases a target timing leak can make a functional refinement true without establishing the desired non-interference. Include that refuted transport and a context/release mismatch in the local statement evidence. Physical channel coverage is still a modeling judgment; the paper does not certify that the chosen trace alphabet includes everything an attacker can observe.

**License and disposition.** Method reference and unqualified source lead. The repository advertises Apache-2.0 and Coq 8.8/8.9 with MathComp 1.8/1.9. No immutable source edition, incorporation-time license reading or native replay is established here. The inspected `Composition.v` includes an explicit propositional-extensionality axiom and imports classical/extensionality infrastructure; a closed theorem's actual dependencies require an instantiated native audit, not an inference from its imports. No upstream source or assumptions are incorporated.

### RustCompCert: a Rust front end over CompCertO, on CompCert's terms

**Authority and artifact.** Jinhua Wu, Yuting Wang, Liukun Yu and Linglong Meng, *RustCompCert: A Verified and Verifying Compiler for a Sequential Subset of Rust*, [arXiv:2602.07455](https://arxiv.org/abs/2602.07455) of 7 February 2026, whose comments field reads "Submitted to Rust Verify 2026" and for which no acceptance is established. The development is a branch of a CompCert fork, [rust-verified-compiler](https://github.com/SJTU-PLV/CompCert/tree/rust-verified-compiler), carrying `rustfrontend/`, `rustparser/` and `rustexamples/`.

**Use and limits.** The shape is a Rust front end (Rustsurface, Rustlight, RustIR) layered on CompCertO that lowers into Clight and reuses the CompCert backend; it does not compile Rust to CompCert, and that distinction is what makes it a comparator for R-18-015's front-end-over-MIR shape rather than for a target refinement. Two claims are aimed at and neither is finished: semantics preservation from the subset down to assembly, and memory safety delivered by a Polonius-style borrow-checking pass treated as verifying compilation. The paper is self-described ongoing work with no end-to-end theorem claimed complete, no artifact evaluation and no peer review. Scope is a sequential subset: no concurrency, no `unsafe`, no trait or generic machinery beyond the subset, and nothing in CompCert's own trusted base is displaced.

**License and disposition.** The fork inherits CompCert's own [LICENSE](https://github.com/SJTU-PLV/CompCert/blob/rust-verified-compiler/LICENSE): the INRIA Non-Commercial License Agreement, with the same enumerated dual-licensed subset, LGPL flocq and MenhirLib trees and BSD runtime that the CompCert record above states, so the consequences recorded there apply to this branch unchanged and are not lifted by its being a research fork. Unqualified lead: a preprint whose theorem is unfinished and whose terms are non-commercial.

### CHERIoT Rust: selected functional capability-aware compiler baseline

**Source review on 2026-12-24.** The selected [CHERIoT Rust beta](https://github.com/CHERIoT-Platform/cheri-rust/tree/671b8a3afa699893b0c69490b29f932a5d604b44) is an experimental fork of [rustc 1.101.0](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/src/version). Its [README](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/README.md) reports builds of CHERIoT programs, `compiler-builtins`, `core` and `alloc`, with `codegen-llvm` and `coretests` campaigns. The [target](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/compiler/rustc_target/src/spec/targets/riscv32cheriot_unknown_cheriotrtos.rs) uses RV32E, 32-bit addresses and 64-bit capability pointers in address space 200.

The [nested LLVM gitlink](https://github.com/CHERIoT-Platform/cheri-rust/tree/671b8a3afa699893b0c69490b29f932a5d604b44/src) selects [CHERIoT LLVM](https://github.com/CHERIoT-Platform/llvm-project/tree/fd016fee6eb60898d6dc27adbb18333104eb27ac). The [submodule declarations](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/.gitmodules) also include `src/tpde`. This experimental backend [defaults to disabled](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/src/bootstrap/src/core/config/config.rs) and the [CHERIoT bootstrap](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/cheri/gen_bootstrap.py) leaves it disabled. The donor can build LLVM with Clang and LLD or use an existing LLVM installation. Qualifying the exact bootstrap and shipped dependencies remains open.

The [purecap calling convention](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/compiler/rustc_target/src/callconv/riscv/cheriot.rs) distinguishes address and pointer widths. For the C ABI it can pass appropriately aligned aggregates of up to two capability widths in capability registers. The Rust ABI has a separate path. The donor's [LLVM IR](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/tests/codegen-llvm/cheriot/purecap-abi.rs) and [assembly tests](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/tests/assembly-llvm/cheriot-purecap-abi.rs) check generated code. [Tag preservation](https://github.com/CHERIoT-Platform/cheri-rust/issues/271) and [Rust/Clang interoperability](https://github.com/CHERIoT-Platform/cheri-rust/issues/306) still need runtime tests. Separately, [constant-aggregate lowering](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/compiler/rustc_codegen_ssa/src/mir/rvalue.rs) still passes the field's storage size to `try_to_bits`. The [unequal-width failure report](https://github.com/CHERIoT-Platform/cheri-rust/issues/293) remains relevant to donor qualification.

**Selected use.** Use this source edition as the functional compiler adaptation baseline for R-18-014 and R-18-015's certifying Rust producer. Replace fresh construction of capability-aware rustc/LLVM representation, target plumbing and standard-library bring-up with reading, adapting and qualifying the fork's existing mechanisms. The displaced baseline and reopening conditions belong to [the architectural alternative](../../background/architectural-alternatives.md#functional-cheri-rust-compiler-starting-point). This selects implementation starting code; it supplies no certified backend, and neither M1.2's contained CompCert backend nor the selected safe-MIR proof front end changes.

| Work supplied by the donor | Remaining local work |
| --- | --- |
| Capability address-space and pointer-layout support in a working Rust fork | Adapt to the frozen RV64 capability representation, instruction profile and purecap ABI; reject the donor target's off-profile compressed, RV32E and CAS facilities. |
| Library bootstrap for `compiler-builtins`, `core` and `alloc`, plus compiler/library test infrastructure | Qualify the immutable bootstrap and dependency closure, build the local subset and run focused regressions; establish bounded allocation and exhaustion behavior for each retained library/runtime path. Compiling `alloc` establishes no local static-resource or memory-safety theorem. |
| Producing CHERIoT static libraries, experimental library/compartment calling conventions, and MMIO/shared-object attributes | Qualify and adapt the existing mechanisms to the frozen image/link path, purecap ABI, sentries and authority rules. The selected source already includes [calling-convention support](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/compiler/rustc_abi/src/extern_abi.rs) and [MMIO/shared-object lowering](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/compiler/rustc_codegen_llvm/src/consts.rs). The README still lists these features as planned. Their presence establishes no complete compartment implementation or local target qualification. |
| A functional code generator whose output can be inspected | Preserve safe-MIR temporal safety and typed control flow, relevance grades and erasure obligations; produce hints and replayable CHERI-TAL derivations; bind source, final bytes and the existing admission checker. LLVM remains an untrusted producer. |
| Existing host-side compiler construction | Establish R-13-027's resident purecap compiler/tool closure and resource bounds, and retain the required final-artifact and cost-annotation duties. |

**License and qualification.** The selected [COPYRIGHT](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/COPYRIGHT), [LICENSE-MIT](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/LICENSE-MIT) and [LICENSE-APACHE](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/LICENSE-APACHE) offer Apache-2.0 or MIT at the recipient's option, except where noted. `COPYRIGHT` assigns in-tree exceptions to the [selected REUSE metadata](https://github.com/CHERIoT-Platform/cheri-rust/blob/671b8a3afa699893b0c69490b29f932a5d604b44/REUSE.toml) and out-of-tree dependencies to Cargo metadata, with generated copyright manifests for binary distribution. REUSE assigns `Apache-2.0 WITH LLVM-exception AND (Apache-2.0 OR MIT)` to the LLVM-derived pointer-authentication SipHash tests. The nested [LLVM](https://github.com/CHERIoT-Platform/llvm-project/blob/fd016fee6eb60898d6dc27adbb18333104eb27ac/llvm/LICENSE.TXT), [Clang](https://github.com/CHERIoT-Platform/llvm-project/blob/fd016fee6eb60898d6dc27adbb18333104eb27ac/clang/LICENSE.TXT) and [LLD](https://github.com/CHERIoT-Platform/llvm-project/blob/fd016fee6eb60898d6dc27adbb18333104eb27ac/lld/LICENSE.TXT) license files include Apache-2.0 with LLVM exceptions, legacy Illinois/NCSA terms and provisions for separate third-party notices. Check the retained components and binary notices at incorporation. The [third-party ledger](../../../THIRD-PARTY.md) records the source selection and distribution decisions. This review covers source only. No compiler build, local target qualification, upstream source copy or proof acceptance is claimed. The compiler workstream remains outside the priced bring-up total.

### MIR extraction and C lowering

**2026-12-14.** Compare the Aeneas team's [Eurydice](https://github.com/AeneasVerif/eurydice/blob/83f90d2628626bb42f07da8a9aedc5eb495fce1a/README.md)
with the [Charon](https://github.com/AeneasVerif/charon/blob/f981ec142c425fd41aa6b1087112af0cb55c9409/README.md)
selected by its [root lock entry](https://github.com/AeneasVerif/eurydice/blob/83f90d2628626bb42f07da8a9aedc5eb495fce1a/flake.lock#L676).
Charon exports simplified MIR, types and source information. Eurydice
translates through KaRaMeL's typed representation to C. Its guarantee is
informal and requires termination without panic. The projects supply
[Apache-2.0](https://github.com/AeneasVerif/charon/blob/f981ec142c425fd41aa6b1087112af0cb55c9409/LICENSE.md)
for Charon and [MIT](https://github.com/AeneasVerif/eurydice/blob/83f90d2628626bb42f07da8a9aedc5eb495fce1a/LICENSE-MIT)
and [Apache-2.0](https://github.com/AeneasVerif/eurydice/blob/83f90d2628626bb42f07da8a9aedc5eb495fce1a/LICENSE-APACHE)
texts for Eurydice. Dependency and emitted runtime terms need separate review.

For R-18-015 follow a borrowed slice through rustc MIR, the export and the
generated bounds check. Compare address width and capability storage for the
slice, an aggregate containing a pointer and an integer control.
[Layout comparison](../../implementation/upstream-prs.md#upstream-57)

Use [short, exact and long slice conversions](../../implementation/upstream-prs.md#upstream-53)
to check length, independent owned storage, mutation through a borrowed view,
borrow end and the error or unwrap panic. For [shared control-flow tails](../../implementation/upstream-prs.md#upstream-52),
record the reconstruction mode and block count on a bounded chain of early
exits. Compare return values, write order and panic edges with the original
MIR. Treat panic cases as checks on the translation boundary. Reject missing
cases before reusing the exporter or a lowering rule.
The CHERIoT Rust baseline stays in place. The certifying producer still owes
safe-MIR correspondence, purecap lowering and final CHERI-TAL evidence.

### Cogent and Dargent: certified refinement through a declared data layout

**Authority and artifact.** Zilin Chen, Ambroise Lafont, Liam O'Connor, Gabriele Keller, Craig McLaughlin, Vincent Jackson and Christine Rizkallah, *Dargent: A Silver Bullet for Verified Data Layout Refinement*, PACMPL 7(POPL), Article 47, January 2023, DOI 10.1145/3571240; source at [au-ts/cogent](https://github.com/au-ts/cogent). Cogent's certifying compiler co-generates, per program, C code and Isabelle/HOL theorems establishing that the C refines a shallow Isabelle/HOL embedding of the source, combining language-level proofs with per-program translation validation into one top-level theorem. Dargent adds a declarative bit-level layout description language: the compiler emits the getters and setters realising a declared layout together with generated proofs that they respect it.

**Use and limits.** This is the closest published layout-refinement result to R-05-083's obligation, that field layouts are declared once in a register-description language and the shift/mask accessors are generated correct-by-construction and checked against that declaration; it is the same move made for record layouts instead of MMIO registers, and it is equally relevant to R-05-082's descriptor primitives and to [DescriptorCheck.v](../../../tools/bedrock2-lowering/DescriptorCheck.v). The Cogent compiler is not itself verified: each compilation carries its own certificate, so a compiler defect shows as a failed proof for that program rather than being ruled out. Isabelle/HOL, the C-to-Isabelle parser, AutoCorres and the C compiler are trusted, and C bit-field semantics sit outside AutoCorres and are simulated rather than modelled natively. The theorem is refinement only: functional correctness, security and termination of the source must be proved separately over the shallow embedding, hand-written foreign C such as allocators and drivers is outside the certificate, and there is no concurrency. The prover is Isabelle/HOL, so the method transfers and the proof terms do not.

**License and disposition.** There is no single repository licence, which an incorporation reading must not paper over: the tree ships [LICENSE_BSD2.txt](https://github.com/au-ts/cogent/blob/master/LICENSE_BSD2.txt) and [LICENSE_GPLv2.txt](https://github.com/au-ts/cogent/blob/master/LICENSE_GPLv2.txt) and decides per file by a tag header, the compiler sources carry the GPLv2 tag, and the POPL'23 artifact deposit is GPL-2.0-only. A tree that vendored the compiler would carry a copyleft obligation the BSD-2 file alone does not lift. Reference for the layout-refinement method; no source is an import candidate on these terms.

### Lean-MLIR: peephole rewriting proved once, per rewrite

**Authority and artifact.** Siddharth Bhat, Alex Keizer, Chris Hughes, Andrés Goens and Tobias Grosser, *Verifying Peephole Rewriting in SSA Compiler IRs*, ITP 2024, LIPIcs volume 309, Article 9, pages 9:1-9:20, [DOI 10.4230/LIPIcs.ITP.2024.9](https://doi.org/10.4230/LIPIcs.ITP.2024.9); this is a peer-reviewed publication and not an arXiv entry, and the ITP24 tag of [opencompl/lean-mlir](https://github.com/opencompl/lean-mlir) is its artifact. A core calculus for SSA-based intermediate representations, generic over the IR and covering the nested-region scoping MLIR uses, is mechanised in Lean, and `denote_rewritePeepholeAt` proves that applying an already-correct peephole rewrite at a program point preserves the program's denotational semantics.

**Use and limits.** A reference for the structure a rewriting argument takes in the lowering work of M1.6 and R-18-014: the framework proves the application discipline once, and each individual rewrite still needs its own proof, which is the division a local rewriting pass would inherit. Neither MLIR nor LLVM is verified. The semantics of the modelled dialects are the authors' own Lean formalization, nothing connects it to MLIR's C++ implementation or to LLVM's language reference, and an unmodelled dialect gets no guarantee. The upstream's `sorry`-free guarantee is scoped to core framework theorems and not to all code in the repository. The prover is Lean, so no proof term reaches the Rocq gate.

**License and disposition.** The actual [LICENSE](https://github.com/opencompl/lean-mlir/blob/main/LICENSE) is Apache-2.0 with an appended "License for Other Assets" section carving out the `/images` directory, and it names no copyright holder; the paper itself is CC BY 4.0 under LIPIcs. A blanket "Apache-2.0" description is not what the file says. Reference only.

### Pyrosome verified e-graphs: reflective equality saturation for modular compiler proofs

**Reading dated 2026-11-20. Authority and artifact.** Dustin Jamner, Tilek Askerbekov and Adam Chlipala, *Verified E-Graphs for Automating Compiler Verification*, POPL 2027 ([paper page](https://adam.chlipala.net/papers/EgraphsPOPL27/); details also in Dustin Jamner's [PhD dissertation](https://adam.chlipala.net/theses/dijamner.pdf) and Adam Chlipala's [blog account](https://stng.substack.com/p/automatic-checking-of-compiler-correctness)), building on Dustin Jamner, Gabriel Kammer, Ritam Nag and Adam Chlipala, *Pyrosome: Verified Compilation for Modular Metatheory*, OOPSLA 2025 ([paper page](https://adam.chlipala.net/papers/PyrosomeOOPSLA25/)). The inspected immutable edition is [`DIJamner/pyrosome` `POPL_artifact` at `6ef0b875b791493fbd64caf7b65bf835c9a85a62`](https://github.com/DIJamner/pyrosome/tree/6ef0b875b791493fbd64caf7b65bf835c9a85a62) (dated 2026-10-13; `flake.nix` and `README.md` validate against Rocq 9.1 and its Stdlib, with git submodules `mit-plv/coqutil` at `f595ddf0de48aae23862dc146928825db960c955` and `xavierleroy/canonical-binary-tries` at `60b616370ba29f527bf98b541c232da508492093`). The `master` commit `4f0052edce900eafbba9a23cab947fb3f57672a8` separately records `PolyCompilers` resource usage of roughly 800 s in e-graph/decider computation and VM checks and 6.4 GB peak memory inside `Derive exists_cc`. Inspected Gallina/Rocq components include the egglog-style semi-naive equality-saturation engine (`rebuild_sound` in `src/Utils/EGraph/Semantics.v`, `saturate_until_sound` in `src/Utils/EGraph/SemanticsSaturate.v`, `scheduled_saturate_until_sound` in `src/Pyrosome/Tools/EGraph/SchedSat.v`, `add_open_term_sound` in `src/Pyrosome/Tools/EGraph/Theorems.v`, `egraph_simpl_sound` in `src/Pyrosome/Tools/EGraph/SimplSound.v`, `egraph_sound` and `egraph_simpl'_sound` in `src/Pyrosome/Tools/EGraph/Automation.v`, and `compute_preserving_compiler_sound` / `compute_preserving_compiler_sound_with_side_conditions` in `src/Pyrosome/Tools/EGraph/ComputeWf.v`), additive cost-annotated DAG extraction (`select_optimal_nodes` and `extract_weighted` in `src/Pyrosome/Tools/EGraph/Defs.v`), e-graph type inference (`src/Pyrosome/Tools/EGraph/TypeInference.v`), and the multi-pass case studies (`CombinedThm.v`'s `full_compiler_preserving` and `full_compiler_semantic`, `PolyCompilers.v`'s `combined_poly`, `Imp.v`'s `ch8_cc_preserving`, and `LinearCPS.v`'s `linear_cps_preserving`).

**Use and limits.** Four ideas transfer cleanly to FreeHold's existing workstreams: (1) *Rocq-native, solver-free reflective equality saturation* for non-orientable equational obligations (eta expansion, substitution, commutation, and local rewrite or lowering identities) at build time for M1.3, the unpriced R-18-014/R-18-015 lowering passes, R-05-020a untrusted-elaborator interpretation laws, and U-26 symbolic-trace algebraic normalization under R-05-023a, without adding external SMT trust (R-05-015, R-05-016); (2) *per-source-equational-rule modularity with explicit value/effect guards*, which keeps earlier pass proofs valid monotonically as compatible target equations are added and chains passes via `preservation_transitivity`—a useful discipline whenever capability traps, revocation, or MMIO effects extend a core IR; (3) *cost-annotated minimal-residual DAG extraction* (`select_optimal_nodes` / `extract_weighted`) and *e-graph type inference*, which pinpoint the simplest unproved equality when bounded saturation hits fuel limits for human or AI proof repair ([proof-assistance handoff](../proof-assistance.md#research-handoff-for-future-proof-producers)), alongside explicit midpoint lemmas where saturation diverges (as `LinearCPS.v` stages `linear_cps_beta_mid`); and (4) *the reflective-vs-certificate split*, where proving saturation sound once in Rocq avoids per-run proof certificates at build time at the cost of kernel reduction work, leaving compact checkable witnesses or bounded-arena checks preferred on the device ([certificate-cost boundary](../cic-checker-qualification.md#research-boundary-for-certificate-and-checker-cost), [bounded resident-pass leads](../../performance/toolchain-residency.md#research-leads-for-bounded-resident-passes)).

Limits and qualification gaps are equally strict. Pyrosome targets dependently sorted equational calculi in the System-F-to-TAL functional tradition (CPS, closure conversion, small `Imp`, `LinearCPS`), not CompCert-style imperative C/SSA, register allocation, purecap RV64+CHERI machine code, capability tags, or robust preservation against adversarial linked contexts (R-05-024, U-25), and proves neither binary constant time (R-05-062, R-05-063) nor WCET (R-05-102); `OperationalBridge.v` requires separate step-soundness proofs (`rel_sound`, `star_step_sound`), and roughly 5 of ~200 obligations across the polymorphic, `LinearCPS`, and `Imp` case studies still use manual staging or congruence hints. On assumptions and execution under R-05-163/R-05-164: `src/Utils/EGraph/Semantics.v` and `src/Utils/EGraph/QueryOptSound.v` import `Logic.PropExtensionality` and `Logic.FunctionalExtensionality` (invoked in `set_ext` and `set_pred_ext`), `QueryOptSound.v` notes unused off-path bidirectional equivalence lemmas, and `src/Utils/Ltac.v`'s `flagged_exact` defaults to `vm_cast_no_check` (invoking Rocq's bytecode VM at `Qed`). No Rocq 9.3.0 build, native `Print Assumptions` audit over `egraph_sound`/`compute_preserving_compiler_sound`, or `rocqchk` re-check is performed here; adopting any component requires all three and resolving extensionality or VM-cast dependence under R-05-163/R-05-164. Sequential Gallina saturation is also excluded from the on-device `CHERI-TAL` checker ([`TAL-003`](../../languages/typed-assembly-language.md#1-what-the-language-is) forbids search, unification, and open-term reduction) and unsuitable as an unbounded resident on-device pass under M1.10 (the ~800 s and 6.4 GB peak memory recorded on `PolyCompilers` exceed the 0.4–0.8 GB first-class payload floor and risk timeouts on moderately complex goals).

**License and disposition.** At the inspected revisions, `DIJamner/pyrosome`'s [`LICENSE`](https://github.com/DIJamner/pyrosome/blob/6ef0b875b791493fbd64caf7b65bf835c9a85a62/LICENSE) is MIT (copyright 2023 Dustin Jamner and the Massachusetts Institute of Technology); nested submodule `coqutil`'s [`LICENSE`](https://github.com/mit-plv/coqutil/blob/f595ddf0de48aae23862dc146928825db960c955/LICENSE) is MIT (copyright 2018-2019 the coqutil authors); and nested submodule `canonical-binary-tries`'s [`LICENSE`](https://github.com/xavierleroy/canonical-binary-tries/blob/60b616370ba29f527bf98b541c232da508492093/LICENSE) is BSD-3-Clause (copyright 2021 Andrew W. Appel and Institut National de Recherche en Informatique et en Automatique (Inria)). **Adaptation candidate** for build-time Rocq-native equational automation and modular compiler-pass structure, conditional on a locked-prover build, native assumption audit, and target-IR bridge; no upstream code is copied or pinned here.

### Synth: Wasm-to-native selection proofs over an axiomatized target

**Reading dated 2026-10-02. Authority and artifact.** PulseEngine's [synth](https://github.com/pulseengine/synth/tree/98b0ad7e6879309efc1a9842d84539cfacc4c986), eight commits past its `v0.79.0` tag, a tool repository with no paper of its own. It compiles Core Wasm ahead of time to Thumb-2 and A32 for Cortex-M and Cortex-R, to RV32IMAC and to AArch64. Its Rocq 9.0 development under `coq/` states result-correspondence theorems for i32 and i64 instruction selection. For float and SIMD selection it proves only that a lowering exists, without relating its result. The selector-rule theorems are stated about `VcrSelRulesGenerated.v`. That file is emitted from the same rule table that generates the shipped Rust selector and is held current by a cargo test, so a rule change the proofs do not follow stops them compiling. The Arm semantics those theorems quantify over rests on 93 `Axiom` declarations across four files. `ArmSemantics.v` holds 72 of them, among them the floating-point operations' bit-level results, and two proofs in `ArmRefinement.v` close with `admit`, which the upstream marks as superseded by per-instruction bridges. The README states that hardware validation is fixture-scoped.

**Use and limits.** The method is the part that transfers, and this repository already applies it: a model that theorems read is generated from its owner rather than restated, the derived-fact discipline that K-88 holds at byte identity for generated artifacts. The compiler is not a route here. R-05-085 makes Wasm no native execution target, so no admitted code is compiled from Wasm. The backends are 32-bit Arm, RV32 and AArch64 rather than RV64 with CHERI. An axiomatized target semantics would fail the proof gate's exact assumption audit under R-05-164 before any comparison with the Sail model began.

**License and disposition.** `Apache-2.0`, as [the third-party record](../../../THIRD-PARTY.md#webassembly-toolchain-and-rocq-extraction-readings) reads it; its Wasm spec-test submodule carries its own terms. Reference only.

## Gallina lowering and leakage-aware semantics

### Rupicola: proof-producing relational compilation

**Authority and artifact.** Clément Pit-Claudel, Jade Philipoom, Dustin Jamner, Andres Erbsen and Adam Chlipala, *Relational Compilation for Performance-Critical Applications*, PLDI 2022; [paper and artifact links](https://adam.chlipala.net/papers/RupicolaPLDI22/). At `9d465a774abf12fa7794982ccce0e36791253f11`, [IPChecksum.v](https://github.com/mit-plv/rupicola/blob/9d465a774abf12fa7794982ccce0e36791253f11/src/Rupicola/Examples/Net/IPChecksum/IPChecksum.v) derives `ip_checksum_br2fn_ok`; [the tutorial](https://github.com/mit-plv/rupicola/blob/9d465a774abf12fa7794982ccce0e36791253f11/etc/relational-compilation-tutorial.v) explains the relational compilation contract.

**Use and limits.** Strong reusable architecture for M1.6, Q2 and the wire-parser lowering route. [IpChecksumBaseline.v](../../../tools/bedrock2-lowering/IpChecksumBaseline.v) and [DescriptorCheck.v](../../../tools/bedrock2-lowering/DescriptorCheck.v) are already local consumers of this family. The generated Bedrock2 function has a correctness proof against its Gallina specification. Printing that function as C is a different boundary; this theorem does not justify the printer, CHERI pointer lowering, the target compiler or the final bytes. The [lowering snapshot](../../../tools/opam/rupicola.lock) selects the released Rupicola and Bedrock2 packages in a separate switch.

**License and disposition.** [LICENSE](https://github.com/mit-plv/rupicola/blob/9d465a774abf12fa7794982ccce0e36791253f11/LICENSE) is MIT, copyright the Rupicola authors named in `AUTHORS`; retain copyright and permission notice when copying substantial code. Suitable for further component-specific derivations, but no unfilled local proof matches this example as a drop-in theorem.

### Bedrock2: a proved compiler pipeline to a specified RISC-V machine

**Authority and artifact.** The Bedrock2 authors, identified in [AUTHORS](https://github.com/mit-plv/bedrock2/blob/06655844959f089c90d91d41041dd475cb2489f9/AUTHORS). At `06655844959f089c90d91d41041dd475cb2489f9`, [compiler/Pipeline.v](https://github.com/mit-plv/bedrock2/blob/06655844959f089c90d91d41041dd475cb2489f9/compiler/src/compiler/Pipeline.v) provides `compose_phases_correct`, `composed_compiler_correct`, `compiler_correct` and `compiler_correct_wp`. The theorem interfaces quantify over language, word, memory, external-call and machine parameters.

**Use and limits.** A substantial mechanized precedent for CJ-COMPCERT, R-18-014, M1.6 and Q2's source-to-target correspondence experiment. Its abstraction boundaries are especially useful for writing the missing purecap bridge. A successful invocation still owes all instance laws, external-call contracts, code installation, stack and memory conditions. The project's recorded `Words32Naive`/RV32I experiment does not instantiate the frozen RV64 CHERI machine, and changing a width parameter alone cannot add capability tags, bounds and authority.

**License and disposition.** The actual [LICENSE](https://github.com/mit-plv/bedrock2/blob/06655844959f089c90d91d41041dd475cb2489f9/LICENSE) is MIT, copyright 2017-2021 the Bedrock2 authors; preserve its notice and read each imported dependency's own license. Existing local opam packages already establish useful Rocq 9.2.0 compatibility for the released route. The newly surveyed source revision is not substituted for that measured release.

### Bedrock2 leakage logic: nondeterministic constant-time proof components

**Authority and artifact.** Owen Conoly, Andres Erbsen and Adam Chlipala, *Smooth, Integrated Proofs of Cryptographic Constant Time for Nondeterministic Programs and Compilers*, PLDI 2025; [author's paper page](https://adam.chlipala.net/papers/TimingPLDI25/). At the Bedrock2 revision above, [LeakageWeakestPreconditionProperties.v](https://github.com/mit-plv/bedrock2/blob/06655844959f089c90d91d41041dd475cb2489f9/bedrock2/src/bedrock2/LeakageWeakestPreconditionProperties.v) contains `sound_cmd` and `complete_cmd`, connecting leakage-aware weakest preconditions and execution. `LeakageSemantics.v` defines the observation-bearing language.

**Use and limits.** Source-qualified proof components for R-05-063 and the constant-time hardening work: nondeterminism is part of the security contract, and ordinary functional refinement does not supply it. The paper reports an end-to-end Bedrock2-to-RISC-V result; this survey locates the logic theorems, not a reproduced end-to-end build of its artifact. Adapt the observation alphabet to the actual CHERI instructions, SRAM banks, spills, memory classes and external calls. R-05-063 still requires on-artifact checking; a compiler theorem cannot substitute for that requirement.

**License and disposition.** The named source files fall under the MIT [Bedrock2 LICENSE](https://github.com/mit-plv/bedrock2/blob/06655844959f089c90d91d41041dd475cb2489f9/LICENSE). Preserve attribution to the paper authors and the software notice. Useful logic components; not a drop-in proof of this project's binary constant time.

### Archived MachCSL: a direct Sail-monad logic candidate, blocked on source rights

**Reading dated 2026-10-12. Authority and artifact.** Kaashoek and Zeldovich's [xv6 verification paper](https://arxiv.org/abs/2609.04043), with the original Rocq development retained at [mit-pdos/xv6iris `e2d23d627ae3e9c9520399121d260f11592df45f`](https://github.com/mit-pdos/xv6iris/tree/e2d23d627ae3e9c9520399121d260f11592df45f). [HartSwp.v](https://github.com/mit-pdos/xv6iris/blob/e2d23d627ae3e9c9520399121d260f11592df45f/iris/HartSwp.v) defines `swp` over the generated Sail monad, with frame, bind and Iris-WP bridge lemmas. [SystemAdequacy.v](https://github.com/mit-pdos/xv6iris/blob/e2d23d627ae3e9c9520399121d260f11592df45f/iris/SystemAdequacy.v) supplies `xv6_fs_adequacy_xv6Σ` at the concrete filesystem image. [SystemAssumptions.v](https://github.com/mit-pdos/xv6iris/blob/e2d23d627ae3e9c9520399121d260f11592df45f/iris/SystemAssumptions.v) identifies the theorem whose actual closure must be audited, distinguishing functional extensionality, reservation parameters and kernel primitives. These are source-located results, not a replayed or accepted local assumption audit.

**Use and limits.** Compare this direct-over-Sail structure with Q35's [machine-logic breakdown](../machine-logic-breakdown.md) before authoring a new monad-to-Iris interface. A reusable direct connection could remove a separate selected-subset translation/agreement obligation only after the same canonical term, observations, instruction rules and adequacy conclusion are established. The archived edition uses Rocq 9.0.1, development Iris/stdpp and Sail support 0.20.3; the selected local proof environment, capability/tag state, purecap ABI, traps and byte laws still need qualification and adaptation. The xv6 theorem does not supply FreeHold's noninterference, timing, robust-preservation or compiler theorem. No current R-13-016 route, Q35k prerequisite or estimate is replaced by an unqualified candidate.

**License and disposition.** The exact archived tree has no source-license grant identified. The [maintained README at `d4f20820b381017c958971459423314da2ca5c3f`](https://github.com/mit-pdos/xv6iris/blob/d4f20820b381017c958971459423314da2ca5c3f/README.md) says the original Rocq development is archived and no longer maintained; the maintained implementation is Lean. Read the Rocq architecture as a reference and retain its exact source locations as a candidate. Source adaptation is blocked until a grant covering those proof files is available, then needs compatible dependency closure, strict compilation, an exact assumption audit and a reviewed canonical-term connection. Neither the paper's license nor xv6's separate source license establishes rights to the proof framework. No source is imported and no lower effort estimate is booked.

### Canonical Sail effects: existing interpreters and their tag boundary

**Read 2026-10-23. Exact support source.** REMS's
[`coq-sail` `e7b914cddc032e3676eebd87a808229828013e9c`](https://github.com/rems-project/coq-sail/tree/e7b914cddc032e3676eebd87a808229828013e9c)
is the 0.20.3 edition already used by Q35n/Q35p. Its alternative
[`ConcurrencyInterfaceV2.v`](https://github.com/rems-project/coq-sail/blob/e7b914cddc032e3676eebd87a808229828013e9c/src-stdpp/ConcurrencyInterfaceV2.v)
carries multiple tag bits with a byte-addressed memory request, through
`MemReq.num_tag`, `MemRead` and `MemWrite`. It supplies no separate
granule-keyed tag constructor. A zero-byte request is representable in the
type, but its interpreter behavior and equivalence to the existing tag plane
are not established. V2 is not a qualified adapter for
[Q35p's seven bindings](../sail-memory-bindings.md), and
switching the canonical outcome interface would require a preserving owner
act and actual consumer acceptance. The inspected
[`LICENSE`](https://github.com/rems-project/coq-sail/blob/e7b914cddc032e3676eebd87a808229828013e9c/LICENSE)
grants BSD-2-Clause terms to the named Sail authors; these terms do not supply
the missing semantic agreement.

**ArchSem supplies a concrete interpreter reference.** Thibaut Pérami,
Thomas Bauereiss, Brian Campbell, Zongyuan Liu, Nils Lauermann, Alasdair
Armstrong and Peter Sewell, *ArchSem: Reusable Rigorous Semantics of Relaxed
Architectures*, [POPL 2026](https://doi.org/10.1145/3776650).
At [`6b19320c5b39a4785f710c31d124479400363abc`](https://github.com/rems-project/archsem/tree/6b19320c5b39a4785f710c31d124479400363abc),
[`FromSail.v`](https://github.com/rems-project/archsem/blob/6b19320c5b39a4785f710c31d124479400363abc/ArchSem/FromSail.v)
defines `Sail_outcome_interp` and `iMon_from_Sail` over V2, including memory
data and tags, exceptions and choices. Read this implementation before
designing an effect interpreter for Q35p. It does not prove preservation of
FreeHold's outcome algebra: the conversion discards instruction/branch
announcements and messages, refuses cycle-count requests, and offers a flag
selecting deterministic rather than nondeterministic choices. Those choices
need an explicit observation relation before reuse.

The
[`sequential model`](https://github.com/rems-project/archsem/blob/6b19320c5b39a4785f710c31d124479400363abc/ArchSem/SeqModel.v)
requires `NoCHERI` and explicitly refuses nonzero-tag memory requests. It
therefore supplies no implementation of the missing tag effect. The
[`README`](https://github.com/rems-project/archsem/blob/6b19320c5b39a4785f710c31d124479400363abc/README.md)
also retains partiality/undefined-behavior limitations for concurrency
models. Do not transfer a framework-level or paper theorem across these
boundaries as an assumption-free CHERI result.

**Terms, dependency fit and disposition.** The exact
[`LICENSE`](https://github.com/rems-project/archsem/blob/6b19320c5b39a4785f710c31d124479400363abc/LICENSE)
is BSD-2-Clause, with named Cambridge, Seoul and Aarhus contributors. The
[`generic package`](https://github.com/rems-project/archsem/blob/6b19320c5b39a4785f710c31d124479400363abc/rocq-archsem.opam)
fixes Sail support 0.20.3; its
[`common package`](https://github.com/rems-project/archsem/blob/6b19320c5b39a4785f710c31d124479400363abc/rocq-archsem-common.opam)
admits Rocq at least 9.1, fixes stdpp/bitvector 1.13.0 and adds Equations,
RecordUpdate and Hammer tactics. These bounds are not a strict build or
closure audit at the local lock. Retain ArchSem as an interpreter-design
reference for the existing Q35p obligation. No new semantics, logic,
translation, dependency, estimate reduction or acceptance claim is selected;
R-05-020 and the existing machine-logic route remain in force.

### Instruction rules and reflective replay

**2026-12-14.** Basis Research's Lean 4 [Ship your interpreter](https://github.com/BasisResearch/ship-your-interpreter/blob/fb07094cff916318c34b07494a7d739f1e53989b/README.md#L87)
separates normalized Sail decoding, ELF residency and instruction-class
rules instantiated at each address. No license file was identified at
this revision. Use the published strategy only. For Q35k, factor the
[first encoding instance](../encoding-validation.md#local-checks-and-first-instance)
into a proved decoder simplification, a word with all operands and a
parameterized step. A second site can reuse a rule only after establishing
its own fetch, PC, authority, tag effects and exception premises.

Theorem Labs' [Rocq executor](https://github.com/theorem-labs/rocq-linux-process-semantics/blob/2da711b69216f94962781adbd258979c0d009cb0/theories/Common/SymExec.v#L1410)
proves `sym_exec_sound` from state agreement and side conditions to a
multistep execution. Zero fuel can yield zero steps. Its [ASan plan checker](https://github.com/theorem-labs/rocq-linux-process-semantics/blob/2da711b69216f94962781adbd258979c0d009cb0/theories/Common/README.md#L189)
accepts hand-written plans and needs proved summaries. It supplies no
plan generator. The repository has [MIT terms](https://github.com/theorem-labs/rocq-linux-process-semantics/blob/2da711b69216f94962781adbd258979c0d009cb0/LICENSE).

For Q35d, replay a straight-line block with a checked end PC and explicit
successors. Reject a truncated plan, a missing trap and a summary with
changed code. Prove all paths against the canonical CHERI term including
observations and cost. Neither donor supplies those rules, translation
agreement or the loop invariant.

### MetaRocq: a verified PCUIC checker with explicit normalization premises

**Authority and artifact.** The MetaRocq team; Matthieu Sozeau and coauthors, [*Touring the MetaCoq Project*](https://arxiv.org/abs/2107.07670). At `c8cd46054518193103c3bb33aa6e15c7f489e72c`, [PCUICSafeChecker.v](https://github.com/MetaRocq/metarocq/blob/c8cd46054518193103c3bb33aa6e15c7f489e72c/safechecker/theories/PCUICSafeChecker.v) defines `check_wf_env`, `check_wf_ext` and `typecheck_program`, whose dependent return type carries the accepted typing judgment. [PCUICSN.v](https://github.com/MetaRocq/metarocq/blob/c8cd46054518193103c3bb33aa6e15c7f489e72c/pcuic/theories/PCUICSN.v) states the normalization interface.

**Use and limits.** A major same-language reference for R-06-008, M6.2b and CIC checker refinement. It checks PCUIC, not the restricted CHERI-TAL attribute grammar. `typecheck_program` has explicit `NormalizationIn` premises: instantiating them is a real proof obligation. A kernel-level checker theorem does not establish the serialized input parser, extracted executable, resource bounds or purecap machine-code refinement. The surveyed opam metadata requires Rocq core at least 9.1.0 and below 9.2, so it cannot simply join the standalone 9.2.0 switch; the [CIC checker qualification](../cic-checker-qualification.md)'s selected revision `7d4f2fdd` instead requires at least 9.2 and below 9.3.

**License and disposition.** [LICENSE](https://github.com/MetaRocq/metarocq/blob/c8cd46054518193103c3bb33aa6e15c7f489e72c/LICENSE) is MIT and names Gregory Malecha, Abhishek Anand, Matthieu Sozeau, Simon Boulier, Nicolas Tabareau, Cyril Cohen, Danil Annenkov, Yannick Forster and Théo Winterhalter in its copyright notices. Retain those notices. Substantial adaptation and an assumption review precede incorporation.

### MetaRocq: type and proof erasure correctness

**Artifact.** At the same revision, [ErasureCorrectness.v](https://github.com/MetaRocq/metarocq/blob/c8cd46054518193103c3bb33aa6e15c7f489e72c/erasure/theories/ErasureCorrectness.v) proves `erases_correct`: given a well-formed environment, a closed well-typed term, erasure and dependency relations, and an evaluation, the erased term evaluates to a related erased value. The file also supplies `erases_global_wf_glob`.

**Use and limits.** Strong proof component for M1.6's extraction alternatives and the R-05-164 proof-artifact boundary. The authorship, publication, prover range and MIT terms are those of the preceding entry. This result concerns erasure of types and proofs from a program representation. It is unrelated to secret zeroization: it proves none of R-05-126d's must-erase obligations. It also supplies no arena-allocation theorem, bounded-memory proof, Rust frontend correctness or CHERI backend correctness. Treat a proposed MetaRocq-to-Rust route as a new composition of verified and unverified boundaries, not as a corollary of `erases_correct`.

### Bounded CIC starting points

**Reading dated 2026-09-14.** These references inform M6.2b-0's [staged foundation work](../cic-checker-qualification.md#bounded-foundation-execution-route). They supply published methods and artifact leads, not a qualified replacement for the selected MetaRocq tuple. No source is incorporated, no native replay is claimed, and no estimate or acceptance obligation is removed. Source reuse requires an immutable edition, its own license reading, a compatible dependency closure and the instantiated assumption audit. Publication terms do not establish source-code terms.

**Profile selection.** The [profile and metatheory decision](../cic-checker-qualification.md#profile-and-metatheory-decision) compares the real export closure with the calculi these developments already cover before selecting new metatheory work. Prefer a covered candidate when it retains the required propositions and checked computations; otherwise identify the exact unsupported feature and its proof cost. Neither choosing full PCUIC first nor choosing a smaller calculus while discarding required terms meets that decision.

#### Conversion certification without normalization

**Authority and artifact.** Meven Lennon-Bertrand, *What Does It Take to Certify a Conversion Checker?*, FSCD 2025, DOI [10.4230/LIPIcs.FSCD.2025.27](https://drops.dagstuhl.de/storage/00lipics/lipics-vol337-fscd2025/html/LIPIcs.FSCD.2025.27/LIPIcs.FSCD.2025.27.html). The paper links the [`fscd25` formalization](https://github.com/CoqHott/logrel-coq/tree/fscd25) and [versioned artifact](https://zenodo.org/records/15359259), published 2025-05-07, version v1.

**Use and limits.** Separates positive soundness, negative soundness and termination of conversion checking. In its MLTT setting, type-constructor injectivity suffices for positive soundness; normalization is needed for termination of the unbounded procedure. This is the principal method reference for M6.2b-0's bounded partial route. A PCUIC application still needs its own proved structural properties, guard semantics, universe and environment treatment. The paper's parameterized metatheory cannot become undeclared local axioms.

**License and disposition.** The paper states CC BY 4.0. The archived source's own license and complete dependency terms are unread; the branch is a locator, not the frozen local input. Reference for the proof decomposition; unqualified source lead pending that reading and native qualification.

#### con-leche: a model-existence proof for an executable Lean checker

**Source qualification: 2026-10-10.** Joachim
Breitner (Lean FRO), with Claude-assisted implementation and proofs.
[The FROCON primary account](https://leodemoura.github.io/static/frocon2026/)
dates publication to 2026-09-10. The inspected edition is
[`65e74db49e89ad2bbd1e90aa4f784954db41fa3a`](https://github.com/leanprover/con-leche/tree/65e74db49e89ad2bbd1e90aa4f784954db41fa3a),
whose `lean-toolchain` selects Lean 4.35.0-rc3; its own
[LICENSE](https://github.com/leanprover/con-leche/blob/65e74db49e89ad2bbd1e90aa4f784954db41fa3a/LICENSE)
is Apache-2.0.

**Theorem and premises.**
[`model_exists`](https://github.com/leanprover/con-leche/blob/65e74db49e89ad2bbd1e90aa4f784954db41fa3a/ConLeche/MainTheorem.lean)
constructs a model of every environment accepted by `checkDecls .verified`,
given `SetTheory V`. The same file's `no_False_declaration` rejects byte
streams satisfying the particular `jsonWithTheoremFalse` template through
parsing, prelude preparation and checking. The
[`SetTheory` interface](https://github.com/leanprover/con-leche/blob/65e74db49e89ad2bbd1e90aa4f784954db41fa3a/ConLeche/SetTheory/Core.lean)
requires set-theoretic laws and an omega-chain of Grothendieck universes.
That explicit premise is additional to the reported Lean axiom closure
`propext`, `Classical.choice`, `Quot.sound`; an axiom audit alone does not
construct its inhabitant.

**Local use and limits.** Method reference for M6.2b-0a's
[checker checkpoint](../cic-checker-qualification.md#guard-scope-and-the-first-checked-example):
compare an accepted environment's semantic model, the byte-reader theorem
and their explicit premises separately. This is Lean's checker and set
semantics, not the local CIC judgment, its guard laws or corpus translation.
The pure-function theorem does not verify the executable's IO, compiler or
runtime, and supplies no local cumulative-work or arena bound. No theorem,
dependency or extra premise is imported; no local replay, discharged
obligation or estimate reduction is claimed.

#### Martin-Löf à la Coq and executable partial checking

**Authority and artifact.** Arthur Adjedj, Meven Lennon-Bertrand, Kenji Maillard, Pierre-Marie Pédrot and Loïc Pujet, *Martin-Löf à la Coq*, CPP 2024, DOI 10.1145/3636501.3636951; [paper](https://arxiv.org/abs/2310.06376) and [`logrel-coq` development](https://github.com/CoqHott/logrel-coq).

**Use and limits.** A mechanized MLTT with dependent functions and pairs, natural numbers, identity types and one universe. Its fuelled checker is executable using soundness independently of the separate total decision-procedure proof. This supplies M6.2b-0 a worked implementation pattern. The smaller calculus does not establish containment of the CIC corpus, and the related FSCD result uses the same development rather than supplying an independent second foundation.

**License and disposition.** The current repository advertises MIT and Coq 8.20 compatibility; its own selected-edition license and dependency closure remain unread and unbuilt here. Method reference and unqualified source lead. A current branch is not evidence about the CPP artifact's exact edition or compatibility with the local Rocq tuple.

#### PartialFun infrastructure

Théo Winterhalter's [2023 presentation](https://theowinterhalter.github.io/res/slides/partial-fun-types23.pdf)
and the [historical PartialFun interface](https://github.com/TheoWinterhalter/rocq-partial/blob/b1e77fb732fbd9d3e2c597011c1acf0cfa16d0a1/theories/PartialFun.v)
describe the earlier approach. The old repository URL redirects to rocq-partial.
The [isolated inference trial](rocq-trials.md#rocq-partial-and-recursive-inference)
uses v0.2's `PFix` and `Partial` interfaces. Its graph induction is a
candidate for reasoning about terminating results. The checker still needs
an explicit exhaustion path and a shared work bound across recursive calls.

#### Rocq guard specification and reimplementation

**Authority and artifact.** Yee-Jian Tan and Yannick Forster, [*Towards Formalising the Guard Checker of Rocq*](https://msp.cis.strath.ac.uk/types2025/abstracts/TYPES2025_paper15.pdf), TYPES 2025 extended abstract; the earlier [Coq Workshop 2024 abstract](https://www.yeejian.dev/files/240914-coqws-extended-abstract.pdf) points to [`inria-cambium/m1-tan` at `v1.0.0`](https://github.com/inria-cambium/m1-tan/tree/v1.0.0). Thomas Lamiaux, Yann Leray, Yee-Jian Tan, Yannick Forster, Matthieu Sozeau and Nicolas Tabareau, [*40 years of Guard Conditions*](https://coq-workshop.gitlab.io/2026/files/EA5.pdf), Rocqshop 2026 extended abstract, 2026-07-25.

**Use and limits.** The 2026 work supplies a specification and proof-of-concept MetaRocq reimplementation, decomposing the guard into an eliminator-oriented core, restricted beta-iota cuts, reduction that checks erasable subterms, and extended subterm analysis through fixpoints and matches. Use that decomposition to select only the features M6.2b-0's real corpus needs and to choose regression cases. The abstracts do not establish the seven local preservation laws or an axiom-free instantiated checker. The earlier repository is not asserted to be the 2026 implementation.

**License and disposition.** Source terms at the earlier tag are unread, and the exact code edition implementing the 2026 specification is unqualified. Specification reference and source-discovery lead; no upstream guard is admitted by this entry.

#### Coq in Coq as a smaller-theory reference

**Authority and artifact.** Bruno Barras and Benjamin Werner, [*Coq in Coq*](https://www.lix.polytechnique.fr/~barras/publi/coqincoq.pdf), with the author's [formalization and extracted checker](https://pauillac.inria.fr/~barras/typechecker/index-eng.html).

**Use and limits.** Proves strong normalization and decidable type inference for the Calculus of Constructions and extracts a certified checker. The absence of CIC inductives limits direct use for M6.2b-0. Retain it as a secondary metatheory reference if the exported corpus justifies a smaller profile; do not assume a universe cap alone makes this result apply, or erase necessary recursion to fit it.

**License and disposition.** Historical source terms are unread and the linked development targets Coq 6.1. Reference only; no modern build or local corpus translation is claimed.

### Checker and conversion candidates

The [source and license readings](../../../THIRD-PARTY.md#rocq-trial-inputs)
of 2026-12-27 support two comparisons for the
[recursive export and conversion checkpoint](../cic-checker-qualification.md#guard-scope-and-the-first-checked-example).
Neither candidate was built or added to the checker.

**Rocq4All.** The [Rocq4All team's](https://metarocq.github.io/Rocq4All/#team)
[`run_unified_main_sound`](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/safechecker/theories/pipeline/TemplateNestedExportPipeline.v#L72-L91)
decomposes acceptance into successful import, environment checking and
the exported result under guard instances and a kernel environment
certificate. [The environment round trip](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/export/theories/ExportJsonEnv.v#L883-L884)
returns a canonicalized exportable environment. M6.2b-0a can use this
decomposition to compare normalized declarations with the exact ordered
environment reconstructed from FreeHold bytes. The local parser, guard
proof, cumulative work and arena accounting remain open.

The [inspected edition](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/README.md#building)
uses development Rocq and Equations with OCaml 4.14. Its
[Rocq self-check](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/README.md#L117-L129)
uses an unsafe guard. Template polymorphism and `Prop ≤ Type` remain
unsupported. [Injectivity and normalization](https://github.com/MetaRocq/Rocq4All/blob/e63fe9e33cbbed8064b9abf4e7da962fb8c4759f/README.md#L366-L401)
are hypotheses where used. Check the actual exported closure and
instantiate each premise before crediting a theorem.

**VMC.** Enrico Tassi and Benjamin Grégoire's
[`vm_conv_sound`](https://github.com/gares/vmc/blob/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9/theories/Main/Top.v#L180-L238)
requires both terms to have sorts, compatible tables, guard stability,
successful machine runs and an accepting comparison of their returned
words. It concludes the PCUIC comparison extended with eta and primitive
rules. Use this positive result to separate the two execution witnesses
from the comparison proof in M6.2b-0b-ii. The
[model boundary](https://github.com/gares/vmc/blob/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9/theories/Main/Top.v#L40-L69)
retains guard, extensionality and primitive assumptions. The
[interpreter trial](https://github.com/gares/vmc/blob/46b35bedb9d9d5da6bcbd2e2386f75cc6c9e07c9/README.md#status)
targets the 9.3.1 line. The local conversion relation, environment
loading, sealed-constant refusal, exhaustion and executable correspondence
still need independent evidence.

### Bounded checker costs

**2026-12-14.** Rutgers RAPL's [Keel cost theorem](https://github.com/rutgers-apl/keel/blob/93ff16dc0246975f80c7a3121a121274f8ade0b3/Vbcf/Proof/CostFinal.lean#L134)
in Lean bounds execution ticks and cumulative allocation for a BPF proof
checker in EmbC under its arena premise. The [work and memory counters](https://arxiv.org/html/2611.11117v1#S6)
pay for variable work before it runs. Fixed overhead is accounted for
separately. [MIT license](https://github.com/rutgers-apl/keel/blob/93ff16dc0246975f80c7a3121a121274f8ade0b3/LICENSE)

For M6.2b-0b-iii, charge a shared budget before decoding, conversion and
environment expansion. Include failed attempts, intermediate terms and exit
work. Check exact exhaustion and one unit short with nested calls that
would pass if each received a fresh budget. PCUIC termination, monotonicity
and peak live storage require local proofs. Keel's linear bound and tick
costs cannot establish a PCUIC complexity bound or native WCET.

### CertiRocq: verified Gallina compiler components

**2026-12-14.** The CertiRocq team's [`CertiRocq_C_correct`](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/theories/Codegen/pipeline_correctness_C.v#L560)
relates an evaluated, well-typed Template program to a Clight body that
returns its result layout or aborts in the collector. It assumes successful
compilation, inductive mapping, pointer test, collector and thread state.
[Verified options](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/theories/Codegen/pipeline_correctness_C.v#L229)
require direct ANF, no C primitives, untyped erasure, the unsafe inductives
pass disabled and no constructor unboxing. The separate [CompileIO proofs](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/theories/Compiler/compile_io_correct.v#L256)
reach CompCert Asm for first-order printed inputs under a runtime contract
and allow exhaustion.

Use the layout relation to compare M6.2b-ii's accepted and refused results
with the concrete GC-free arena. A collector abort cannot witness a checked
refusal. The [bootstrap checker](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/bootstrap/certirocqchk/compile.v)
assumes normalization and supports unchecked trusted declarations. It
cannot supply the bounded foundation. Purecap representation, all exit
paths, serializer correspondence and the assumption audit remain local.

The [package](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/rocq-certirocq.opam)
selects the 9.1 prover series and CompCert 3.17. Its [MIT grant](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/LICENSE.md)
does not cover [Chlipala's CC BY-NC-ND tactics](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/theories/Libraries/CpdtTactics.v)
or [CompCert terms](https://github.com/CertiRocq/certirocq/blob/1d5dbfb79b80366a430cffd8bed2ecfc2ccf246c/README.md#L40).
The host oracle edition stays unchanged.

### Peregrine: a middle-end whose new legs are the unverified ones

**Authority and artifact.** Eske Hoy Nielsen, Simon Dima, Lucas Escot, Orestis Melkonian, Hugo Segoufin-Cholet, James Chapman, Yannick Forster, Matthieu Sozeau and Bas Spitters, *Peregrine: a middle-end for code generation from proof assistants*, a four-page contributed abstract at TYPES 2026. TYPES abstracts are contributed talks whose post-proceedings publication is a separate later process, and none is established here, so this is a conference-branded preprint and not a paper. The tool is [peregrine-tool](https://github.com/peregrine-project/peregrine-tool), with the CakeML backend and the typed-extraction components in sibling repositories of the same organization; the Agda frontend is [agda2lambox](https://github.com/agda/agda2lambox), which lives in the Agda organization and not in that one.

**Use and limits.** Relevant to M1.6's extraction alternatives and to M6.2b's checker-and-extraction correspondence as an engineering shape rather than a theorem: a standalone middle-end over Rocq's extraction intermediate language that adapts the verified MetaRocq pipeline and adds verified de-serialization of that language from an S-expression representation. The verified parts it composes are inherited, being MetaRocq's erasure frontend and its OCaml/Malfunction backend. What is new is unverified: the paper's own figure draws the Agda and Lean frontends and the CakeML backend as unverified, the Rust and Elm backends are unverified and the C and WebAssembly backends only partially verified, and the middle-end's own Rocq source is extracted by Rocq's legacy unverified extraction, so the running tool is not bootstrapped through a verified pipeline. Its Rocq specification of a large subset of CakeML is offered as a basis for future verification, not as a proof, and the reported evaluation is that extracted terms evaluate as expected, which is testing.

**License and disposition.** The tool's [LICENSE](https://github.com/peregrine-project/peregrine-tool/blob/main/LICENSE) is MIT, copyright 2022 Concordium Blockchain Research Center Aarhus, but the organization is not uniformly licensed: the primitive-types component is LGPL-2.1 and the Lean and Haskell frontends carry no licence file at all, so terms are read per repository and not per organization. That reading did not extend to the Agda frontend, which sits outside the organization altogether, so its licence is recorded here as unread and reading it means opening `agda/agda2lambox`'s own file. Unqualified lead.

### Encore and its benchmarks: an unverified VM route, measured

**Reading dated 2026-10-02. Authority and artifact.** Valentin Bergeron and Karolina Gorna, *From Rocq to Metal: A Pipeline for Formally Verified Microcontroller Firmware*, [arXiv:2606.02651](https://arxiv.org/abs/2606.02651), version 2 of 21 September 2026. Its arXiv record states acceptance at VECoS 2026; the proceedings version is not read here. The tool is [vbergeron/encore](https://github.com/vbergeron/encore/tree/775de176316168a061b454aadc0219bb33f69fe3) at `v0.1.6`. The comparison is [vbergeron/encore-benchmarks](https://github.com/vbergeron/encore-benchmarks/tree/a2a8b395944406475d2bd4a180b806812d9fbbe6), untagged, whose first commit is dated 2026-09-23. Encore runs Gallina that Rocq's unverified extraction emits as Scheme, compiled through a CPS compiler to bytecode for a `no_std` Rust VM with a mark-compact collector over a fixed arena. The paper's abstract names the effect boundary, host callbacks, compiler and VM as trusted components, and Encore's `SCHEME.md` lists the preconditions its extraction directives assume without proof. The suite has nine workloads, eight of them built in all three variants: Encore, CertiRocq's Clight output under gcc, and hand-written `no_std` Rust as the output oracle. They run on emulated Cortex-M3 and M33 boards. The README records its real-board files as not validated on hardware, and it reports emulator instruction counts rather than cycles.

**Use and limits.** The workloads' Gallina carries Stdlib proofs, among them `Pin.v`'s `auth_only_with_pin` and `locked_forever` and `Update.v`'s `boot_safe`. The shared input interface declares `input_byte` as a parameter, an assumption the proof gate would refuse. [RotFirmware.v](../../../proofs/RotFirmware.v) already states this platform's rollback floor and R-12-017's attempt counter, so neither model is a start-from. The routes measured are the ones Q2 sets aside: Encore and the CertiRocq variant both run a collector, and Q2 builds no general Gallina compiler and no verified collector first, while M1.6's GC-free routes keep CompCert-C the default. What transfers is the measurement discipline that Q2b's target half needs. Every variant must match an independent native implementation's outputs, a search finds the smallest heap at which every case still passes, and instruction counts stay apart from cycles. The CertiRocq variant needs a source build of CertiRocq, which this project keeps off hosted runners, as [the third-party record](../../../THIRD-PARTY.md#development-tools-contained-by-use) states.

**License and disposition.** Both repositories are `Apache-2.0`, as [the third-party record](../../../THIRD-PARTY.md#webassembly-toolchain-and-rocq-extraction-readings) reads them. The suite's copied CertiRocq runtime carries two OCaml headers under LGPL-2.1 with the linking exception beside its MIT notice. A reference for Q2b's measurement only; no route, runtime or workload is adopted.

## Ownership, initialization and type soundness

### Resource splitting

**2026-12-14.** Zackon, Kavanagh, Momigliano and Pientka's [Sumatra](https://github.com/dzackon/sumatra/blob/9817a2882876aa873e40d18e4e15de711b1c87ee/README.md)
reports the locked Rocq and Stdlib versions. Its [modes](https://github.com/dzackon/sumatra/blob/9817a2882876aa873e40d18e4e15de711b1c87ee/src/Mode/Instances.v)
cover linear, affine, relevant and unrestricted use. [Context equality](https://github.com/dzackon/sumatra/blob/9817a2882876aa873e40d18e4e15de711b1c87ee/src/Context/Base.v#L74)
uses functional extensionality. The project carries [ISC terms](https://github.com/dzackon/sumatra/blob/9817a2882876aa873e40d18e4e15de711b1c87ee/LICENSE)
and [BSD-3-Clause terms for Autosubst](https://github.com/dzackon/sumatra/blob/9817a2882876aa873e40d18e4e15de711b1c87ee/autosubst/LICENSE).

For CHERI-TAL, adapt the [pointwise resource split](https://github.com/dzackon/sumatra/blob/9817a2882876aa873e40d18e4e15de711b1c87ee/src/Context/JoinCore.v)
to bounded vectors with decidable equality. Reject a duplicated linear
operand. Carry `era` through copies and spills until an authorized erase.
At [control-flow joins](../../languages/typed-assembly-language.md#85-attributes-transfer-and-joins)
TAL-050 still requires equal linear multisets. Splitting resources between
operands cannot justify merging unequal branch contexts.

### RustBelt: semantic ownership and lifetime soundness

**Authority and artifact.** Ralf Jung, Jacques-Henri Jourdan, Robbert Krebbers and Derek Dreyer, *RustBelt: Securing the Foundations of the Rust Programming Language*, POPL 2018; [project publications and Coq development](https://plv.mpi-sws.org/rustbelt/). At `470616daeeddab2bc645049bf5679a2d89bd0166`, [typing/soundness.v](https://gitlab.mpi-sws.org/iris/lambda-rust/-/blob/470616daeeddab2bc645049bf5679a2d89bd0166/lambda-rust/typing/soundness.v) proves `type_soundness` and `type_soundness_closed`: a suitably typed closed main remains race-free and non-stuck in the modeled language. [typing/own.v](https://gitlab.mpi-sws.org/iris/lambda-rust/-/blob/470616daeeddab2bc645049bf5679a2d89bd0166/lambda-rust/typing/own.v) has `ownptr_uninit_own` and `write_own`; `typing/uninit.v` supplies uninitialized-storage typing lemmas.

**Use and limits.** Gold-standard semantic proof patterns for CJ-TAL-SOUND, R-05-119, R-05-121, R-08-015 and R-18-018. Initialization and ownership are modeled resources, which is closer to the needed obligation than a graph-coloring result alone. These theorems concern lambda-Rust and Iris, not the project's finite TAL grammar, revocation barrier or final binary. Uninitialized storage is not a proof of eager zeroization or physical erasure. The current package follows a development Iris revision; a compatible full closure and assumption audit remain necessary.

**License and disposition.** [LICENSE](https://gitlab.mpi-sws.org/iris/lambda-rust/-/blob/470616daeeddab2bc645049bf5679a2d89bd0166/LICENSE) is BSD-3-Clause, copyright lambdaRust developers and contributors. Retain notices/disclaimer and do not imply endorsement. Reuse the semantic techniques or carefully selected modules after a model bridge; no drop-in TAL soundness theorem exists here.

### RefinedRust: sound refinement typing over Radium

**Authority and artifact.** Lennard Gäher, Michael Sammler, Ralf Jung, Robbert Krebbers and Derek Dreyer, *RefinedRust: A Type System for High-Assurance Verification of Rust Programs*, PLDI 2024; [paper, supplement and artifact](https://plv.mpi-sws.org/refinedrust/). At `359439528b91fee4eea6192e5e13f6769b0d01ee`, [rust_typing/typing/adequacy.v](https://gitlab.mpi-sws.org/lgaeher/refinedrust-dev/-/blob/359439528b91fee4eea6192e5e13f6769b0d01ee/theories/refinedrust/rust_typing/typing/adequacy.v) proves `refinedrust_adequacy` for typed thread entries, initialized statics, a layout algorithm and the modeled operational execution. The system's extension is Lennard Gäher, Vincent Lafeychine, Sascha Kehrli, Avraham Shinnar, Wojciech Ozga, Guerney Hunt and Derek Dreyer, *Bringing Foundational Verification to Real-World Rust Code*, PACMPL 10(OOPSLA2), Article 352, October 2026, DOI 10.1145/3839484, with its own [archived artifact](https://doi.org/10.5281/zenodo.21636474). The project page above carries the 2024 paper alone and is not evidence for the extension, and only Gäher and Dreyer are common to the two author lists, the later work being a joint MPI-SWS and IBM effort.

**Use and limits.** Closely aligned with R-18-015 and R-18-018's Radium assurance route and HAL-adjacent unsafe proofs. Current proof metadata specifies Rocq 9.2.0, Stdlib 9.1.0 and development Iris/stdpp pins. Matching the prover major version helps but does not establish package compatibility or assumptions. The Rust-to-Radium frontend and semantics fidelity remain trust boundaries; this theorem does not certify LLVM lowering, the CHERI-TAL derivation producer, capabilities, static placement or must-erase grades. The 2026 extension adds traits, closures and iterators usable in conjunction with unsafe code and applies them to parts of the ACE RISC-V security monitor's memory subsystem, including its page allocator, which is the nearest published analogue to R-18-026's kernel-adjacent refinement work and to the HAL-adjacent obligations of R-05-081. It states its own trusted base: rustc's trait resolution is trusted, the frontend's encoding into Rocq is trusted although encoding faults usually surface as Rocq type errors, and Radium is trusted as a model of MIR. Generic associated types and trait requirements on associated types are unsupported; unsized types and therefore slices are not properly supported, the semantic model assuming every type has a finite size; trait objects and async Rust are unsupported. Only the parts of that monitor which were verified are verified, and no whole-system claim follows.

**License and disposition.** Read both [LICENSE](https://gitlab.mpi-sws.org/lgaeher/refinedrust-dev/-/blob/359439528b91fee4eea6192e5e13f6769b0d01ee/LICENSE) and [LICENSE-rocq](https://gitlab.mpi-sws.org/lgaeher/refinedrust-dev/-/blob/359439528b91fee4eea6192e5e13f6769b0d01ee/LICENSE-rocq). Proof code defaults to BSD-3-Clause except where noted, with inherited component notices; the frontend is separately licensed and the repository also contains MIT and MPL-2.0 material. Do not label or copy the whole repository as uniformly permissive proof code. The two archived artifact records, for the 2024 paper and for the 2026 extension, are both deposited under CC BY 4.0; that is the deposit's content licence and governs neither the live tree nor a file extracted from the archive, so the repository files remain the terms to read at the selected revision. Promising same-version proof dependency, requiring a dedicated compatibility experiment.

### RefinedC: foundational refinement and ownership typing for C

**Authority and artifact.** Michael Sammler, Rodolphe Lepigre, Robbert Krebbers, Kayvan Memarian, Derek Dreyer and Deepak Garg, *RefinedC: Automating the Foundational Verification of C Code with Refined Ownership Types*, PLDI 2021; [author's paper and artifact page](https://plv.mpi-sws.org/refinedc/). At `bfa55b38d986c1f1e1f2da7d5619645220f0550b`, [theories/typing/adequacy.v](https://gitlab.mpi-sws.org/iris/refinedc/-/blob/bfa55b38d986c1f1e1f2da7d5619645220f0550b/theories/typing/adequacy.v) supplies `refinedc_adequacy`. Lithium's proof search invokes typing lemmas justified in Iris.

**Use and limits.** A source-qualified alternative proof architecture for R-18-026 and the kernel, firmware and filesystem refinement work. It can guide the connection between local statement artifacts and executable C, including ownership and initialization side conditions. Its adequacy theorem uses Caesium semantics, not CompCert Clight or frozen Sail, so a translation bridge remains necessary. Current `coq-lithium.opam` requires Coq compatibility 9.1.0 and a development Iris version; no standalone 9.2.0 build is established here.

**License and disposition.** [LICENSE](https://gitlab.mpi-sws.org/iris/refinedc/-/blob/bfa55b38d986c1f1e1f2da7d5619645220f0550b/LICENSE) is BSD-3-Clause except where otherwise noted, copyright RefinedC developers and contributors. Retain its notices and inspect any selected file's exceptions and dependency closure. Adaptation candidate, not a proof of any existing FreeHold C implementation.

### VerusBelt: a semantic foundation for a subset of Verus, not for Verus

**Authority and artifact.** Travis Hance, Laila Elbeheiry, Yusuke Matsushita and Derek Dreyer, *VerusBelt: A Semantic Foundation for Verus's Proof-Oriented Extensions to the Rust Type System*, PACMPL 10(PLDI), Article 247, June 2026, DOI 10.1145/3808325, with the [archived artifact](https://doi.org/10.5281/zenodo.19613067). The development is Rocq and Iris: RustBelt's lifetime logic combined with the Leaf library for temporary sharing, modelling Verus's core proof-oriented types (cells, invariants, resource algebras, storage protocols) together with full Rust lifetimes, concurrency, thread safety and mutable borrows. Its central theorem licenses the two-phase type-check-then-spec-check discipline that Verus performs with an SMT solver.

**Use and limits.** R-18-018's fourth sub-deliverable names VerusBelt as the foundational grounding of the manual-proof path for HAL-adjacent `unsafe`, and R-05-081's machine-checked memory-safety and hardware-contract obligation is the local consumer; this record states what that grounding is and is not. What is proved is semantic soundness for a significant subset of Verus's type system, not soundness of the Verus tool: the front end, the verification-condition generation, the ghost-code erasure pass and the SMT backend all stay trusted, and Z3 and Singular are neither verified nor proof-producing. Erasure being out of scope bites at exactly the local boundary, since an erasure defect is not caught by this theorem; decreases measures, invariant credits and the axiomatic standard-library specifications are outside it as well. A `Send` bound for `&mut T` outside static lifetimes is stated as unproved. Like RustBelt and RustHornBelt, the modelled language keeps simplified type layout and pointer provenance and has no two-phase borrows, which is a live gap wherever the local obligation is about layout.

**License and disposition.** The artifact record states CC BY 4.0. That is the deposit's licence field, not a LICENSE file inside the tarball, which is unread; reading it means unpacking the deposit at the selected version. Adaptation candidate for the grounding the register already names, on a demonstrated bridge from the modelled Verus subset to the HAL primitives actually written. No local replay of this development is claimed here.

### RustHornBelt: prophecy specifications for safe APIs over unsafe code

**Authority and artifact.** Yusuke Matsushita, Xavier Denis, Jacques-Henri Jourdan and Derek Dreyer, *RustHornBelt: A Semantic Foundation for Functional Verification of Rust Programs with Unsafe Code*, PLDI 2022, DOI 10.1145/3519939.3523704. There is no repository of its own: the Rocq development lives on the [masters/rusthornbelt branch](https://gitlab.mpi-sws.org/iris/lambda-rust/-/tree/masters/rusthornbelt) of the lambda-rust tree. Typing judgements are extended to carry first-order functional specifications built from parametric prophecy variables, and the `lib` subtree proves such specifications for standard-library and user APIs including `Vec`, `IterMut`, `Cell` and `Mutex`.

**Use and limits.** This is the semantic justification of the prophecy encoding that Creusot and the RustHorn family rely on, so it is the companion to the RustBelt record above for R-05-119, R-05-121 and R-18-018's manual-proof path. It verifies no Rust verification tool: the proof is about lambda-Rust, a model of Rust's MIR-like core, not about rustc, not about any tool's actual translation, and not about surface Rust, and the compilation from Rust to the modelled language is unverified. Standard-library coverage is partial, the development's own notes recording which libraries remain unverified. Its errata file contains exactly one entry, a swap of `last` and `init` in the presentation of the `pop` specification, which is a fix to the paper's text and not a correction to the Rocq development or to any theorem.

**License and disposition.** The [LICENSE](https://gitlab.mpi-sws.org/iris/lambda-rust/-/blob/masters/rusthornbelt/LICENSE) on that branch is BSD-3-Clause, copyright the lambdaRust developers and contributors, so the notice and no-endorsement terms recorded for RustBelt apply here unchanged. Reference for the encoding's soundness; no local obligation is closed by it.

### Tree Borrows: an aliasing model that lives inside Simuliris

**Authority and artifact.** Neven Villani, Johannes Hostert, Derek Dreyer and Ralf Jung, *Tree Borrows*, PACMPL 9(PLDI), Article 188, June 2025, DOI 10.1145/3735592. Hostert is frequently dropped from citations of this work. There is no standalone Tree Borrows repository: the Rocq mechanisation is [theories/tree_borrows](https://gitlab.mpi-sws.org/iris/simuliris/-/tree/master/theories/tree_borrows) inside Simuliris. What is proved is that a set of intraprocedural optimisations is sound with respect to the model for the paper's core language, retaining most Stacked Borrows optimisations and enabling read-read reorderings.

**Use and limits.** Relevant to R-18-015's safe-MIR lowering and to the aliasing assumptions any retained `unsafe` rests on: it supplies a candidate discipline with a mechanised soundness argument, not a normative Rust semantics. Nothing relates the Rocq model to rustc's or LLVM's actual optimisations, or to Miri's separately written implementation; the paper does not claim this is the final aliasing model; some Stacked Borrows optimisations are given up; and the widely quoted reduction in rejected test cases is a measurement over published crates, not a theorem.

**License and disposition.** The Simuliris [LICENSE](https://gitlab.mpi-sws.org/iris/simuliris/-/blob/master/LICENSE) states BSD-3-Clause for all files in the development, and that is the file governing the mechanisation. The archived artifact record lists three licences because the bundle also carries Rust and Miri material; that set must not be carried back onto the Rocq tree. Reference.

### Thrust: prophecy-based refinement typing with no mechanized metatheory

**Authority and artifact.** Hiromi Ogawa, Taro Sekiyama and Hiroshi Unno, *Thrust: A Prophecy-Based Refinement Type System for Rust*, PACMPL 9(PLDI), June 2025, DOI 10.1145/3729333, with the [evaluated artifact](https://zenodo.org/records/15260858) and the tool at [coord-e/thrust](https://github.com/coord-e/thrust). The system gives mutable borrows first-order specifications through prophecy variables without aliasing reasoning, and reduces refinement type inference to constrained Horn clause solving so that loop and recursion invariants are synthesised.

**Use and limits.** A comparator for the Creusot and RustHornBelt encodings, evaluated against the RustHorn benchmarks. Nothing here is machine-checked: no proof assistant is involved, the constrained Horn clause and SMT solvers are trusted oracles, the translation from Rust is trusted, unsafe code is not covered, the system applies to a Rust subset, and the reported results are benchmark outcomes rather than a theorem about arbitrary Rust. It supplies nothing the Rocq gate can consume.

**License and disposition.** The tool repository is effectively unlicensed and its licence is recorded here as unread. It ships no licence file; its README promises a dual Apache-2.0 or MIT grant whose two referenced files are both absent, so the code is not permissively licensed on the strength of that sentence. The only explicit grant located is the artifact record's MIT field, and that container additionally bundles Prusti and Viper components under MPL-2.0. Reading the real terms means asking the authors. Reference, and not a vendoring candidate on this evidence.

### Quiver: abductive specification inference with a foundational output

**Authority and artifact.** Simon Spies, Lennard Gäher, Michael Sammler and Derek Dreyer, *Quiver: Guided Abductive Inference of Separation Logic Specifications in Coq*, PACMPL 8(PLDI), June 2024, DOI 10.1145/3656413, with the [evaluated artifact](https://zenodo.org/records/10940320). The published title ends in Coq, which citations routinely drop. Quiver completes a user-supplied specification sketch for C code by combining abductive inference with RefinedC's deductive automation, and each inferred specification arrives with a machine-checked Rocq and Iris proof relating the code to it.

**Use and limits.** The natural companion to the RefinedC record above for R-18-026 and the kernel, firmware and filesystem refinement work, because it addresses the part RefinedC leaves entirely to the author, which is writing the specification. No theorem says an inferred specification is the intended one or the strongest one: inference is guided and heuristic, a completed sketch can be weaker than a reader assumes or vacuous, and there is no completeness claim that a sketch with a valid completion will be completed. Its inference engine is not verified; only the emitted proofs are checked, and the guarantee is RefinedC's, relative to Caesium and its frontend, so it is a claim about a modelled C fragment and not about a compiled binary. No concurrency result is established.

**License and disposition.** The repository's licence is unread. The artifact deposit's CC BY 4.0 is a content licence on an archive record and frequently does not match a source tree's own terms, the upstream host refused connection throughout this qualification, and no licence may be inferred from Iris or from sibling projects in the same organization. Reading it means fetching the repository's licence file at the selected revision once that host answers. Unqualified lead on that ground alone.

### Diaframe: proof automation whose output is still a kernel-checked term

**Authority and artifact.** Ike Mulder, Robbert Krebbers and Herman Geuvers, *Diaframe: Automated Verification of Fine-Grained Concurrent Programs in Iris*, PLDI 2022, DOI 10.1145/3519939.3523432, with the [PLDI'22 artifact](https://zenodo.org/records/6414787). It is a proof-search library over Iris: given a fine-grained concurrent HeapLang program and a user-written separation-logic specification, it constructs an Iris proof of that triple, and every proof is a Rocq term, so soundness is inherited from Iris's adequacy theorem rather than added by the tool.

**Use and limits.** A method reference for the automation question the local concurrency statements will eventually face, and the property worth carrying is the one the project's own admission checks demand: the output is a kernel-checked term, so a defect in the search is a failure to produce a proof and never an unsound one. There is no completeness or termination guarantee, a failed search is not a disproof, and specifications, invariants and ghost state still come from the author. Programs are HeapLang, so nothing follows about C, assembly, RTL or an executed binary. Linearizability is a later paper's result and not this one's, and the archived artifact is a frozen 2022 snapshot the upstream has since moved past, so an artifact citation and a tool citation are not interchangeable.

**License and disposition.** The current repository's licence is unread: the upstream host refused connection during this qualification, so neither its licence file nor its opam metadata was opened, and the BSD-3-Clause on record is the 2022 deposit's field for a snapshot rather than the tree in use. Reading the current terms means opening that file at the selected revision. Unqualified lead until it is read.

## Effect handlers, interaction trees and composable program logics

### Affect: an affine type and effect system over one-shot continuations

**Authority and artifact.** Orpheas van Rooij and Robbert Krebbers, *Affect: An Affine Type and Effect System*, PACMPL 9(POPL), Article 5, January 2025, DOI 10.1145/3704841, with the development at [ovanr/affect](https://github.com/ovanr/affect). Semantic type soundness is proved by a logical relation in Iris and mechanised in Rocq over the Hazel separation logic for effect handlers, covering continuations stored in mutable references, nested continuations, polymorphic and recursive effects, and a Cell-like construct adapted from Rust alongside Wadler-style use types.

**Use and limits.** A reference for the resource discipline a one-shot resumption needs, which is the same question a supervision or IPC statement asks of a continuation that must not be duplicated. The result is about a research calculus in the style of Hazel's `eff_lang`, not about OCaml 5, Links or any implementation: no compiler, runtime or scheduler is verified, no type-inference or type-checking algorithm is verified, and semantic soundness carries no completeness claim about the type system.

**License and disposition.** The actual [LICENSE](https://github.com/ovanr/affect/blob/main/LICENSE) is BSD-3-Clause, copyright 2024 Orpheas van Rooij and Robbert Krebbers, and the POPL'25 deposit states the same. The repository's auto-detected licence badge reports no assertion even though the file is verbatim BSD-3-Clause; the file governs and the badge does not. Reference.

### Blaze: a relational separation logic for effect handlers

**Authority and artifact.** Paulo Emílio de Vilhena, Simcha van Collem, Ines Wright and Robbert Krebbers, *A Relational Separation Logic for Effect Handlers*, PACMPL 10(POPL), Article 34, January 2026, DOI 10.1145/3776676, with the Rocq development at [DeVilhena-Paulo/blaze](https://github.com/DeVilhena-Paulo/blaze). Blaze is the logic's name and not the paper's title. Its soundness is mechanised in Rocq over Iris, supplying relational bind and frame rules, rules for performing and handling effects that do not require the two sides to correspond, and relational concurrency rules independent of effects.

**Use and limits.** The relational shape is the one a refinement obligation actually needs: the case studies relate effect-based asynchronous library implementations to genuinely concurrent ones, which is the same kind of relation a local implementation owes its Gallina specification. The logic targets an Iris-style modelled language with handlers, not OCaml or Links as implemented; no compiler, scheduler or runtime is verified; the library equivalences are hand-written per case study rather than produced by any decision procedure; and the guarantee is conditional on the Rocq and Iris trusted base.

**License and disposition.** The repository [LICENSE](https://github.com/DeVilhena-Paulo/blaze/blob/main/LICENSE) is the LGPL version 3 text, carrying only the Free Software Foundation's own copyright line and no project one; the separate deposit is CC BY 4.0. LGPL-3.0 is a copyleft obligation and not the permissive default that the neighbouring Iris-family entries carry, so it is read before any file is copied or adapted. Reference.

### Iris-WasmFX: one paper, two artifacts, a proposal underneath

**Authority and artifact.** Maxime Legoupil, Mathias Pedersen, Lars Birkedal, Sam Lindley and Jean Pichon-Pharabod, *Iris-WasmFX: Modular Reasoning for Wasm Stack Switching*, PACMPL 10(PLDI), pages 604-628, 2026, DOI 10.1145/3808271. The two names are two artifacts of one paper and not two tools: WasmFXCert mechanises the WasmFX typed-continuations extension over WasmCert-Coq and proves its type soundness, and Iris-WasmFX is the Iris program logic and logical relation built over that semantics, used to verify a coroutine library and a generator. Both live in [logsem/iris-wasmfx](https://github.com/logsem/iris-wasmfx); no standalone WasmFXCert repository exists.

**Use and limits.** Method reference only. This inventory identifies no local statement artifact carrying a stack-switching or typed-continuation obligation, so what the work offers is the shape of a modular specification for a control primitive rather than a theorem a local consumer needs. WasmFX is a proposal and not a ratified feature, so the mechanisation tracks a design under revision; the base is WasmCert 1.0 extended with function references and exception handling, not the current full Wasm specification; no production engine is proved to implement the semantics; no compiler into WasmFX is verified; and the coroutine and generator developments are case studies rather than a verified library ecosystem.

**License and disposition.** The actual [LICENSE](https://github.com/logsem/iris-wasmfx/blob/main/LICENSE) is MIT, copyright 2024 Logic and Semantics at Aarhus University; the evaluated deposit is separately CC BY 4.0. Reference.

### Program Logics à la Carte: adequacy proved once, effects added as fragments

**Authority and artifact.** Max Vistrup, Michael Sammler and Ralf Jung, *Program Logics à la Carte*, PACMPL 9(POPL), Article 11, January 2025, DOI 10.1145/3704847, with the [archived artifact](https://doi.org/10.5281/zenodo.14180355). A general-purpose Iris program logic over interaction trees is mechanised in Rocq and its soundness and adequacy proved once; on top of it sits a library of effect fragments, each with reasoning principles proved sound independently and composable into a logic for a given language, covering shared and global state, concurrency, demonic and angelic non-determinism, safe and unsafe termination, and partial correctness.

**Use and limits.** The composition discipline speaks directly to R-05-020's non-duplication condition: a logic assembled from fragments whose soundness is proved once is the alternative to re-minting a program logic per consumer, and that is the argument a local adoption would have to make. No real language, compiler or program is verified by this work, the demonstrations being small example languages. It applies only once an interaction-tree semantics for a language exists, and nothing here establishes that such a semantics agrees with the language's own specification, which is where any downstream adequacy claim actually rests. Composability is proved for the fragments provided and not for arbitrary future effects, and the development inherits the interaction-trees axioms recorded in the next entry.

**License and disposition.** The artifact record and the host's own file-derived report both state BSD-3-Clause, but the repository's licence file itself is unread, the upstream host having refused connection during this qualification, so no copyright holder is established. Read that file at the selected revision before incorporating anything. Reference.

### Interaction Trees: infrastructure whose axioms travel with it

**Authority and artifact.** The DeepSpec [InteractionTrees](https://github.com/DeepSpec/InteractionTrees) library, maintained by Li-yao Xia per `coq-itree.opam`, and the associated paper by Li-yao Xia, Yannick Zakowski, Paul He, Chung-Kil Hur, Gregory Malecha, Benjamin C. Pierce and Steve Zdancewic, *Interaction Trees: Representing Recursive and Impure Programs in Coq*, PACMPL 4(POPL), Article 51, January 2020, DOI 10.1145/3371119. The maintained library and the paper are different kinds of evidence and are cited as such. The library supplies a coinductive type for recursive and effectful computations together with a mechanised equational theory: strong and weak bisimulation, monad laws, iteration and mutual-recursion combinators with their fixpoint equations, category laws, and interpreters proved to commute with the structure so a program can be refined in stages.

**Use and limits.** Infrastructure, not a verification of any program or language: giving a language an interaction-tree semantics, and showing that semantics faithful to the language's own specification, is the user's obligation and is not established here. The fact that matters most locally is the assumption set. The development states a dependency on uniqueness of identity proofs, functional extensionality and excluded middle, so anything built over it inherits those three. R-05-163 enumerates every shipped theorem's axiom and assumption set mechanically from its proof term and fails the build wherever it is not exactly the declared set, and R-05-164 fixes that declared set as R-06-011's admission axioms, R-06-014's bootstrap root and R-18-031's *Ax* boundary ledger. None of the three assumptions is in any of them, so a development over this library needs an amendment to R-06-011 or to the *Ax* ledger, decided at the review gate; declaring them inside the development to make the gate pass is itself a review-gate finding against R-05-150. Equivalence up to tau deliberately ignores finite runs of silent steps, so it distinguishes neither step counts nor timing, and the base type does not model non-determinism.

**License and disposition.** The actual [LICENSE](https://github.com/DeepSpec/InteractionTrees/blob/master/LICENSE) is MIT, copyright 2018 DeepSpec, corroborated by the `license: MIT` field in `coq-itree.opam`. Reference, and a dependency entered deliberately rather than inherited through a downstream library, given the axioms above.

## Synchronous compilation and independently verified proof checkers

### Vélus: synchronous stream semantics to generated assembly

**Authority and artifact.** Timothy Bourke and the Vélus contributors; [official project and publications](https://velus.inria.fr/) and [AUTHORS](https://github.com/INRIA/velus/blob/27ba860c2624ba232816591290c6c119b9ead88a/AUTHORS). At `27ba860c2624ba232816591290c6c119b9ead88a`, [src/VelusCorrectness.v](https://github.com/INRIA/velus/blob/27ba860c2624ba232816591290c6c119b9ead88a/src/VelusCorrectness.v) proves `behavior_asm`; `src/VelusCorrectnessNew.v` contains `behavior_asm_exists`. The premise includes successful elaboration and compilation, typed/clocked inputs and the source node's stream semantics. The README prescribes Coq 8.20.1 and its modified CompCert dependency.

**Use and limits.** Strong same-family reference for M6.1's pending Lustre lowering and the already specified [SupervisionTree.v](../../../proofs/SupervisionTree.v). It does not identify that Gallina state machine with a Lustre node; the local lifecycle differential predicate and a correspondence proof still have to be written. Nor does it establish target CHERI behavior, full platform schedulability or the absence of allocation in every linked component. The convenience `main_sync` entry point is explicitly unverified upstream.

**License and disposition.** [LICENSE](https://github.com/INRIA/velus/blob/27ba860c2624ba232816591290c6c119b9ead88a/LICENSE) is Vélus's own INRIA Non-Commercial License Agreement, with exclusions for named example, CompCert and Cpo directories. Research use is allowed on its terms; commercial use and redistributed derivatives are restricted and publications require credit. M6.0a's separate containment decision remains controlling; no proof source copied.

### CakeML: a verified compiler and resource-sensitive correctness statement

**Authority and artifact.** Ramana Kumar, Magnus Myreen, Michael Norrish, Scott Owens and the CakeML contributors; [official project and publications](https://cakeml.org/). At `e6bb97e7b11423ddb00b92e00b7dc972de361e89`, [backendProofScript.sml](https://github.com/CakeML/cakeml/blob/e6bb97e7b11423ddb00b92e00b7dc972de361e89/compiler/backend/proofs/backendProofScript.sml) proves `compile_correct` and `compile_correct_is_safe_for_space` in HOL4. The former relates installed machine behavior to source behavior extended with resource-limit outcomes, subject to compiler/machine configuration and initialization conditions.

**Use and limits.** A mature independently developed reference for CJ-COMPCERT, R-18-014 and M6.2b's executable checker assurance. Its treatment of code installation, foreign functions and resource failure is relevant to the seams local closed Gallina statements do not yet cover. It targets another source language and HOL4, with no automatic Rocq proof reuse. Its runtime/GC and source resource-limit extension also differ from R-08-010's static memory design. A capability backend and a Gallina/CIC bridge are substantial new work.

**License and disposition.** [LICENSE](https://github.com/CakeML/cakeml/blob/e6bb97e7b11423ddb00b92e00b7dc972de361e89/LICENSE) is BSD-3-Clause and names Anthony Fox, Google LLC, Ramana Kumar, Magnus Myreen, Michael Norrish, Scott Owens, Yong Kiam Tan and other contributors. Preserve notices and avoid endorsement claims. Survey records HOL4 as the prover; it does not establish a reproducible HOL dependency revision. Proof-design reference, not a drop-in dependency.

### Candle: sound proof production connected to execution

**Authority and artifact.** Oskar Abrahamsson, Magnus O. Myreen, Ramana Kumar and Thomas Sewell, *Candle: A Verified Implementation of HOL Light*, ITP 2022, with an extended journal version; [official project](https://cakeml.org/candle/). The CakeML revision above includes [holSoundnessScript.sml](https://github.com/CakeML/cakeml/blob/e6bb97e7b11423ddb00b92e00b7dc972de361e89/candle/standard/semantics/holSoundnessScript.sml), whose `proves_sound` connects derivability and model-theoretic validity, and [computeProofScript.sml](https://github.com/CakeML/cakeml/blob/e6bb97e7b11423ddb00b92e00b7dc972de361e89/candle/prover/compute/computeProofScript.sml), whose `compute_thm` validates the in-logic computation primitive. The official project states an end-to-end result about facts exported through a kernel-controlled FFI channel.

**Use and limits.** Gold-standard methodological reference for M6.2b and the R-05-164 checker trust boundary: an inference-rule proof is connected to the implementation and its observable output. The located HOL4 theorems are useful inspection points, not a rebuilt end-to-end witness here. HOL Light is a different logic from CIC, its runtime differs from the on-device static-memory machine, and the project's proof serializer and target compiler still need their own correctness statements.

**License and disposition.** The selected proof files are under CakeML's BSD-3-Clause [LICENSE](https://github.com/CakeML/cakeml/blob/e6bb97e7b11423ddb00b92e00b7dc972de361e89/LICENSE). The separate executable [CakeML/candle repository](https://github.com/CakeML/candle) is a HOL Light fork and needs its own source-specific review before any incorporation. No source or generated binary is imported.

## Leads that do not supply the requested closed proof

**SECOMP2CHERI.** [The PriSC 2023 extended abstract](https://catalin-hritcu.github.io/publications/SECOMP2CHERI-PriSC23.pdf) is relevant to R-18-014, but the [SECOMP README's capability-backend section](https://github.com/secure-compilation/SECOMP#compiling-compartmentalized-programs-with-the-capabilities-backend) calls the implementation a prototype and identifies unsupported output instructions. M1.1b/M1.2a already reject using it as a working translation. It supplies neither the missing full backend theorem nor the frozen-profile bridge; the non-commercial source terms are those recorded for SECOMP above.

**MCQC.** Eleftherios Ioannidis and coauthors, [*Extracting and optimizing formally verified code for systems programming*](https://pdos.csail.mit.edu/papers/mcqc%3Anfm19.pdf), NFM 2019, and [mit-pdos/mcqc](https://github.com/mit-pdos/mcqc). Its own paper identifies the Haskell compiler, C++17 native library and ordinary C++ compiler as trusted components; the primitive library is tested rather than formally verified. This supports M1.6's engineering precedent for extraction without a tracing runtime, not a verified GC-free lowering theorem. No exact compiled-correctness theorem is identified and the standalone source license is not audited here, so no import is proposed.

**Corten.** František Farka, Carmine Abate, Sven Linker and Sebastian Ertel, [*Corten: Foundational Verification of Rust Programs*](https://arxiv.org/abs/2609.04372), September 2026: a deep embedding of Rust's typed high-level intermediate representation into Rocq, a weakest-precondition calculus for its dynamic semantics, a program logic proved sound against an interaction-trees denotation, and a buddy-allocator case study establishing memory safety of allocation and deallocation but not the allocator's functional correctness. Two things keep it out of the inventory proper. It is a plain preprint, its PDF set in the ACM template with an unfilled reference line and a placeholder DOI, so no acceptance may be asserted. And it names no repository, deposit or code URL anywhere in its forty-one pages, so there is nothing to pin, nothing to build and no licence to read: the licence is recorded as unread because no artifact exists to read one from, and the posting covers the text alone. Its stated trusted base includes rustc's parser, name resolution and type checker, and the hax and hax2rocq transpiler, which is explicitly not verified against rustc's own representation; the borrow checker is used only as an untrusted oracle, so no borrow-checking soundness result follows. Unqualified lead, and unreleased.

**Alive2.** [AliveToolkit/alive2](https://github.com/AliveToolkit/alive2), with Nuno P. Lopes, Juneyoung Lee, Chung-Kil Hur, Zhengyang Liu and John Regehr, *Alive2: Bounded Translation Validation for LLVM*, PLDI 2021, DOI 10.1145/3453483.3454030; the repository [LICENSE](https://github.com/AliveToolkit/alive2/blob/master/LICENSE) is MIT. For a source and target LLVM IR function pair it encodes both against its own formalization of LLVM semantics, including undef, poison and undefined behaviour, and asks an SMT solver whether the target refines the source. It must not be described as unbounded, exhaustive or verified: its own title says bounded, loops are unrolled to a bound so bugs can be missed, the verdict is relative to a semantics encoding that is not itself verified and has knowingly diverged from the language reference, the solver is trusted, and interprocedural transformations are unsupported. Decisively for this inventory it emits no re-checkable proof object, so it cannot be the existing checker that decides a producer's output under R-05-066. It belongs to R-18-019's class: a bug-finding oracle riding alongside the certifier, never a second checker, and never evidence about an admitted binary.

**Loom.** PulseEngine's [loom](https://github.com/pulseengine/loom/tree/b47c36851942de35498bf6d97b0624bc96004374), read on 2026-10-02, 31 commits past its `v1.4.1` tag, `Apache-2.0` as [the third-party record](../../../THIRD-PARTY.md#webassembly-toolchain-and-rocq-extraction-readings) reads it. It is a Wasm-to-Wasm optimizer built on Cranelift's ISLE rule engine. By default each pass asks Z3 whether a rewritten function is equivalent to its input and reverts the function on a counterexample; the upstream calls this validation of each output, not a proof of the optimizer. Like Alive2 it emits no re-checkable proof object, so it cannot be the existing checker R-05-066 needs, and its verdict rests on the solver and on an unverified encoding of Wasm. Its Rocq development proves rewrite identities over the repository's own Wasm and term semantics rather than WasmCert's. It rests on eleven declared axioms, among them `term_instr_bijection` and the fused-adapter equivalences, and two `Admitted` proofs. No cell commissions a general Wasm-to-Wasm optimizer. Q34h delivers the ordinary source-to-Wasm producer, and the one Wasm-to-Wasm route the plan names is the weval-style specialization that [the Wasm execution contract](../../implementation/contracts/wasm-execution.md#selection-gate-for-optional-acceleration) admits only through its selection gate. Any such output would still be untrusted bytes that the validator and the proved interpreter confine. No import is proposed.

**Cranelift, Crocus, and Arrival.** Under R-18-020, Cranelift with Crocus-verified ISLE lowerings and [Arrival](https://www.contrib.andrew.cmu.edu/~bparno/papers/arrival.pdf) (PACMPL 9, OOPSLA2, Article 418, read 2026-09-29) are SMT-trust reference points only—never the shipped certifier, an admission path, or an R-05-022 interim anchor. As Arrival and [Wasmtime issue 9537](https://github.com/bytecodealliance/wasmtime/issues/9537) document, Cranelift's AArch64 lowering of 8- and 16-bit `sdiv` silently computed a wrong result instead of trapping on overflow even though Crocus claimed to verify `sdiv`, because Crocus's rule-by-rule functional specifications stopped short of the overflow-check helper's internals; Arrival's own cvc5/Z3 verdicts likewise trust hand-written IR and external-term specifications and discharge no local obligation.

**Secret erasure.** The inspected compiler, erasure and ownership results do not prove R-05-126d for registers, spills and all copies, and none prove physical erasure. A new result must connect the must-erase grade, allowed consuming operations, compilation-introduced storage and target observations. Type/proof erasure and logical ownership consumption are not that theorem.

The incorporation decision selects the CHERIoT Rust fork as a functional compiler adaptation baseline and records the other source-qualified precedents and their gaps. The strongest immediate continuations are component derivations through the already installed Rupicola/Bedrock2 route, a separately resolved RefinedRust proof environment, and careful reuse of RustBelt initialization/lifetime arguments while authoring the CHERI-TAL interpretation. Each continuation preserves the requirement that the actual local theorem, its premises and its emitted artifact pass the project gate. Several records above carry a licence recorded as unread, each naming what reading it takes; until that reading happens none of them is permissive, and a repository badge, a sibling project and an archive deposit's content licence are none of them the file.
